# 11 · 集成与快速上手

本页回答一个前 10 篇没有正面回答的问题：**作为消费方（zlcore），如何把三个 provider 装配成一个能跑的 QUIC/HTTP3 引擎，事件循环怎么转？** 所有签名均来自源码核查。

## 1. 装配总览

zlquic 自己不开 socket、不算加密、不做 TLS 握手——这三件事分别由外部 provider 提供。装配一个服务端/客户端引擎需要三步注入：

| 能力 | 注入点 | 归属 |
|------|--------|------|
| 加密（AEAD/HKDF/HP/random） | `initWithCrypto(allocator, config, crypto_provider)` 构造参数 | [CryptoProvider](02-Provider-Interfaces.md)，zlcore 实现 |
| TLS 握手（ClientHello/Finished） | `engine.setTlsHandshakeProvider(tls_provider)` 构造后 setter | [TlsHandshakeProvider](02-Provider-Interfaces.md)，zlcore 实现 |
| HTTP/3 业务应答 | `engine.setHttp3Dispatcher(dispatcher)`（可选） | 业务层，见 [06-HTTP3.md](06-HTTP3.md) §4 |
| 传输（UDP 收发） | 不"注入"到引擎构造，而是事件循环里把 transport 作为 `sender: anytype` 传给引擎 TX/RX 方法 | [TransportProvider](02-Provider-Interfaces.md) / [transport.zig](../../src/transport.zig) |

> 依赖方向：**zlcore ──引用──▶ zlquic**（[01-Architecture.md](01-Architecture.md)）。zlquic 侧有 `DefaultCryptoProvider`（基于 `std.crypto`）作为**自包含参考实现**，用于无外部 provider 时的独立运行与测试。

## 2. 构造引擎

默认使用 native 引擎（纯 Zig、零 C 依赖）：

```zig
const zlquic = @import("zlquic");

var config = zlquic.config.QuicConfig{};   // 24 字段默认值
config.local_port = 4433;
try config.validate();                       // 边界校验，违例返回 error.InvalidConfig

// 默认路径：native 引擎 + zlcore 注入的 CryptoProvider
const engine = try zlquic.engine.native.NativeQuicEngine.initWithProviders(
    allocator, config, my_crypto_provider, my_tls_provider, // custom_crypto, tls_prov
);
// TLS 握手 provider 也可在构造后 setter
engine.setTlsHandshakeProvider(my_tls_provider);
// 可选：注册 HTTP/3 业务分发器（未注册则请求返回 501）
engine.setHttp3Dispatcher(my_dispatcher);
```

自包含参考路径（无需外部 provider，内部 `DefaultCryptoProvider.create` + `provider()`）：

```zig
const engine = try zlquic.engine.native.NativeQuicEngine.init(allocator, config);
```

hybrid 回退：把上面的 `engine.native.NativeQuicEngine` 换成 `engine.ngtcp2.Ngtcp2Engine`，并显式 `zig build -Dengine=hybrid`（需先安装 ngtcp2）。ngtcp2 路径已冻结，仅用于兼容性回退。

拿统一抽象句柄（供传输循环按 VTable 调用）：

```zig
const qe: zlquic.engine.trait.QuicEngineV2 = engine.quicEngineV2();
// QuicEngineV2 VTable 见 src/engine/trait.zig
```

> ngtcp2 引擎仍提供旧 `quicEngine()`（`QuicEngine` VTable）；native 以 `quicEngineV2()` 为准。

## 3. 打开传输

两种模式（[05-Transport.md](05-Transport.md)）：

```zig
// 模式 A：zlquic 原生 UDP（双栈 AF_INET6 + SO_REUSEPORT，内核无 IPv6 时回退 AF_INET）
var udp = try zlquic.transport.UdpTransport.init(config.local_port);

// 模式 B：zlcore 持有 socket，UdpTransport 只是 TransportProvider 的薄封装
var udp = try zlquic.transport.UdpTransport.initWithProvider(my_transport_provider, config.local_port);
```

## 4. 事件循环（RX → 处理 → TX → 定时器）

### 4.1 native（默认，`QuicEngineV2`）

native 引擎通过 `QuicEngineV2` VTable 与传输解耦：`ingestBatch` / `pollTransmit` / `onTxCommitted` / `nextDeadline` / `onTimeout` / `streamWrite` / `beginDrain`。典型单轮：

```zig
const now: u64 = @intCast(std.time.nanoTimestamp());
const qe = engine.quicEngineV2();

// 1) RX：直接投递批量数据报
_ = try qe.ingestBatch(dgrams, now);

// 2) TX：引擎产出待发数据报，传输层逐槽发送后回报已提交数量（驱动 pacing/cwnd 记账）
var out: [64]zlquic.engine.trait.TransmitDatagram = undefined;
const produced = qe.pollTransmit(&out, now);
var committed: u32 = 0;
for (out[0..produced]) |d| {
    _ = try udp.sendToAddr(d.dst_addr, d.data[0..d.len]);
    committed += 1;
}
qe.onTxCommitted(committed);

// 3) 定时器：按 nextDeadline 唤醒，onTimeout 推进 PTO/丢包/空闲状态
if (qe.nextDeadline()) |_| { /* poll 至 deadline */ }
qe.onTimeout(now);
```

### 4.2 hybrid（ngtcp2 回退）

> 以下为 ngtcp2 路径，ngtcp2 引擎已冻结；新集成优先使用 §4.1 的 native 路径。

引擎的收发方法以 `sender: anytype` **鸭子类型**接收传输对象——只要该对象提供 `sendToAddr(RemoteAddr, []const u8)` 与/或 `sendmmsgBatch([]const BatchMsg)`，引擎就能把包发出去，无需引擎认识具体 transport 类型。典型单轮循环：

```zig
// 1) RX：批量收包后逐数据报喂给引擎
var views: [64]zlquic.transport.UdpDatagramView = undefined;
const n = try udp.recvBatch(&views);
for (views[0..n]) |v| {
    // onPacketIngest 内部完成 Initial→建连、解密、状态推进，并经 sender 回写响应
    try engine.onPacketIngest(v.data, v.toRemoteAddr(), &udp);
    // 低层等价入口：engine.ingestPacket(data, addr) -> ?*ConnectionContext
}

// 2) TX：驱动所有待发包（sendmmsg 批量），返回本轮处理的连接数
_ = try engine.driveAllTx(&udp);          // 单连接粒度：driveConnectionTx(ctx, sender) -> TxDrive

// 3) 定时器：处理到期事件（PTO / idle / draining），sender 用于发探测包
_ = engine.checkAndHandleAllExpiries(now_ts, &udp);
// 下次唤醒时刻：engine.getEarliestExpiry() -> ?u64
```

- **建连**：服务端收到 Client Initial 时，`recvClientInitialCallback` 自动派生 Initial Secrets 并建连（见 [03-Ngtcp2-Engine.md](03-Ngtcp2-Engine.md) §4），消费方无需显式 `createConnection`；主动发起时用 `createConnectionCtx(...)`。
- **HTTP/3 应答**：流数据到齐后引擎经 `processConnectionHttp3Streams` 解析请求、调 dispatcher 或模板作答（[06-HTTP3.md](06-HTTP3.md) §4）。
- **反压与批量**：`driveConnectionTx` 单轮上限为 `config.max_tx_burst`（默认 256，见 [08-Config-Errors-Logging.md](08-Config-Errors-Logging.md) §1）。
- **主动关闭单连接**：`engine.closeConnectionWithSender(conn_id, &udp)` 先写并经 sender 冲出 CONNECTION_CLOSE 再销毁连接（VTable 的 `closeConnection` 只销毁、不发最后一包）；面向全部连接的优雅停机用 `beginDrain()`（§5）。

## 5. 优雅停机与销毁

```zig
// 向全部连接发 GOAWAY，进入 draining（beginDrain 返回受影响连接数）
_ = engine.beginDrain();
// ... 继续跑若干轮循环让 draining 走完 3×PTO 窗口（connection.zig 状态机）...
engine.deinit();   // 安全清零 rx/tx KeyMaterial、释放连接与 ctx 池、销毁 owned provider
```

## 6. 构建、运行与验证

```bash
# 1) （仅 hybrid/both 需要）安装钉定 ngtcp2（v1.25.0，--enable-lib-only，不链接任何 TLS 后端）
#    默认 native 引擎零 C 依赖，此步可跳过
./scripts/install_ngtcp2.sh

# 2) 构建库（默认 -Dengine=native；回退 ngtcp2 用 -Dengine=hybrid，头文件目录三级探测见 09）
zig build
zig build -Doptimize=ReleaseFast

# 3) 测试：全量 / 专项过滤
zig build test --summary all
zig build test -Dtest-filter="QPACK"
zig build test -Dtest-filter="Huffman"

# 4) 提交前跑本地 fail-closed 门禁（9 阶段）
./scripts/ci_gate.sh
```

集成侧契约由 CI 的 `downstream-contract` job 兜底：它 checkout zlcore + zlstack-abi，对本 zlquic revision 执行 `zig build` + `zig build test`，确保"本仓库零调用者、不被语义分析"的 API 破坏在下游构建时暴露（[09-Building-and-Testing.md](09-Building-and-Testing.md) §5）。

## 7. 线程与并发模型

集成方最关心的一个契约——**zlquic 自身不是线程安全的**，但这不是缺陷而是设计选择：

- **内部零锁**：`src/` 内无任何 `Mutex` / `std.Thread`（仅 `crypto_provider` 的熵降级序号用了一枚 `atomic`）。同一个引擎实例（`NativeQuicEngine` / `Ngtcp2Engine`）或 `UdpTransport` **不得被多线程并发调用**，也无内部调度。
- **扩容靠分片**：每个 worker 线程/进程持有自己的 engine + transport；多 worker 共享同一监听端口靠 `SO_REUSEPORT`（见 [05](05-Transport.md) §1），内核按流哈希把同一连接的报文送到固定 worker，单连接状态因此天然不需跨线程共享。
- **事件循环单线程驱动**：持有某 engine 的那条线程负责跑 RX → TX（native: `pollTransmit`/`onTxCommitted`；hybrid: `driveAllTx`）→ 定时器（native: `nextDeadline`/`onTimeout`；hybrid: `getEarliestExpiry`）全链。
- **provider 跨线程时由引用方串行**：若 zlcore 侧 XDP/DPDK provider 本身跨线程，需自行保证对同一 engine 的回调串行化。（`LogThrottle` 多线程共享只是日志放行的良性竞争，见 [08](08-Config-Errors-Logging.md) §3，**不代表**引擎可并发驱动。）

下一步阅读：[12-Source-Code-Map.md](12-Source-Code-Map.md)。
