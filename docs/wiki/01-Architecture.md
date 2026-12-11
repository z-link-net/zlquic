# 01 · 总体架构

## 1. 定位

zlquic 是一个**纯协议逻辑**的 QUIC/HTTP3 库：

- **默认**由自研 native 引擎（纯 Zig）承载 QUIC 协议状态机（连接、丢包恢复、重传、拥塞控制、密钥更新、H3 适配），zlquic 自身还负责连接/流管理与 HTTP/3 帧编解码；
- ngtcp2（C 库）仅作为 **hybrid 回退/兼容路径**（`-Dengine=hybrid|both`），不在默认构建中链接；
- **不实现任何加密原语**：AEAD / HKDF / Header Protection 全部经 `CryptoProvider` 接口由外部（zlcore）注入，见 [src/crypto_provider.zig](../../src/crypto_provider.zig)；
- **不直接依赖任何网络后端**：UDP 收发经 `TransportProvider` 接口注入，见 [src/transport_provider.zig](../../src/transport_provider.zig)；
- **不实现 TLS 握手**：ClientHello/Finished 处理与密钥派生经 `TlsHandshakeProvider` 接口注入，见 [src/tls_provider.zig](../../src/tls_provider.zig)。

> 注意：zlquic 内置了一个基于 `std.crypto` 的 `DefaultCryptoProvider`（仅用于测试与独立运行），生产路径由 zlcore 注入其实现。

## 2. 依赖方向

```
zlcore ──引用──▶ zlquic（zlcore 是引用方，向 zlquic 注入三个 provider）
```

- [build.zig.zon](../../build.zig.zon) 的 `dependencies` 为空：zlquic 不依赖 zlcore（依赖方向已反转）。
- [build.zig](../../build.zig) 默认 `-Dengine=native`，不链接任何系统 C 库；仅 `hybrid`/`both` 时链接系统库 `ngtcp2`，且任何模式下都不链接 OpenSSL。
- CI 门禁（[scripts/ci_gate.sh](../../scripts/ci_gate.sh) 第 5 阶段）静态审计：源码中不得出现 `openssl/` 头文件引用，不得出现 `@import("zlcore")`。

## 3. 模块分层

```
┌──────────────────────────────────────────────┐
│  HTTP/3   server.zig / client.zig             │  src/http3/
│           qpack.zig / qpack_dyn.zig           │
│           huffman.zig                         │
├──────────────────────────────────────────────┤
│  QUIC     connection.zig / stream.zig         │  src/quic/
│  语义层    engine/trait.zig（引擎抽象 VTable）  │  src/engine/
│           engine/native/（默认，自研纯 Zig）    │
│           engine/ngtcp2/（hybrid 回退）         │
├──────────────────────────────────────────────┤
│  接口层   crypto_provider.zig                 │
│           transport_provider.zig              │  src/
│           tls_provider.zig                    │
│           transport.zig（内置 POSIX 实现）     │
├──────────────────────────────────────────────┤
│  基础设施  config.zig / errors.zig /          │
│           logging.zig / lib.zig               │
└──────────────────────────────────────────────┘
```

模块入口按引擎切换：默认 native 为 [src/lib_native.zig](../../src/lib_native.zig)，hybrid/both 为 [src/lib.zig](../../src/lib.zig)。顶层命名空间一致：`crypto_provider`、`transport_provider`、`tls_provider`、`engine`（`engine.trait` / `engine.native`；hybrid 下另有 `engine.ngtcp2` / `engine.crypto`）、`quic`（`connection` / `stream`）、`http3`（`server` / `client` / `qpack` / `qpack_dyn` / `huffman`）、`transport`、`config`、`errors`、`logging`。

## 4. provider 注入模型（VTable 运行时多态）

三个接口都是 `{ ptr: *anyopaque, vtable: *const VTable }` 的手写虚表结构：

| 接口 | 定义文件 | 必需方法数 | 可选方法 | 注入点 |
|------|----------|-----------|----------|--------|
| `CryptoProvider` | [crypto_provider.zig](../../src/crypto_provider.zig) | 10（aead×4 / hkdf×2 / hp×3 / random） | 无 | `NativeQuicEngine.initWithProviders`（hybrid: `Ngtcp2Engine.initWithCrypto`） |
| `TransportProvider` | [transport_provider.zig](../../src/transport_provider.zig) | 5（open/close/sendTo/recv/release） | `recvDatagram` / `recvBatch` / `sendToAddr` / `sendBatch` / `flushTx` | `UdpTransport.initWithProvider` |
| `TlsHandshakeProvider` | [tls_provider.zig](../../src/tls_provider.zig) | 4（processClientHello / processClientFinished / freeFlight / freeSecrets） | 无 | `setTlsHandshakeProvider`（为 null 时握手不会完成） |

另有引擎抽象 `QuicEngine` / `QuicEngineV2`（[engine/trait.zig](../../src/engine/trait.zig)），zlcore 通过 `NativeQuicEngine.quicEngineV2()`（hybrid: `Ngtcp2Engine.quicEngine()`）拿到统一句柄。

## 5. 数据流（收包 → 处理 → 发包）

> 下图为 hybrid（ngtcp2）回退路径；默认 native 路径结构等价，协议状态机由 `engine/native/`（`packet`/`frame`/`crypto`/`connection`/`recovery`/`retransmit`/`congestion`）承担，`h3_adapter.zig` 承接 HTTP/3。

```
zlcore worker                zlquic                          ngtcp2
─────────────                ──────                          ──────
recvBatch/recv  ───────────▶ Ngtcp2Engine.onPacketIngest
                             ├─ lookupConnection / 无法关联报文 → buildStatelessReset 回注
                             ├─ ngtcp2_conn_read_pkt ────────▶ 各 C 回调：
                             │    recv_client_initial ──▶ CryptoProvider 派生 Initial Secrets
                             │    recv_crypto_data ────▶ TlsHandshakeProvider（CH→Flight→Finished）
                             │    encrypt/decrypt/hp_mask ─▶ CryptoProvider
                             │    recv_stream_data ────▶ Stream.ingestRxDataAtOffset（乱序重组）
                             ├─ processConnectionHttp3Streams：parseRequest → Http3Dispatcher → 写响应
driveAllTx  ◀─────────────── └─ driveConnectionTx → flushTxPackets（一次 sendmmsg，≤64 报文/批）
checkAndHandleAllExpiries ◀── 超时扫描（PTO / 空闲 / draining），队列化避免全量遍历
```

- TX 侧只驱动"有待发数据"的连接（`tx_pending_conns` 活跃队列），超时侧同理（`expiry_pending_conns`），避免全量扫描 HashMap。
- 引擎级降级/丢弃全部计入 `EngineCounters`（16 个只增计数器），静默丢弃必须可观测。

## 6. 已删除的死模块

[src/lib.zig](../../src/lib.zig) 注释保留了已删除死模块的记录（无调用方、留着会给出"功能已实现"的错觉）：`retry_buffer.zig`（Retry 内部处理）、`zero_rtt.zig`（无 early data 路径，未开启）、`connection_table.zig`（引擎用自身 ConnectionMap）。文档与代码都不应再引用它们。旧的 `native_engine.zig` 骨架已被 `engine/native/` 正式实现取代。

## 7. 相关项目

- **zlcore**：引用 zlquic，注入加密/传输/TLS provider（本仓库 `../../` 下的 `zlcore/`）
- **zlwebserver**：通过 zlcore 间接使用 HTTP/3
- **zlstack**：用户态网络栈，可作为 TransportProvider 的底层后端

下一步阅读：[02-Provider-Interfaces.md](02-Provider-Interfaces.md)。
