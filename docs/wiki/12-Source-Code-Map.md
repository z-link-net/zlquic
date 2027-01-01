# 12 · 源码地图与维护指南

状态：CURRENT（2026-12-31 源码核查）

维护者视角：每个文件"管什么、有多大、动它要连带改什么"。行数取自 `wc -l`（不含空行噪声的真实文件长度），用于判断改动半径。

> 默认引擎是 **native**（`src/engine/native/`，约 11,546 行）；ngtcp2（`src/engine/ngtcp2/`，约 3,500 行）是 hybrid 回退路径，处于冻结维护。

## 1. 文件职责与规模（src/）

> 2026-12-31 全量重测：`src/` **59 个 .zig 文件 / 32,877 行**（顶层静态测试 314 命名 + 5 匿名）。
> 2026-12-21 相关提交新增/拆分：`engine/native/connection_{handshake,flow,ingress,response,tx,keys,types}.zig`、
> `engine/native/h3_tunnel.zig`、`engine/ngtcp2/h3_support.zig`、`src/x509_constraints.zig`（X.509 约束校验）；
> 新增 `docs/wiki/15-Roadmap.md`。下表分文件行数为 2026-12-11 快照，以总量与文件清单为准。

### 1.1 基础设施与接口

| 文件 | 行数 | 职责 | 改它时的连带点 |
|------|------|------|----------------|
| [lib_native.zig](../../src/lib_native.zig) | 82 | **默认根模块**（native）；`test{ refAllDecls }` 逐文件强制入编 | 新增/删除模块要同步导出与 test 引用 |
| [lib.zig](../../src/lib.zig) | 74 | hybrid/both 根模块 | 与 `lib_native.zig` 导出面保持一致 |
| [config.zig](../../src/config.zig) | 229 | `QuicConfig`（28 字段）+ `validate()` + 8 测试 | 见 §3"加配置旋钮" |
| [crypto_provider.zig](../../src/crypto_provider.zig) | 958 | CryptoProvider VTable(10) + `deriveInitialSecrets` + `DefaultCryptoProvider` + KAT | 加密边界，禁引入 OpenSSL |
| [transport_provider.zig](../../src/transport_provider.zig) | 211 | TransportProvider VTable(5+5) + `UdpDatagram`/`BatchMsg`/`RemoteAddr` | 可选方法为 null 时的降级路径 |
| [tls_provider.zig](../../src/tls_provider.zig) | 212 | TlsHandshakeProvider VTable(4) + CipherSuite/ServerFlight/AppSecrets | `secureClear` 清零纪律 |
| [transport.zig](../../src/transport.zig) | 832 | 原生 UDP：双栈、SO_REUSEPORT、sendmmsg/recvmmsg、errno 分类 | 与 provider 模式保持入口对称 |
| [client_tls.zig](../../src/client_tls.zig) | 584 | 客户端 TLS 1.3 握手 | 与 provider 契约一致 |
| [client_peer_verify.zig](../../src/client_peer_verify.zig) | 473 | 客户端对端校验 | — |
| [mldsa_cert.zig](../../src/mldsa_cert.zig) | 1,451 | ML-DSA 证书/CRL/OCSP | 安全审计面 |
| [errors.zig](../../src/errors.zig) | 114 | `QuicError`（37 成员，enum(u64)）+ `description()` | 线格式错误码，改动影响互操作 |
| [logging.zig](../../src/logging.zig) | 126 | 分级日志 + `LogThrottle`（对端可触发限流） | 新增对端可触发日志站点须挂限流器 |
| [engine/trait.zig](../../src/engine/trait.zig) | 384 | QuicEngine / QuicEngineV2 VTable + ConnectionId/RemoteAddr/Stats | 引擎抽象，跨后端稳定面 |

### 1.2 native 引擎（默认，`src/engine/native/`）

| 文件 | 行数 | 职责 |
|------|------|------|
| [connection.zig](../../src/engine/native/connection.zig) | 1,329 | 连接状态机、流与 ACK 交互（native 最大文件，见 §2） |
| [congestion.zig](../../src/engine/native/congestion.zig) | 1,080 | 拥塞控制（CUBIC/Reno 等） |
| [engine.zig](../../src/engine/native/engine.zig) | 886 | 引擎主体、生命周期编排、TX/RX 驱动 |
| [retransmit.zig](../../src/engine/native/retransmit.zig) | 874 | 重传队列与报文副本链 |
| [recovery.zig](../../src/engine/native/recovery.zig) | 709 | 丢包检测 / PTO / RTT 估计 |
| [frame.zig](../../src/engine/native/frame.zig) | 787 | QUIC 帧编解码 |
| [crypto.zig](../../src/engine/native/crypto.zig) | 589 | 包保护与密钥装配（经 CryptoProvider） |
| [short_packet.zig](../../src/engine/native/short_packet.zig) | 581 | 1-RTT 短包头处理 |
| [packet.zig](../../src/engine/native/packet.zig) | 419 | 长/短包头解析 |
| [connection_types.zig](../../src/engine/native/connection_types.zig) | 371 | 连接类型与常量 |
| [transport_params.zig](../../src/engine/native/transport_params.zig) | 360 | Transport Parameters 编解码 |
| [key_update.zig](../../src/engine/native/key_update.zig) | 239 | 密钥更新（RFC 9001 §6） |
| [connection_flow.zig](../../src/engine/native/connection_flow.zig) | 175 | 流控 |
| [connection_response.zig](../../src/engine/native/connection_response.zig) | 208 | 响应生成 |
| [h3_adapter.zig](../../src/engine/native/h3_adapter.zig) | 160 | HTTP/3 适配 |
| [connection_tx.zig](../../src/engine/native/connection_tx.zig) | 150 | 发送路径 |
| [closed_streams.zig](../../src/engine/native/closed_streams.zig) | 90 | 已关闭流回收 |
| 测试（`connection_test*.zig` / `engine_test.zig` / `fuzz_test.zig`） | 2,539 | 约 135 个原生引擎测试，含乱序/重排/丢包/密钥更新/模糊输入 |

### 1.3 ngtcp2 引擎（hybrid 回退，`src/engine/ngtcp2/`）

| 文件 | 行数 | 职责 | 改它时的连带点 |
|------|------|------|----------------|
| [engine.zig](../../src/engine/ngtcp2/engine.zig) | 1,930 | ngtcp2 引擎主体 | 冻结维护；见 §2 |
| [callbacks.zig](../../src/engine/ngtcp2/callbacks.zig) | 820 | 18 个 C 回调实现 | C ABI 面 |
| [engine_test.zig](../../src/engine/ngtcp2/engine_test.zig) | 386 | 15 个专项测试 | 仅 hybrid/both |
| [crypto.zig](../../src/engine/ngtcp2/crypto.zig) | 344 | ngtcp2 加密回调 → CryptoProvider 适配 | 只转发，不含算法 |
| [binding.zig](../../src/engine/ngtcp2/binding.zig) | 17 | `@cImport` ngtcp2.h（不含 OpenSSL） | 版本升级时核对 C API |

### 1.4 QUIC 语义层与 HTTP/3

| 文件 | 行数 | 职责 | 改它时的连带点 |
|------|------|------|----------------|
| [quic/connection.zig](../../src/quic/connection.zig) | 800 | 连接状态机(6 态)、定时器、H3 pending 双缓冲 | — |
| [quic/stream.zig](../../src/quic/stream.zig) | 907 | 流：inline 快路径 + 乱序重组 + 流控校验 | — |
| [http3/qpack.zig](../../src/http3/qpack.zig) | 1,037 | QPACK 静态表(99)+编解码 | 与 huffman/qpack_dyn 协同 |
| [http3/server.zig](../../src/http3/server.zig) | 917 | H3 服务端：帧编解码、parseRequest 防线、响应模板 | 见 [06](06-HTTP3.md) |
| [http3/server_control.zig](../../src/http3/server_control.zig) | 448 | H3 控制流 | — |
| [http3/huffman.zig](../../src/http3/huffman.zig) | 403 | Comptime Trie + FAST_ROOT + 填充校验 | — |
| [http3/qpack_dyn.zig](../../src/http3/qpack_dyn.zig) | 392 | QPACK 动态表状态机（**尚未接主路径**） | 上线时改 SETTINGS 宣告 |
| [http3/server_frames.zig](../../src/http3/server_frames.zig) | 278 | H3 帧编解码 | — |
| [http3/client.zig](../../src/http3/client.zig) | 258 | H3 客户端：请求编码/响应解析/流初始化 | — |

合计约 **26,200 行**（不含 `log_helper.c/h` 的 26 行；2026-12-11 全量重测为 55 个 .zig 文件 / 27,669 行，逐文件行数为旧快照）。改动半径最大的是 native `connection.zig`、`congestion.zig` 与 `http3/qpack.zig`。

## 2. 引擎主文件内部分区

### 2.1 native（默认）

`engine/native/engine.zig`：构造（`init` / `initWithProviders`）→ `quicEngineV2` 句柄 → RX/TX 驱动 → 超时与恢复调度 → `setTlsHandshakeProvider` → 停机。协议细节下沉到 `connection` / `packet` / `frame` / `crypto` / `recovery` / `retransmit` / `congestion`，`h3_adapter.zig` 承接 HTTP/3。

### 2.2 ngtcp2（hybrid 回退）

`engine/ngtcp2/engine.zig` + `callbacks.zig`：`KeyMaterial`（安全清零）→ `ConnectionContext`（rx/tx AEAD·HP 上下文、path）→ `Ngtcp2Engine`：构造（`initWithCrypto` 注册 18 回调 / `init` 自带 DefaultCryptoProvider）→ RX（`ingestPacket`/`onPacketIngest`）→ TX（`driveConnectionTx`/`driveAllTx`）→ 定时器 → H3（`processConnectionHttp3Streams`）→ `applyConfig`。计数器 `EngineCounters(16)` 与 `PeerLogThrottles(13)` 挂在引擎上。**该路径已冻结，不再扩展。**

## 3. 常见维护任务清单

### 加一个配置旋钮（QuicConfig 新字段）

必须走完四步，否则 CI 第 6 阶段 `check_config_wiring.py` 判哑火配置红（[09](09-Building-and-Testing.md) §4）：

1. `config.zig` 加字段 + 默认值（[08](08-Config-Errors-Logging.md) §1）；
2. 如需边界，加进 `validate()` 并补一个分支测试；
3. 在 native 引擎（`engine/native/` 的配置装配处）真正读取该字段；hybrid 还须在 `engine/ngtcp2/` 的 `applyConfig` 接线——**没有消费点就別加**；
4. 跑 `python3 scripts/check_config_wiring.py` 确认出现 `.字段名` 读取点。

### 加一条对端可触发的日志

任何"畸形报文/握手失败/不支持版本"路径上的日志都必须过 `LogThrottle`（[08](08-Config-Errors-Logging.md) §3），否则等于把日志 IO 交给对端定价。引擎侧每站点独立实例（`PeerLogThrottles`）。

### 升级 ngtcp2（仅 hybrid 回退）

ngtcp2 路径处于冻结维护，仅在必须修复兼容性缺陷时升级：

1. 改 [scripts/install_ngtcp2.sh](../../scripts/install_ngtcp2.sh) 的 `NGTCP2_VERSION` **且**同步 `NGTCP2_PIN_COMMIT`（钉 commit 防 tag 漂移/投毒）；
2. 核对 [binding.zig](../../src/engine/ngtcp2/binding.zig) 的 C API 与 `callbacks.zig`/`engine.zig` 里 `c.ngtcp2_*` 调用签名；
3. 全量 `zig build test -Dengine=hybrid` + `./scripts/ci_gate.sh`；
4. 下游 `downstream-contract`（zlcore/zlstack-abi）绿。

### 让 QPACK 动态表上线

数据结构与指令解析已在 [qpack_dyn.zig](../../src/http3/qpack_dyn.zig) 落地，未接主路径。上线需：Section Prefix Base 计算 + encoder/decoder stream 反馈闭环，然后把 `server.zig` 的 `SETTINGS_QPACK_MAX_TABLE_CAPACITY` 从 0 调回 4096，并解除 `decodeHeaders` 对 `10xxxxxx`/`0100xxxx` 的 fail-closed（[07](07-QPACK-Huffman.md) §5）。

## 4. 测试分层

- **单元/协议回归**：顶层静态测试共 **314 个命名 + 5 个匿名 = 319**（2026-12-31 源码核查），`zig build test`；
- **专项门禁**：`-Dtest-filter="QPACK"`（99 项全表 roundtrip + 前缀边界）、`-Dtest-filter="Huffman"`（RFC 7541 向量 + 填充合法性）——CI 第 3、4 阶段单列，失败信号更清晰；
- **native 协议测试**：`engine/native/` 内约 135 个引擎测试，覆盖乱序/重排、丢包/PTO、密钥更新与模糊输入；
- **已知向量**：crypto_provider 含 RFC 9001 Appendix A KAT、NIST SP 800-38D、与 `std.crypto` 差分；
- **边界审计**（非测试但同等重要）：加密/依赖边界、配置接线、格式、ReleaseFast、可移植性——见 [09](09-Building-and-Testing.md) §2 九阶段。

下一步阅读：[13-Security-and-Boundaries.md](13-Security-and-Boundaries.md)。

> 协议合规与实现边界（RFC 覆盖矩阵、对端行为矩阵）见 [14-Protocol-Compliance.md](14-Protocol-Compliance.md)。
