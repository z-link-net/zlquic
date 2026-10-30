# 12 · 源码地图与维护指南

维护者视角：每个文件"管什么、有多大、动它要连带改什么"。行数取自 `wc -l`（不含空行噪声的真实文件长度），用于判断改动半径。

## 1. 文件职责与规模（src/）

| 文件 | 行数 | 职责 | 改它时的连带点 |
|------|------|------|----------------|
| [lib.zig](../../src/lib.zig) | 59 | 模块入口，按命名空间 re-export；`test{ refAllDecls }` 逐文件强制入编 | 新增/删除模块要同步导出与 test 引用 |
| [config.zig](../../src/config.zig) | 187 | `QuicConfig`（24 字段）+ `validate()` + 8 测试 | 见 §3"加配置旋钮" |
| [crypto_provider.zig](../../src/crypto_provider.zig) | 956 | CryptoProvider VTable(10) + `deriveInitialSecrets` + `DefaultCryptoProvider` + KAT | 加密边界，禁引入 OpenSSL |
| [transport_provider.zig](../../src/transport_provider.zig) | 178 | TransportProvider VTable(5+5) + `UdpDatagram`/`BatchMsg`/`RemoteAddr` | 可选方法为 null 时的降级路径 |
| [tls_provider.zig](../../src/tls_provider.zig) | 212 | TlsHandshakeProvider VTable(4) + CipherSuite/ServerFlight/AppSecrets | `secureClear` 清零纪律 |
| [transport.zig](../../src/transport.zig) | 629 | 原生 UDP：双栈、SO_REUSEPORT、sendmmsg/recvmmsg、errno 分类 | 与 provider 模式保持入口对称 |
| [errors.zig](../../src/errors.zig) | 114 | `QuicError`（37 成员，enum(u64)）+ `description()` | 线格式错误码，改动影响互操作 |
| [logging.zig](../../src/logging.zig) | 126 | 分级日志 + `LogThrottle`（对端可触发限流） | 新增对端可触发日志站点须挂限流器 |
| [engine/trait.zig](../../src/engine/trait.zig) | 204 | QuicEngine VTable + ConnectionId/RemoteAddr/Stats | 引擎抽象，跨后端稳定面 |
| [engine/ngtcp2/engine.zig](../../src/engine/ngtcp2/engine.zig) | 2789 | ngtcp2 引擎主体：18 回调、applyConfig、事件循环、GOAWAY | 最大文件，见 §2 |
| [engine/ngtcp2/binding.zig](../../src/engine/ngtcp2/binding.zig) | 17 | `@cImport` ngtcp2.h（不含 OpenSSL） | 版本升级时核对 C API |
| [engine/ngtcp2/crypto.zig](../../src/engine/ngtcp2/crypto.zig) | 344 | ngtcp2 加密回调 → CryptoProvider 适配 | 只转发，不含算法 |
| [quic/connection.zig](../../src/quic/connection.zig) | 613 | 连接状态机(6 态)、定时器、H3 pending 双缓冲 | — |
| [quic/stream.zig](../../src/quic/stream.zig) | 643 | 流：inline 快路径 + 乱序重组 + 流控校验 | — |
| [http3/server.zig](../../src/http3/server.zig) | 1368 | H3 服务端：帧编解码、parseRequest 防线、响应模板 | 见 [06](06-HTTP3.md) |
| [http3/client.zig](../../src/http3/client.zig) | 259 | H3 客户端：请求编码/响应解析/流初始化 | — |
| [http3/qpack.zig](../../src/http3/qpack.zig) | 888 | QPACK 静态表(99)+编解码 | 与 huffman/qpack_dyn 协同 |
| [http3/qpack_dyn.zig](../../src/http3/qpack_dyn.zig) | 337 | QPACK 动态表状态机（**尚未接主路径**） | 上线时改 SETTINGS 宣告 |
| [http3/huffman.zig](../../src/http3/huffman.zig) | 403 | Comptime Trie + FAST_ROOT + 填充校验 | — |

合计约 **10,300 行**，`engine.zig` 与 `server.zig` 两文件占约 40%，是改动半径最大、最需要回归覆盖的两处。

## 2. 引擎主文件（engine.zig）内部分区

按符号顺序：`KeyMaterial`（安全清零）→ `ConnectionContext`（rx/tx AEAD·HP 上下文、ch_buf、path）→ `Ngtcp2Engine`：构造（`initWithCrypto` 注册 18 回调 / `init` 自带 DefaultCryptoProvider）→ 句柄（`quicEngine`）→ RX（`ingestPacket`/`onPacketIngest`）→ TX（`writePacket`/`driveConnectionTx`/`driveAllTx`）→ 定时器（`getExpiry`/`handleExpiry`/`checkAndHandleAllExpiries`/`getEarliestExpiry`）→ H3（`processConnectionHttp3Streams`）→ 停机（`beginDrain`）→ `applyConfig` → 各 `*Callback`。计数器 `EngineCounters(16)` 与 `PeerLogThrottles(13)` 挂在引擎上。

## 3. 常见维护任务清单

### 加一个配置旋钮（QuicConfig 新字段）

必须走完四步，否则 CI 第 6 阶段 `check_config_wiring.py` 判哑火配置红（[09](09-Building-and-Testing.md) §4）：

1. `config.zig` 加字段 + 默认值（[08](08-Config-Errors-Logging.md) §1）；
2. 如需边界，加进 `validate()` 并补一个分支测试；
3. `engine.zig` 的 `applyConfig` 把它接到 `ngtcp2_settings`/`ngtcp2_transport_params`/回调——**没有旋钮可接就別加**；
4. 跑 `python3 scripts/check_config_wiring.py` 确认出现 `.字段名` 读取点。

### 加一条对端可触发的日志

任何"畸形报文/握手失败/不支持版本"路径上的日志都必须过 `LogThrottle`（[08](08-Config-Errors-Logging.md) §3），否则等于把日志 IO 交给对端定价。引擎侧每站点独立实例（`PeerLogThrottles`）。

### 升级 ngtcp2

1. 改 [scripts/install_ngtcp2.sh](../../scripts/install_ngtcp2.sh) 的 `NGTCP2_VERSION` **且**同步 `NGTCP2_PIN_COMMIT`（钉 commit 防 tag 漂移/投毒）；
2. 核对 [binding.zig](../../src/engine/ngtcp2/binding.zig) 的 C API 与 `engine.zig` 里 `c.ngtcp2_*` 调用签名；
3. 全量 `zig build test` + `./scripts/ci_gate.sh`（第 8 阶段 ReleaseFast 单独验）；
4. 下游 `downstream-contract`（zlcore/zlstack-abi）绿。

### 让 QPACK 动态表上线

数据结构与指令解析已在 [qpack_dyn.zig](../../src/http3/qpack_dyn.zig) 落地，未接主路径。上线需：Section Prefix Base 计算 + encoder/decoder stream 反馈闭环，然后把 `server.zig` 的 `SETTINGS_QPACK_MAX_TABLE_CAPACITY` 从 0 调回 4096，并解除 `decodeHeaders` 对 `10xxxxxx`/`0100xxxx` 的 fail-closed（[07](07-QPACK-Huffman.md) §5）。

## 4. 测试分层

- **单元/协议回归**：共 100 个 `test`（99 具名 + 1 匿名冒烟块），`zig build test`；
- **专项门禁**：`-Dtest-filter="QPACK"`（99 项全表 roundtrip + 前缀边界）、`-Dtest-filter="Huffman"`（RFC 7541 向量 + 填充合法性）——CI 第 3、4 阶段单列，失败信号更清晰；
- **已知向量**：crypto_provider 含 RFC 9001 Appendix A KAT、NIST SP 800-38D、与 `std.crypto` 差分；
- **边界审计**（非测试但同等重要）：加密/依赖边界、配置接线、格式、ReleaseFast、可移植性——见 [09](09-Building-and-Testing.md) §2 九阶段。

下一步阅读：[13-Security-and-Boundaries.md](13-Security-and-Boundaries.md)。

> 协议合规与实现边界（RFC 覆盖矩阵、对端行为矩阵）见 [14-Protocol-Compliance.md](14-Protocol-Compliance.md)。
