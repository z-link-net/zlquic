# 14 · 协议合规与实现边界

本页把"支持哪些协议、实现到什么程度、哪些明确没做"讲清楚——用于互操作评估、能力宣告核对与选型判断。所有结论均可回到源码。

## 1. 协议版本

- **仅 QUIC v1**（native: `packet.QUIC_VERSION_V1`；hybrid: `NGTCP2_PROTO_VER_V1`）。native 只处理 v1 报文；hybrid 的版本协商回调收到非 v1 请求时记 `[QUIC_VERSION_NEGOTIATION_UNSUPPORTED]` 并终止该连接——**不支持 QUIC v2 / 任何 draft**。落地点：[native/connection.zig](../../src/engine/native/connection.zig) / [ngtcp2/engine.zig](../../src/engine/ngtcp2/engine.zig)。
- TLS 1.3（RFC 8446）本身**不由 zlquic 实现**：握手交 `TlsHandshakeProvider`，加密原语交 `CryptoProvider`（见 [02-Provider-Interfaces.md](02-Provider-Interfaces.md)）。

## 2. RFC 覆盖矩阵

| RFC | 主题 | 实现程度 | 落地点 |
|-----|------|----------|--------|
| RFC 9000 | QUIC 传输 | ✅ 默认 native 引擎承担：连接 ID、流、流控、路径校验、连接迁移(§9, 可关)、空闲超时；hybrid 经 ngtcp2 承担（含无状态复位/版本协商） | [native/connection.zig](../../src/engine/native/connection.zig) / [quic/connection.zig](../../src/quic/connection.zig) |
| RFC 9001 | TLS 与密钥 | ✅ Initial Secrets 本端派生；1-RTT 密钥轮换(§6) 由 native `key_update.zig` / hybrid `updateKeyCallback` 承担；AEAD/HKDF/HP 委托 provider | [key_update.zig](../../src/engine/native/key_update.zig) / [crypto_provider.zig](../../src/crypto_provider.zig) |
| RFC 9002 | 丢包与拥塞 | ✅ 默认 native `recovery`/`congestion`/`retransmit` 承担；hybrid 由 ngtcp2 承担（PTO、拥塞控制算法选择） | [native/recovery.zig](../../src/engine/native/recovery.zig) / ngtcp2 |
| RFC 9114 | HTTP/3 | ✅ 服务端 + 客户端：帧编解码、SETTINGS、控制流、GOAWAY(§5.2)；**不实现 Push** | [server.zig](../../src/http3/server.zig) / [client.zig](../../src/http3/client.zig) |
| RFC 9204 | QPACK | ⚠️ **仅静态表**（99 项）；动态表已实现但未接主路径，宣告 capacity=0 | [qpack.zig](../../src/http3/qpack.zig) / [qpack_dyn.zig](../../src/http3/qpack_dyn.zig) |
| RFC 7541 | HPACK Huffman | ✅ 头部字符串的 Huffman 编解码 + 填充校验 | [huffman.zig](../../src/http3/huffman.zig) |
| RFC 9218 | 可扩展优先级 | ✅ `PRIORITY_UPDATE`(request/push) 解析与编码（结构化字段文本） | [server.zig](../../src/http3/server.zig) `parsePriorityUpdate` |
| RFC 8941 | 结构化字段 | ✅ 仅用于优先级字段值解析 | [server.zig](../../src/http3/server.zig) `parsePriorityFieldValue` |
| RFC 9221 | QUIC DATAGRAM | ❌ **未实现**，且显式**不宣告** `max_datagram_frame_size` | 见 §4 |

## 3. 已落地特性（可核对）

| 特性 | 依据 |
|------|------|
| 无状态复位（RFC 9000 §10.3） | `ResetRegistry`（对端地址→token）+ 墓碑环缓存 + `buildStatelessReset`；`config.enable_stateless_reset`（默认 true） |
| 连接迁移（RFC 9000 §9） | `params.disable_active_migration = enable_connection_migration ? 0 : 1`（默认允许）；路径迁移时 reset token 重绑定 |
| 密钥轮换（RFC 9001 §6） | native `key_update.zig` 安装新 1-RTT 密钥；hybrid 经 `updateKeyCallback` |
| PMTUD | hybrid：`config.enable_pmtud`（默认 false）→ `settings.no_pmtud` 取反 + `PMTUD_PROBE_SIZES={1252,1452,1972,4096,8192}`；native 当前不主动探测 |
| 版本协商 | hybrid：`versionNegotiationCallback` 为新版本装 Initial 密钥，非 v1 拒绝；native 仅处理 v1 |
| HTTP/3 GOAWAY 优雅停机 | `beginDrain`（幂等）+ `drain_floor_id` 冻结受理下界，`stream.id >= floor` 的新请求拒答 |
| CONNECT 方法 | `parseRequest` 允许省略 `:path`/`:scheme`（RFC 9114 §4.3.1） |
| Retry | hybrid 由 ngtcp2 内部处理；native 在 `connection`/`packet` 中处理 |

## 4. 明确未实现 / 降级项

| 项 | 状态 | 原因 / 影响 | 位置 |
|----|------|-------------|------|
| **DATAGRAM（RFC 9221）** | 未实现 | 缺 `recv_datagram/send_datagram` 回调与写接口；**绝不宣告** `max_datagram_frame_size`（宣告能力 > 实现能力是互操作硬伤）。测试断言该值为 0 | [ngtcp2/engine.zig](../../src/engine/ngtcp2/engine.zig) `applyConfig` |
| **0-RTT / early data** | 服务端已实现（native + hybrid/ngtcp2） | native 服务端解析 0-RTT 长头并安装 early key；hybrid 回调在 `early_data_accepted` 时调用 `ngtcp2_conn_install_0rtt_key` 并提交 `NewSessionTicket` 到 1-RTT CRYPTO；`zero_rtt.zig` 死模块仍保持移除（逻辑在引擎内） | [native/connection_handshake.zig](../../src/engine/native/connection_handshake.zig)、[ngtcp2/callbacks.zig](../../src/engine/ngtcp2/callbacks.zig) |
| **HTTP/3 Push / 优先级 / 隧道** | 服务端已实现（native + hybrid/ngtcp2） | 控制流增量消费 `MAX_PUSH_ID`、`PRIORITY_UPDATE_REQUEST/PUSH`、`SETTINGS`；响应 `Link: rel=preload` 触发 `PUSH_PROMISE` + Push 流；TX 按 RFC 9218 优先级排序；hybrid 经 [ngtcp2/h3_support.zig](../../src/engine/ngtcp2/h3_support.zig) 对齐隧道 DATA 帧剥离与重置传播（本仓客户端不处理服务端推送） | [server_control.zig](../../src/http3/server_control.zig)、[h3_support.zig](../../src/engine/ngtcp2/h3_support.zig) |
| **QPACK 动态表** | 部分 | 数据结构+指令解析已落地，未接请求解码主路径；宣告 `qpack_max_table_capacity=0`、`QPACK_BLOCKED_STREAMS=0`。对端若发 `10xxxxxx`/`0100xxxx` 本端 fail-closed | [06](06-HTTP3.md) §1 / [07](07-QPACK-Huffman.md) §5 |
| **QUIC v2 / draft** | 不支持 | 两个引擎都只处理 QUIC v1 | §1 |
| **原生纯 Zig 引擎** | 已落地（默认） | `-Dengine=native`（默认）使用自研纯 Zig 引擎（`lib_native.zig`）；`-Dengine=hybrid` 回退 ngtcp2 | [09](09-Building-and-Testing.md) §1 |

## 5. "如实宣告"原则

能力宣告必须 ≤ 实际实现，宁可少宣告也不能多发能力（否则对端合法使用而本端解不出 → 连接被断）：

- SETTINGS 只宣告真实能力：`QPACK_MAX_TABLE_CAPACITY=0`、`QPACK_BLOCKED_STREAMS=0`、`MAX_HEADER_LIST_SIZE=65536`（[06](06-HTTP3.md) §1）；
- 传输参数不宣告未实现的 `max_datagram_frame_size`（RFC 9221）；`max_udp_payload_size` 严格等于 **RX 通道真实单报文上限**（[08](08-Config-Errors-Logging.md) §1）；
- 引擎能力与构建产物一致：默认 `native` 不导出 ngtcp2（`has_ngtcp2_engine=false`），下游（zlcore/zlwebserver）据此编译期门控 hybrid 分支，避免未链接时的定义假可用。

## 6. 互操作提示

- 对端只能走 **QUIC v1**；
- 对端不得使用 QPACK 动态表（本端 capacity=0）；
- 对端不得依赖 DATAGRAM 扩展（后续优先级与验收门槛见 [15-Roadmap.md](15-Roadmap.md)）；
- HTTP/3 服务端不接收 Push/CANCEL_PUSH 语义（识别为控制帧但不消费）。

## 7. 对端行为矩阵（对端宣告/发帧 → 本端反应）

用于互操作排障：给定对端的某种行为，本端的反应是确定的（均源于 `parsePeerControlStream` / `decodeHeaders` / `acceptsFieldSection` / `processConnectionHttp3Streams` / 版本与复位回调）。

### 7.1 HTTP/3 控制流与 SETTINGS

| 对端行为 | 本端反应 |
|----------|----------|
| SETTINGS 帧完整解析 | 采纳 `max_field_section_size`（缺省 65535）/ `max_header_list_size`（缺省 65536）/ `qpack_max_table_capacity`（缺省 0）；`parsed=true`，停止缓存并 `discardRx` 释放缓冲 |
| 类型字节（offset 0）未到齐 | 不缓存后续，等重传补齐 |
| SETTINGS 已到手后对端又开新控制流 | 每端仅允许一条控制流（RFC 9114 §7.2.4.1），后续同类流不再解析，丢弃 |
| 控制流上出现 HEADERS/DATA | 判违例 `malformed` |
| SETTINGS 帧内 varint 残缺 | 判 `malformed`（不当"还没收到"而无限等） |
| 未知 SETTINGS 标识符 | 忽略（RFC 9114 §7.2.4.2，`settings.apply` 的 `else => {}`） |
| 控制流帧结构畸形 | 丢弃 + 限流 warn `h3_peer_ctrl_malformed`，**不断链**（避免畸形帧成远程 DoS 触发点） |

### 7.2 QPACK 头部块

| 对端行为 | 本端反应 |
|----------|----------|
| 请求头用静态表（`11xxxxxx`/`0101xxxx`/`00xxxxxx`） | 正常解码 |
| 请求头用动态表索引 `10xxxxxx` / `0100xxxx` | **fail-closed** `error.InvalidQpackInstruction`（本端宣告 capacity=0 且未接 DynTable） |
| 有表但 dyn_idx 越界/未命中 | `error.InvalidQpackIndex` |
| 静态索引 ≥ 99 | `error.InvalidStaticIndex` |
| 头部块数据不足 | `error.IncompleteHeaderBlock`（归为"未收全"而非结构违例） |

### 7.3 请求帧序 / 体积

| 对端行为 | 本端反应 |
|----------|----------|
| 帧序/超限/伪头部缺失/content-length 矛盾等结构违例 | 400 Bad Request，计 `h3_malformed_request` |
| 仅"还没收全"（未收到 FIN） | 不谎报 400，重新标记下轮等后续（`parseErrorIsIncomplete`） |
| 小请求超 4096B 栈缓冲溢出 | 回退引擎 allocator 重解（OOM 除外） |
| GOAWAY 已发 + `stream.id ≥ drain_floor` | 拒答：503 Service Unavailable，计 `h3_rejected_draining` |
| 未注册 dispatcher | 501 Not Implemented（引擎不代替业务作答），计 `h3_no_dispatcher` |

### 7.4 响应侧对端额度

| 对端宣告 | 本端反应 |
|----------|----------|
| `max_field_section_size` / `max_header_list_size` 装不下待发响应头 | 降级为不带业务头的 **500**（仅 `content-type`），计 `h3_header_limit_exceeded`——避免被严格对端判 `H3_EXCESSIVE_LOAD` 断掉整条连接 |

### 7.5 握手 / 版本 / 复位

| 对端行为 | 本端反应 |
|----------|----------|
| 请求非 v1 版本 | native 仅处理 v1；hybrid `version_negotiation` 回调拒绝并终止连接，限流 warn `[QUIC_VERSION_NEGOTIATION_UNSUPPORTED]` |
| 发来 Stateless Reset | 计 `stateless_reset_recv` +1，限流 warn `[QUIC_RECV_STATELESS_RESET]`（本连接被对端复位） |
| 发 DATAGRAM 帧（RFC 9221） | 本端未宣告 `max_datagram_frame_size`，正常对端不会发；能力未实现，见 §4 |

### 2026-12 新增能力（源码核查）

| 能力 | 状态 | 说明 |
|------|------|------|
| IPv6 对端地址 | 已实现 | native/hybrid 服务端请求携带 `peer_ip6`/`peer_is_v6`；双栈 socket 与连接处理贯通（`d75b0e3`） |
| 弱签名证书拒绝 / X.509 约束 | 已实现 | `x509_constraints.zig` 校验路径长度、KeyUsage/EKU 等；拒绝 SHA-1/SHA-224 弱签名（`fb10200`） |
| 未验证连接上限 | 已实现 | `max_unvalidated_connections` 默认 512，超限驱逐最旧未验证连接（`fb10200`） |
| native send pacing | 已实现 | `enable_pacing=true` / `pacing_burst_packets=1`；关闭时只受 cwnd 门控（`1fe8e2a`） |
| H3 隧道 / 扩展 | 已实现 | native `h3_tunnel.zig`；hybrid `ngtcp2/h3_support.zig` 对齐推送/优先级/隧道 |

下一步阅读：[00-Home.md](00-Home.md)。
