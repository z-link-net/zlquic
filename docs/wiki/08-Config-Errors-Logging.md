# 08 · 配置、错误码与日志

> 通用编写风格见跨仓基线 [docs/coding-conventions.md](../../../docs/coding-conventions.md)；本页只描述 zlquic 的配置、错误码与日志实现。

## 1. QuicConfig（[src/config.zig](../../src/config.zig)）

`QuicConfig` 共 **28 个配置字段**，默认由 native 引擎消费；下表"去向"列描述 hybrid 路径（`engine/ngtcp2` 的 `applyConfig`）的接线细节，native 在 `engine/native/` 内读取同一组字段（流控 → transport params、拥塞/MTU → `congestion`/`packet`、超时 → `recovery` 等）。hybrid 下 **18 个经 `applyConfig` 写入 `ngtcp2_settings` / `ngtcp2_transport_params`**，1 个（`max_connection_id_length`）经 `get_new_connection_id` 回调生效，其余 9 个由引擎内部消费（分组概览见 [03-Ngtcp2-Engine.md](03-Ngtcp2-Engine.md) §4.11）。CI 用 [scripts/check_config_wiring.py](../../scripts/check_config_wiring.py) 做**哑火配置审计**：每个字段必须在 config.zig 之外被读取，否则门禁红。原则：**无旋钮可接的字段应当删除，而不是留着假装可配**（历史上曾有 15 个此类字段：拥塞窗口/pacing/证书路径/DATAGRAM 尺寸等）。

| 分组 | 字段（默认值） | 说明 |
|------|----------------|------|
| 流控制 | `max_streams_bidi/uni` (262144)、`initial_max_stream_data_bidi_local/remote/uni` (16MB)、`initial_max_data` (1GB) | 宣告给对端的额度 |
| 连接参数 | `max_connections` (65536)、`idle_timeout_ms` (30000，0=不宣告)、`keep_alive_interval_ms` (null)、`handshake_timeout_ms` (3000，RFC 9000 §10.4)、`initial_rtt_ms` (2，RFC 9002 §6.2.1；数据中心/100G 局域网设 2ms 使 PTO<6ms 快速重传，消除秒级抖动停顿) | `max_connections` 由 zlcore worker 侧消费 |
| 拥塞控制 | `congestion_control` (`.cubic`，枚举 cubic/reno/bbr 对齐 `ngtcp2_cc_algo`)、`max_tx_burst` (256，单轮 driveConnectionTx 最大数据报数)、`enable_pacing` (true，native send pacing 开关；ngtcp2 内部恒定开启)、`pacing_burst_packets` (1，pacing 门控打开后单轮允许多少 tracked 报文，≥1) | native 关闭 pacing 时不再推进 `next_pacing_ts`，仅受 cwnd 门控 |
| ACK | `ack_delay_exponent` (3)、`max_ack_delay_ms` (1)、`ack_frequency` (2 → `settings.ack_thresh`；native 同时用作 ACK 抽取阈值) | `initial_rtt_ms` 同时用于播种 native RTT 估计器与 PTO |
| 连接 ID | `active_connection_id_limit` (2，RFC 最小 2)、`max_connection_id_length` (8，RFC 9000 §5.1.1 允许 1..=20；接线到 `get_new_connection_id` 回调，默认保持 8 不改现网报文格式) | |
| MTU/PMTU | `initial_ptu` (1472 → 发送上限)、`max_ptu` (1472 → 宣告 `max_udp_payload_size`)、`enable_pmtud` (false → `no_pmtud` 取反 + `pmtud_probes`) | `max_ptu` 必须等于 **RX 通道真实单报文上限**（NIC jumbo + umem chunk + 应用缓冲区三者最小值），而不是链路理论 MTU；原 9000 从未被读取，直接宣告会让对端发出被丢弃的超大报文。上调前先确认接收缓冲尺寸 |
| 抗攻击/迁移 | `enable_stateless_reset` (true)、`enable_connection_migration` (true → `disable_active_migration` 取反) | RFC 9000 §10.3 / §9 |
| 端口 | `local_port` (4433) | 数据面收发与 H3 alt-svc/响应模板的端口基准，必须与实际监听端口一致；TLS 证书路径不在此（加密与握手归 zlcore） |

### 字段接线全表（28 字段 → 去向）

`applyConfig` 是唯一映射点（服务端/客户端共用）。按去向分四类：**params**（宣告给对端的 transport parameters）、**settings**（本端协议栈行为）、**回调**、**引擎内部**（不进 ngtcp2，由引擎自行消费）。

| # | 字段 | 默认 | 去向 | 类别 |
|---|------|------|------|------|
| 1 | `max_streams_bidi` | 262144 | `params.initial_max_streams_bidi` | params |
| 2 | `max_streams_uni` | 262144 | `params.initial_max_streams_uni` | params |
| 3 | `initial_max_stream_data_bidi_local` | 16MB | `params.initial_max_stream_data_bidi_local` | params |
| 4 | `initial_max_stream_data_bidi_remote` | 16MB | `params.initial_max_stream_data_bidi_remote` + `settings.max_stream_window` | params+settings |
| 5 | `initial_max_stream_data_uni` | 16MB | `params.initial_max_stream_data_uni` | params |
| 6 | `initial_max_data` | 1GB | `params.initial_max_data` + `settings.max_window` | params+settings |
| 7 | `max_connections` | 65536 | 引擎连接表上限（`ingestPacket` 建连门） | 引擎内部 |
| 8 | `idle_timeout_ms` | 30000 | `params.max_idle_timeout` | params |
| 9 | `keep_alive_interval_ms` | null | 到点 `ngtcp2_conn_set_keep_alive_timeout` → 自动 PING | 引擎内部 |
| 10 | `handshake_timeout_ms` | 3000 | `settings.handshake_timeout` | settings |
| 11 | `initial_rtt_ms` | 2 | `settings.initial_rtt` | settings |
| 12 | `congestion_control` | cubic | `settings.cc_algo`（cubic/reno/bbr） | settings |
| 13 | `max_tx_burst` | 256 | `driveConnectionTx` 单轮数据报上限 | 引擎内部 |
| 14 | `ack_delay_exponent` | 3 | `params.ack_delay_exponent` | params |
| 15 | `max_ack_delay_ms` | 1 | `params.max_ack_delay` | params |
| 16 | `ack_frequency` | 2 | `settings.ack_thresh` | settings |
| 17 | `active_connection_id_limit` | 2 | `params.active_connection_id_limit` | params |
| 18 | `initial_ptu` | 1472 | `settings.max_tx_udp_payload_size`（发送上限） | settings |
| 19 | `max_ptu` | 1472 | `params.max_udp_payload_size`（接收宣告） | params |
| 20 | `enable_pmtud` | false | `settings.no_pmtud`（取反）+ `pmtud_probes` | settings |
| 21 | `enable_stateless_reset` | true | 门控 reset 回注 + 间接决定 TP token 是否宣告 | 引擎内部 |
| 22 | `enable_connection_migration` | true | `params.disable_active_migration`（取反） | params |
| 23 | `max_connection_id_length` | 8 | `get_new_connection_id` 回调发放 CID 的长度上限 | 回调 |
| 24 | `local_port` | 4433 | `PortTemplates`/alt-svc 端口基准 + 监听一致性 | 引擎内部 |
| 25 | `enable_pacing` | true | native send pacing 开关（ngtcp2 不读取） | 引擎内部 |
| 26 | `pacing_burst_packets` | 1 | native pacing 单轮突发上限（ngtcp2 不读取） | 引擎内部 |
| 27 | `max_unvalidated_connections` | 512 | 未验证地址连接上限（`min(max_connections, max_unvalidated_connections)`） | 引擎内部 |
| 28 | `worker_id` | 0 | 服务端 SCID 首字节槽位标识 | 引擎内部 |

按字段计：**18 个经 `applyConfig`**（其中 12 个写入 params —— #4、#6 还同时写 settings 窗口；另 6 个仅写 settings）、**1 个经回调**（#23）、**9 个引擎内部**（#7/#9/#13/#21/#24/#25/#26/#27/#28），恰好 28。#7/#9/#13/#21/#24 完全不经 `applyConfig` 进 ngtcp2，故 `check_config_wiring.py` 会把它们当作"必须在 config.zig 之外被引擎读取"的重点审计对象。

### `validate()` 校验边界

- `idle_timeout_ms < 2^62 / 10^6`（ms→ns 溢出防护：超限会倒卷成小值让超时形同虚设）；0 合法（不宣告）；
- `max_ack_delay_ms < 2^21`（RFC 9000 §18.2）；`ack_delay_exponent ≤ 8`；`ack_frequency ≥ 1`；`pacing_burst_packets ≥ 1`；`max_unvalidated_connections ≥ 1`；
- `initial_rtt_ms > 0` 且 `handshake_timeout_ms > 0`（RFC 9002 §6.1.1：0 会让 PTO 计算退化）；
- MTU：`initial_ptu ≥ 1200`（RFC 9000 §14.1 首包最小值）、`max_ptu ≥ initial_ptu`、`max_ptu ≤ 65527`；
- `1 ≤ max_connection_id_length ≤ 20`；`active_connection_id_limit ≥ 2`。

违例统一返回 `error.InvalidConfig`，8 个专项测试逐分支锁定。

## 2. QuicError（[src/errors.zig](../../src/errors.zig)）

统一错误码枚举（`enum(u64)`，底层值即 RFC 线格式错误码），`description()` 输出可读字符串：

| 区段 | 数量 | 内容 |
|------|------|------|
| 传输层（RFC 9000 §20.1） | 16 | `no_error` 0x0 … `no_viable_path` 0x10 |
| CRYPTO（RFC 9001 §4.8） | 1 | `crypto_error_tls_alert`（占位 0x01FF；实际使用 `alert_code \| 0x0100`） |
| HTTP/3（RFC 9114 §8.1） | 17 | `h3_no_error` 0x100 … `h3_version_fallback` 0x0110 |
| QPACK（RFC 9204 §4.1.1） | 3 | `qpack_decompression_failed` 0x0200、encoder/decoder stream error |

RFC 9000 §8.1 的 Initial 反放大限制由 ngtcp2 内部在写包时强制执行（`ngtcp2_conn_writev_stream` 的 transmission limit 语义），本文件刻意**不保留**一份"看起来能配但数据路径从不查询"的自建计数器结构。

## 3. 日志（[src/logging.zig](../../src/logging.zig)）

- `LogLevel { debug, info, warn, err }`；`CURRENT_LEVEL` 编译期决定（Debug 模式 debug 起，优化模式 info 起）；
- `log/debug/info/warn/err(component, fmt, args)`：内联分级输出，自动带 `[component]` 前缀，替代散落的 `std.log.print`；
- **`LogThrottle`（对端可触发日志站点的限流器）**：触发频率由对端决定的日志（畸形控制流、不支持的版本、握手失败、发送失败…）不做限流 = 把日志 IO 交给对端定价。规则：计数饱和加（`+|=`，长压测不绕回 0 重开"首条"窗口），**首次 + 此后每 1024 次**（`INTERVAL=1024`）放行一条，行尾附累计值——既不刷屏也不静默。多线程共享时计数是良性竞争，只影响放行时机；引擎侧每站点独立实例，A 站点的洪水不能吞掉 B 站点的首条告警。

### LogThrottle 站点清单

引擎 `PeerLogThrottles` 共 **13 个站点**（字段即站点），均为对端/环境可触发路径：

| 站点字段 | 级别 | 触发场景 | 日志标签 |
|----------|------|----------|----------|
| `sres_entropy` | warn | 熵源不可用，跳过发无状态复位 | `[QUIC_SRES_SKIP]` |
| `sres_write` | warn | `ngtcp2_pkt_write_stateless_reset` 失败 | `[QUIC_SRES_FAIL]` |
| `conn_fatal` | warn | 报文处理返回致命 rv → 销毁连接 | `[QUIC_CONN_FATAL]` |
| `drive_tx_err` | err | TX 驱动 `sender.flush` / `flush_tail` 失败 | `[QUIC_DRIVE_TX_ERR]` |
| `h3_dispatch_err` | err | 业务 `Http3Dispatcher` 抛错（→ 500） | `[PROCESS_H3_DISPATCH_ERR]` |
| `h3_no_tls_provider` | err | `recv_crypto_data` 时未注入 TLS provider | `[H3_HANDSHAKE]` |
| `h3_tp_decode` | err | 预解析对端 transport params 失败 | `[H3_HANDSHAKE]` |
| `h3_set_local_tp` | err | `set_local_transport_params` 失败 | `[H3_HANDSHAKE]` |
| `h3_encode_tp` | err | 编码本端 transport params 失败 | `[H3_HANDSHAKE]` |
| `h3_client_hello` | err | `processClientHello` 失败 | `[H3_HANDSHAKE]` |
| `h3_peer_ctrl_malformed` | warn | 对端控制流帧违例（丢弃不断链） | `[H3_PEER_CTRL_MALFORMED]` |
| `version_unsupported` | warn | 对端请求非 v1 版本 → 拒绝终止 | `[QUIC_VERSION_NEGOTIATION_UNSUPPORTED]` |
| `stateless_reset_recv` | warn | 收到对端发来的 Stateless Reset | `[QUIC_RECV_STATELESS_RESET]` |

此外 provider 侧还有 1 个独立站点：[crypto_provider.zig](../../src/crypto_provider.zig) 的 `entropy_fallback_log`——`getrandom` 失败降级到 splitmix64 时的限流告警（熵降级属可观测安全事件，见 [02](02-Provider-Interfaces.md)）。注：`[H3_HANDSHAKE]` 标签被多个握手站点共用，但它们是**各自独立的限流实例**。

ngtcp2 协议层日志默认关闭（每个事件一行会淹没压测日志），调试开关为环境变量 `ZLQUIC_NGTCP2_LOG`（桥接机制见 [03-Ngtcp2-Engine.md](03-Ngtcp2-Engine.md) §2）。

## 4. lib.zig 的死模块清单

[src/lib.zig](../../src/lib.zig) 注释保留了已删除死模块的记录（无调用方、留着会给出"功能已实现"的错觉）：`retry_buffer.zig`（Retry 由 ngtcp2 内部处理）、`zero_rtt.zig`（无 early data 路径，ngtcp2 侧未开启）、`native_engine.zig`（自研引擎骨架）、`connection_table.zig`（engine 用自身 ConnectionMap）。文档与代码都不应再引用它们。

下一步阅读：[09-Building-and-Testing.md](09-Building-and-Testing.md)。
