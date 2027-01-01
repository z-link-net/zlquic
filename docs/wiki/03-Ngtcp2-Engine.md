# 03 · QUIC 引擎：trait 抽象与 ngtcp2 实现

> ⚠️ **状态：hybrid 回退路径。** 默认引擎是自研 native（[src/engine/native/](../../src/engine/native/)，见 [00-Home](00-Home.md)）；本文描述 ngtcp2 引擎，仅在 `-Dengine=hybrid|both` 时编入。ngtcp2 以兼容性维护为主；H3 服务端 0-RTT、推送、优先级与 RFC 9220 隧道已与 native 对齐（[h3_support.zig](../../src/engine/ngtcp2/h3_support.zig)）。

## 1. 引擎抽象 `QuicEngine`

定义：[src/engine/trait.zig](../../src/engine/trait.zig)。zlcore 通过这一统一句柄驱动 QUIC，与具体引擎实现解耦。

VTable 共 5 个方法：`deinit` / `createConnection(ConnectionId)` / `closeConnection(ConnectionId)` / `onUdpPacket(data, RemoteAddr)` / `getConnectionStats(ConnectionId) → ?Stats`。

trait 同时定义引擎与 provider 共用的基础类型：

- `ConnectionId`：定长 20 字节 + len（RFC 9000 §5.1.1 上限），Wyhash 哈希、`eql`/`copy`/`slice`，配套 `ConnectionIdContext` 可直接作 HashMap 键；
- `AddrFamily` / `RemoteAddr`：IPv4 的 `ip` 为**主机字节序** u32（历史约定），IPv6 的 `ip6` 为**网络字节序** 16 字节；`family` 默认 `.ipv4` 保证老字面量兼容。辅助方法 `ipv4Host()`、`ipv4NetOrder()`（与 zlcore PeerAddr/firewall 的网络序口径对齐，内部 `@byteSwap`）、按 family 分支的 `eql`；
- `Stats`：bytes/packets 收发、retransmissions、min_rtt/smoothed_rtt。

> 当前状态（2026-12-31）：IPv4/IPv6 双栈地址字段已贯穿；native 与 hybrid/ngtcp2 的请求可携带 IPv6 对端地址（`peer_ip6`/`peer_is_v6`），hybrid 回调已补齐 IPv6 地址传递与 0-RTT 密钥清理（commit `d75b0e3`）。仍保留 README 的地址族/配置覆盖限制说明。

## 2. ngtcp2 C 绑定与日志桥接

- [src/engine/ngtcp2/binding.zig](../../src/engine/ngtcp2/binding.zig)：`@cImport` 仅引入 ngtcp2.h 与系统 socket 头，**不引入任何 openssl 头**（加密边界由 CI 门禁静态审计）。
- [src/engine/ngtcp2/log_helper.c](../../src/engine/ngtcp2/log_helper.c) / [log_helper.h](../../src/engine/ngtcp2/log_helper.h)：ngtcp2 的 `settings.log_printf` 是 C 变参函数，Zig 无法安全接续 varargs，故在 C 侧 `vsnprintf` 展开成整行后回调 Zig 导出的 `zlquic_ngtcp2_log_sink`。仅当环境变量 `ZLQUIC_NGTCP2_LOG` 置位时才挂上（engine 内 `ngtcp2LogEnabled()` 首次读取后缓存，热路径不重复读环境）。
- hybrid 构建（需显式 `-Dengine=hybrid`）下 [build.zig](../../build.zig) 链接系统库 `ngtcp2` 并编译 `log_helper.c`；默认 `-Dengine=native`（自研纯 Zig 栈）不链接 ngtcp2、不编入 log_helper.c，根模块为 `lib_native.zig`，`engine.ngtcp2` 退化为空结构（能力标志 `has_ngtcp2_engine=false`）。

## 3. 加密回调适配层

定义：[src/engine/ngtcp2/crypto.zig](../../src/engine/ngtcp2/crypto.zig)。把 ngtcp2 的加密回调全部转接到 `CryptoProvider`：

| 回调/函数 | 行为 |
|-----------|------|
| `encryptCallback` / `decryptCallback` | 经 `AeadCtxWrapper`（内含 provider 句柄）调用 `aeadEncrypt` / `aeadDecrypt` |
| `hpMaskCallback` | 经 `HpCtxWrapper` 调用 `hpMask` |
| `deleteCryptoAeadCtxCallback` / `deleteCryptoCipherCtxCallback` | 销毁包装上下文；wrapper 用 C `malloc` 分配（ngtcp2 删除回调里没有 Zig allocator） |
| `createAeadCtx(provider, key, is_encrypt)` | 3 参兼容 API，当前固定按 `aes_128_gcm` 建 16B 密钥上下文 |
| `createAeadCtxAlgo(..., algo)` | 4 参主 API：严格按 `key.len` 与算法配对校验（128→16B，256/ChaCha→32B），不匹配返回 null（fail-closed，防止协商 AES-256 却用 16B key） |
| `createHpCtx` | 经 provider 创建 HP 上下文并包装成 ngtcp2 `crypto_cipher_ctx` |

AES-256/ChaCha20 端到端生效依赖 zlcore TLS 层先协商并派生 32B key（`CipherSuite` 已预留通道）。

## 4. Ngtcp2Engine 主体

定义：[src/engine/ngtcp2/engine.zig](../../src/engine/ngtcp2/engine.zig)（约 1,930 行）与 [callbacks.zig](../../src/engine/ngtcp2/callbacks.zig)（约 820 行），是 hybrid 路径的核心模块。

### 4.1 构造与 provider 注入

- `initWithCrypto(allocator, config, crypto_provider)`：创建引擎，按 `config.local_port` 预生成端口感知的 H3 响应模板集（`h3_tpl`），`@memset` 清零全部回调后注册 **18 个** ngtcp2 回调：
  - 核心加密：`recv_crypto_data`、`encrypt`、`decrypt`、`hp_mask`、`recv_client_initial`、`update_key`；
  - 流：`recv_stream_data`、`stream_open`、`stream_close`；
  - 连接 ID：`rand`、`get_new_connection_id`、`remove_connection_id`；
  - 握手/版本：`handshake_completed`、`version_negotiation`、`recv_stateless_reset`；
  - 清理/路径：`delete_crypto_aead_ctx`、`delete_crypto_cipher_ctx`、`get_path_challenge_data`。
- `init(allocator, config)`：默认构造器，内部自建并持有 `DefaultCryptoProvider`（测试/独立运行用）。
- `setTlsHandshakeProvider(provider)`：注入 TLS 握手提供者；**未注入时握手不会完成**（回调处打限流日志 `[H3_HANDSHAKE] no tls provider`）。
- `setHttp3Dispatcher(dispatcher)`：注入业务侧请求调度器（`{ ctx, dispatch_fn }`），协议帧与业务路由解耦；未注册时引擎不代替业务作答，直接判 501 并计 `h3_no_dispatcher`。
- `quicEngine()`：打包成 trait 层的 `QuicEngine` 句柄。

### 4.2 连接上下文与路径

`ConnectionContext`（每连接）持有 ngtcp2 `conn`、`quic_conn: *Connection`、`RemoteAddr`、路径（`ngtcp2_path`，`initNgtcp2Path` 按 family 填 `sockaddr_in`/`sockaddr_in6` 于 128 字节 `SockRaw` 存储）、QPACK 控制/编解码流打开标志、`max_client_request_id`、`goaway_sent`/`drain_floor_id` 等。上下文经 `std.heap.MemoryPool` 池化分配。

### 4.3 收包与 Stateless Reset

- `ingestPacket(data, addr)`：查找/新建连接，喂给 `ngtcp2_conn_read_pkt`，返回关联到的连接上下文；`onPacketIngest` 是其上层的"收完即驱动发送"便捷入口（泛型 sender）。
- **建连安全门（RFC 9000 §14.1）**：对未知 CID 的报文，仅当 `data.len ≥ 1200` 且为 Long-Header Initial（`b0&0x80≠0` 且 `b0&0x30==0`）才允许 `createConnectionCtx` 新建连接；非 Initial 或 <1200 的残缺 Initial 直接静默丢弃（返回 null、不分配），从源头消除"用伪造源地址灌 Initial 撑爆连接表"的内存耗尽攻击。连接数达 `config.max_connections` 时返回 `error.ConnectionTableFull`，不再建连。报文源地址与已登记 `remote_addr` 不一致时按 RFC 9000 §9 迁移跟随新路径重登记 reset token。
- `lookupConnection(data)`：按报文中的 DCID 匹配活跃连接。
- 无法关联的报文：若来源地址在 `reset_registry`（地址 → 本端发放的 token，RFC 9000 §10.3）中命中，`buildStatelessReset` 用 `ngtcp2_pkt_write_stateless_reset` 组包回注复位报文；只登记过的地址才回注，避免对任意源地址滥发。已关闭连接的 token 进入 1024 槽环形墓碑缓存（`MAX_RESET_TOMBSTONES`），供死连接继续应答。
- 收到对端 Stateless Reset（`recvStatelessResetCallback`）：视为"对端已丢弃该连接"的确定信号，显式失败销毁连接，而不是继续 PTO 重传。

### 4.4 握手数据路径（recvCryptoDataCallback）

按加密级别分三段，对应 RFC 9001 §4.2 流程：

1. `INITIAL` 级收到 ClientHello → `TlsHandshakeProvider.processClientHello`（服务端 TP 由 `encodeTransportParams` 经 ngtcp2 端点编码器生成，避免手工编码错误；客户端 TP 由 `extractClientTransportParams` 从扩展 0x0039 提取）→ 提交 ServerHello 到 INITIAL、EE+Cert+CV+Finished 到 HANDSHAKE，并安装握手密钥；
2. `HANDSHAKE` 级收到 Finished → `processClientFinished` 产出 1-RTT 密钥，安装应用密钥；
3. `1RTT` 级 CRYPTO 数据 → 交应用层处理。

`handshakeCompletedCallback` 以 ngtcp2 的判定为权威再兜一次状态跃迁，保证 `Connection.state` 一定进入 `established`。`versionNegotiationCallback` fail-closed：本引擎只以 `NGTCP2_PROTO_VER_V1` 建连且未宣告 available_versions，一旦触发说明对端要求版本协商而本端无法提供对应密钥，继续跑会静默损坏连接，故把错误抛回 ngtcp2 销毁连接。

`recvClientInitialCallback` 通过 `CryptoProvider` 派生 Initial Secrets（用毕 `defer secureClear()`），再创建 rx/tx 的 AEAD 与 HP 上下文，设置 `global_initial_crypto_ctx`（AEAD `max_overhead = 16`）并调用 `ngtcp2_conn_install_initial_key` 安装到 ngtcp2；任一步失败返回 `NGTCP2_ERR_CALLBACK_FAILURE`（fail-closed，不带着错误密钥继续跑）。

### 4.5 密钥更新与 1-RTT

`updateKeyCallback`（RFC 9001 §6）：用 `AppSecrets.app_tx_secret/app_rx_secret` 走 `hkdfExpandLabel("quic ku")` 轮换 1-RTT AEAD/HP 密钥，换钥缓冲 `KeyMaterial`（key 容量 32B + iv 12B）用毕 `secureClear`。报文保护密钥容量上限由全局 `global_initial_crypto_ctx` 设定：`max_encryption = 2^23`、`max_decryption_failure = 2^52`。

### 4.6 TX 驱动与批量发送

- `driveConnectionTx(ctx, sender)`：单连接一轮最多打包 `config.max_tx_burst`（默认 256）个数据报；`flushTxPackets` 一次 `sendmmsg` 最多带 `TX_PKT_BATCH = 64` 个报文（每槽 `TX_PKT_SIZE = 1500` 字节），与底层 SHM 批量契约 64 对齐；
- sender 为泛型：有批量接口走 `sendBatch`（契约：返回值即已投递数量）；老 sender 只有 `sendToAddr/sendTo` 时逐个发送，`WouldBlock` 收敛为"短返回"（连接留在队列下轮续发），其余错误原样上抛并逐连接隔离（`tx_send_failed`），单连接故障不拖垮本轮其余连接；
- `driveAllTx(sender)`：只遍历 `tx_pending_conns` 活跃队列；`markTxBusy` 入队失败计入 `tx_mark_dropped`（降级必须可观测）。

### 4.7 定时器与超时扫描

`getExpiry` / `handleExpiry` / `checkAndHandleAllExpiries(sender)` 处理 PTO 探测重传、空闲关闭、closing→draining 跃迁与销毁；`getEarliestExpiry` 供事件循环计算下一次唤醒时刻。待检查连接由 `ingestPacket` 入队 `expiry_pending_conns`，避免全量遍历；单轮关闭批次有上限，超出部分顺延下一轮（计入 `expiry_close_deferred`），防超时长尾阻塞本轮发送。

时间戳来源统一为 `nanoTimestamp()`（`CLOCK_MONOTONIC`，换算为 `ngtcp2_tstamp`）；每连接 `getMonotonicTs()` 返回 `max(now, ctx.last_ts)` 并回写 `last_ts`——**钳位保证 ngtcp2 永不见时间倒退**（同一轮多次取值、或线程调度抖动出现微倒退时，避免虚假 PTO 重传与"立即到期"误判）；`checkAndHandleAllExpiries` 若传入外部 `now_ts` 也经 `@max(now_ts, last_ts)` 取上界。

### 4.8 HTTP/3 流水线（引擎内嵌）

`processConnectionHttp3Streams(ctx)`：从连接的 H3 活跃流双缓冲快照取流 ID → `parseRequest` → 新连接首轮确保控制流 / QPACK encoder / decoder 三条单向流打开（`ensureQpackSenderStreams`、`openUniStreamWithType`；服务端 SETTINGS 含 `ENABLE_CONNECT_PROTOCOL`）→ 命中 dispatcher 生成响应或按模板回 200/404 → 写入流缓冲并提交 FIN。`h3_support.zig` 对齐扩展能力：控制流增量消费 SETTINGS/`MAX_PUSH_ID`/`PRIORITY_UPDATE`，响应 `Link: rel=preload` 生成 `PUSH_PROMISE` + Push 流，TX 按 urgency/incremental 排序，`Response.tunnel` 流增量剥离 DATA 帧并经 `Http3Dispatcher.tunnel` 回调交付（含 reset/end 传播）；`recvCryptoDataCallback` 在 `early_data_accepted` 时安装 0-RTT 密钥并提交 `NewSessionTicket`。解析失败两类处置（`parseErrorIsIncomplete`）：数据未收全（分包/FIN 未到）等下一轮；结构违例或 FIN 后仍失败立即回 400（`h3_malformed_request`）。详见 [06-HTTP3.md](06-HTTP3.md)。

### 4.9 优雅停机（GOAWAY）

`beginDrain()`：向每条已建立连接的控制流写 GOAWAY，宣告 `goawayAdvertisedId`（已受理最大客户端请求流 ID + 4，一个都没受理过宣告 0，RFC 9114 §5.2），置 `drain_floor_id`；停机期间落在该 ID 及以上的新请求拒答（`h3_rejected_draining`）。返回值 = 实际发出 GOAWAY 的连接数。

### 4.10 可观测性

`EngineCounters` 16 个只增计数器（stateless_reset 发送/跳过/接收/重绑定失败、TX 队列丢弃/发送失败/阻塞、超时标记丢弃/顺延、H3 畸形请求/无 dispatcher/响应不可用/写失败/头部超限/拒答/GOAWAY 发送）；`noteDrop` 首次及此后每 1024 次打一条 warn（既不刷屏也不静默）。对端可触发的日志站点各配独立 `LogThrottle`（`PeerLogThrottles`，13 个站点），A 站点的洪水不能吞掉 B 站点的首条告警。

`getConnectionStats` 从 `ngtcp2_conn_info` 拉取 latest/min/smoothed RTT、cwnd 等；`Stats.retransmissions` 为 `bytes_in_flight / MTU` 的上界近似（ngtcp2 conn_info 未暴露精确重传计数）。

### 4.11 配置映射 `applyConfig`

把 `QuicConfig` 统一映射到 `ngtcp2_settings` / `ngtcp2_transport_params`，服务端与客户端共用同一份映射（历史上两条路径各写一遍导致字段漂移）：

- settings：`handshake_timeout`、`initial_rtt`、`ack_thresh`（= `ack_frequency`）、`max_window` / `max_stream_window`（接收侧流控窗口自动收敛上限，取 `initial_max_data` / `initial_max_stream_data_bidi_remote`）、`max_tx_udp_payload_size`（= `initial_ptu`）、`cc_algo`、`log_printf`（环境变量开关）、`no_pmtud`（= `!enable_pmtud`）+ `pmtud_probes = {1252, 1452, 1972, 4096, 8192}`（文件级常量：ngtcp2 只存指针，栈数组会悬垂）；
- params：`initial_max_streams_bidi/uni`、`initial_max_stream_data_*`、`initial_max_data`、`max_idle_timeout`、`active_connection_id_limit`、`max_ack_delay`、`ack_delay_exponent`、`max_udp_payload_size`（= `max_ptu`，此前误用 `initial_ptu`；等于宣告本端 RX 通道的真实单报文上限）、`disable_active_migration`（= `!enable_connection_migration`）、stateless_reset token（`enable_stateless_reset` 时发放并登记）。

明确**不宣告** `max_datagram_frame_size`：RFC 9221 DATAGRAM 需要 `recv_datagram`/`send_datagram` 回调与写接口，本引擎全部未实现，宣告能力大于实现能力会让对端合法地发出无法处理的帧。

字段级 24 字段接线全表见 [08-Config-Errors-Logging.md](08-Config-Errors-Logging.md) §1。

## 5. 事件循环集成契约（zlcore 侧）

```
loop:
  n = transport.recvBatch(views)        # 或 provider 零拷贝单包
  for each view: engine.onPacketIngest(view.data, view.toRemoteAddr(), transport)
  engine.driveAllTx(transport)
  engine.checkAndHandleAllExpiries(now, transport)
  transport.flushTx()                   # 用户态后端 eventfd 通知
```

调试开关：环境变量 `ZLQUIC_NGTCP2_LOG` 打开 ngtcp2 协议层日志（桥接见 §2）。

下一步阅读：[04-Connection-and-Stream.md](04-Connection-and-Stream.md)。
