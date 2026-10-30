# 04 · QUIC 连接与流

## 1. Connection — 连接对象与状态机

定义：[src/quic/connection.zig](../../src/quic/connection.zig)。

### 1.1 六态状态机（RFC 9000 §5）

`ConnectionState = { initial, handshaking, established, closing, draining, closed }`。

跃迁合法性由纯函数 `isValidTransition(from, to)` 校验（同态视为合法；`closed` 是终态，不允许离开；`initial` 不能直达 `established`）。`transitionTo` 执行跃迁并联动定时器：进入 `closing` 与 `draining` 都设 `now + 3×pto_ns` 的截止时间，进入 `closed` 则清空全部 deadline；非法跃迁返回 `error.InvalidStateTransition`。

### 1.2 数据结构要点

- 身份：`scid` / `dcid`（`trait.ConnectionId`）、`remote_addr`；
- 引擎句柄：`engine_conn: ?*anyopaque`（生产路径为 `*c.ngtcp2_conn`）；
- 流集合：`streams: AutoHashMap(i64, *Stream)`；
- 统计与时间戳：created/last_active（纳秒）、bytes/packets 收发；
- 定时器与 RTT：`idle_timeout_ns`（默认 30s）、`pto_ns`（初始 1s）、`pto_count`、`pto/closing/draining_deadline_ns`、`rtt_ns`（默认 100ms）与 `rtt_var_ns`（50ms）；
- H3：`control_stream_id` / `control_stream_opened`（RFC 9114 §6.2.1）；
- 三条活跃队列（均为 `ArrayListUnmanaged` + O(1) 标志位去重，避免全量遍历 streams）：
  - `closed_stream_ids` —— 待清理的已关闭流；
  - `h3_pending_streams` —— 有待解析 H3 请求的流；
  - `tx_pending_streams` —— 有待发数据的流（`getNextTxStream` 轮转取出并顺手清理无数据流）；
- `user_data`：应用层挂载业务上下文。

### 1.3 H3 快照双缓冲

`drainH3PendingStreams()` 与 `h3_drained_streams` 做缓冲区**交换**而非拷贝：返回的切片在 `finishH3PendingDrain()`（只清 len、保留 capacity 复用）之前有效且只读；调用方必须在所有路径（建议 `defer`）归还，否则下一轮 drain 触发断言。这一设计来自真实缺陷：早期实现"返回 items 后把队列置空"会每轮泄漏一块堆缓冲。

### 1.4 定时器裁决 `handleTimeout(now)`

返回 `TimeoutAction = { none, send_probe, enter_draining, close_idle, destroy_drained }`，按状态分支：

1. `draining`：`draining_deadline`（3×PTO）已过 → 置 closed，返回 `destroy_drained`；
2. `closing`：排空期到期 → 转 `draining` 并设 3×PTO 截止，返回 `enter_draining`；
3. 空闲超时：`now - last_active >= idle_timeout` → 置 closed，返回 `close_idle`；
4. PTO 到期：`pto_count += 1` 后 `schedulePto` 重排，返回 `send_probe`。

PTO 退避：`schedulePto` 按 `pto_ns << min(pto_count, 10)` 指数退避（退避因子封顶 2^10，避免长时间断网后 deadline 溢出）；`cancelPto` 在收到有效 ACK 后清零计数与 deadline。`getExpiry(now)` 返回该连接下一次需要唤醒的最近截止时刻（取空闲/PTO/deadline 三者最早；closed 返回 null），供事件循环计算 epoll 超时。

### 1.5 流生命周期入口

`getOrCreateStream` / `getStream` / `closeStream` / `markStreamClosed`（入 `closed_stream_ids`）/ `drainClosedStreams`（消费队列并移除"已关闭且无待发数据"的流）/ `markStreamTxPending` / `markH3StreamPending` / `initHttp3ControlStream`（注册服务端 H3 控制流）。三条队列的入队失败（分配耗尽）累计计数，绝不静默 `catch{}`——"流失联"这类硬故障必须可观测。

## 2. Stream — 流对象与乱序重组

定义：[src/quic/stream.zig](../../src/quic/stream.zig)。

### 2.1 类型与状态

`StreamType.fromId(id)` 按流 ID 低 2 位（`id & 0x03`）分类（RFC 9000 §2.2 的编码规则）：`0→client_bidi`、`1→server_bidi`、`2→client_uni`、`3→server_uni`，与 ngtcp2 的 i64 stream_id 约定一致。

`StreamState = { open, half_closed_remote, half_closed_local, closed, reset }`（RFC 9000 §4.5 流状态机）。

### 2.2 接收路径：小包快路径 + 乱序重组

- `inline_rx: [256]u8`：≤256 字节的接收数据直接暂存栈内，零堆分配；超过则落到 `rx_buf`；
- `rx_contiguous_offset`：当前已连续交付的最大偏移；
- `buffered_chunks: ArrayList(ReassemblyChunk{offset, data, fin})`：有空洞时的乱序暂存区，`max_buffered_bytes` 默认 4MB；流控校验在入口执行：`offset + data.len > max_rx_data` 直接返回 `error.FlowControlViolation`；
- **不变式**：`buffered_chunks` 始终按 offset 升序且入表前已裁剪成互不重叠 —— `ingest` 时用二分定位插入，因此"起点已落进连续区"的分段必为一个前缀，合并只扫这个前缀再一次性压缩收尾；部分重叠的新段先二分定位到第一个 `end > offset` 的旧段再向后走相交区间（P1-5 去重裁剪）。旧实现对整张乱序表重跑插入排序/从头扫描，长流上是 O(n²)，对端可以靠刻意乱序投递定价这个开销；
- `ingestRxDataAtOffset(offset, data, fin)`：按指定偏移接入（支持乱序）；`ingestRxData` 是顺序到达的兼容入口；
- `discardRx()`：释放已缓存字节但**保留流控计数与连续偏移**（用于控制流 SETTINGS 解析完成后回收、类型字节非 0x00 的单向流载荷丢弃）；
- `getRxData()`：当前已连续重组好的切片；`read(out)`：应用层消费并累加 `rx_bytes_consumed`。

### 2.3 流控联动

RFC 9000 §4.1 参数：`max_rx_data` / `rx_window_size`（默认 256KB）、`last_advertised_rx_offset`。`shouldSendMaxStreamData()` 在应用层已消费超过窗口 50% 时返回新的额度，引擎据此发 MAX_STREAM_DATA / MAX_DATA 回补。**丢弃协议类单向流载荷时也必须回补额度**（engine 侧 `openUniStreamWithType` 附近的约定），否则对端会被本端窗口卡死。

### 2.4 发送路径：写入门控交给 ngtcp2

`write(data)` 把整段追加进本流发送缓冲（`inline_tx` ≤256B 快路径，超出落 `tx_buf`），**本层刻意不做流控门控**：对端真实额度由 ngtcp2 依据 MAX_DATA/MAX_STREAM_DATA 在 `writev_stream` 内部裁决，每轮用 `pdatalen` 告知实际吞掉多少，剩余留在缓冲下一轮续发（`getPendingTxData` / `consumePendingTx`）。

> 历史缺陷：本层曾拿一个从不更新的 256KB 常量当配额，叠加调用方丢弃返回值，等于把 >256KB 的响应静默截断后照常提交 FIN —— 那是数据损坏，不是流控。

`close()` 提交 FIN（`fin_sent`，等 `fin_submitted` 由引擎确认）；`reset()` 置 `reset` 状态并丢弃待发数据。

### 2.5 HTTP/3 引擎哨兵字段

- `response_sent`：本流是否已生成并写出响应（防止重复响应；取代早期 `user_data = @ptrFromInt(1)` 的类型不安全 hack）；
- `h3_uni_type`（0xFF = 尚未看到 offset 0）与 `h3_drop_rx`：引擎据单向流类型首字节裁决载荷去向 —— 只有对端控制流（0x00，需读到 SETTINGS）与非单向类型流进应用重组缓冲，push / QPACK encoder/decoder / 未知类型的载荷一律丢弃（RFC 9114 §7.2.7）。

## 3. 与引擎的协作

- `recvStreamDataCallback` 把 ngtcp2 交付的 `(offset, data, fin)` 转给 `Stream.ingestRxDataAtOffset`，并在需要时标记 `markH3StreamPending`；
- `streamCloseCallback` / `Stream.close` 触发 `markStreamClosed`；
- `driveConnectionTx` 从 `tx_pending_streams` 轮转取流，`getPendingTxData` 喂 `ngtcp2_conn_writev_stream`，按返回的 `pdatalen` 调 `consumePendingTx`；
- `Connection.state` 的跃迁点：`recv_client_initial`→handshaking、`handshake_completed`→established、`beginDrain`/收到 CONNECTION CLOSE→closing→draining→closed。

下一步阅读：[05-Transport.md](05-Transport.md)。
