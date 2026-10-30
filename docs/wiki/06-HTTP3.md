# 06 · HTTP/3 服务器与客户端

HTTP/3 层是纯编解码 + 状态仲裁模块，不含 socket 与事件循环；实际收发由引擎在流回调与 TX 驱动中衔接。

- 服务端：[src/http3/server.zig](../../src/http3/server.zig)（RFC 9114 帧编解码 + 响应模板）
- 客户端：[src/http3/client.zig](../../src/http3/client.zig)（请求编码 + 响应解析 + 控制流/QPACK 流初始化）
- 头部压缩：[src/http3/qpack.zig](../../src/http3/qpack.zig) / [qpack_dyn.zig](../../src/http3/qpack_dyn.zig) / [huffman.zig](../../src/http3/huffman.zig)，见 [07-QPACK-Huffman.md](07-QPACK-Huffman.md)

## 1. 帧与设置（server.zig）

`FrameType`（varint 类型常量）：`DATA=0x00`、`HEADERS=0x01`、`CANCEL_PUSH=0x03`、`SETTINGS=0x04`、`PUSH_PROMISE=0x05`、`GOAWAY=0x07`、`MAX_PUSH_ID=0x0d`、`PRIORITY_UPDATE_REQUEST=0x0700`、`PRIORITY_UPDATE_PUSH=0x0701`（RFC 9218）。

`StreamType`（单向流类型首字节，RFC 9114 §7.2）：`CONTROL=0x00`、`PUSH=0x01`、`QPACK_ENCODER=0x02`、`QPACK_DECODER=0x03`。

`SettingId`：`QPACK_MAX_TABLE_CAPACITY=0x01`、`MAX_FIELD_SECTION_SIZE=0x05`、`MAX_HEADER_LIST_SIZE=0x06`、`QPACK_BLOCKED_STREAMS=0x07`。

本端 SETTINGS 宣告值（与实现能力严格一致）：

| 项 | 值 | 原因 |
|----|----|------|
| `SETTINGS_QPACK_MAX_TABLE_CAPACITY` | **0** | 解码走静态表路径（`parseRequest` 的 `decodeHeaders` 不接 DynTable）；一旦宣告非 0，对端可合法使用动态表插入而本端解不出来 —— "宣告能力 > 实现能力"的互操作硬伤 |
| `SETTINGS_QPACK_BLOCKED_STREAMS` | 0 | 同上（无动态表就没有阻塞语义） |
| `SETTINGS_MAX_HEADER_LIST_SIZE` | 65536 | 头部列表字节上限 |

基础编解码：`encodeVarInt` / `decodeVarInt`（RFC 9000 varint）、`decodeFrame`（返回 `DecodedFrame{type, payload, read_len}`）、`encodeFrame`、`encodeSettingsFrame` / `decodeSettingsFrame`、`encodeGoaway`（RFC 9114 §7.2.6：负载为单个 varint 标识符，只能落在控制流）、`parseGoAway`、`parsePriorityUpdate` / `encodePriorityUpdate` / `parsePriorityFieldValue`（RFC 9218 结构化字段文本如 `"u=5, i"`，兼容历史二进制格式）。

对端 SETTINGS 视图 `PeerSettings`（字段默认值即 RFC 缺省：`max_field_section_size = 65535` 即 2^16-1，`parsed =# false`）：

- 首帧必须是 SETTINGS（RFC 9114 §7.2.4.1），`parsed` 标记完整解析；未知设置标识符必须忽略（§7.2.4.2，`apply` 的 `else => {}`）；
- `acceptsFieldSection(headers)`：发响应前判两个**语义不同**的限额 —— `max_field_section_size`（QPACK 字段块 = 每条 32B 开销 + 名字 + 值）与 `max_header_list_size`（未压缩的名字+值之和）；超限硬发会被严格对端判 `H3_EXCESSIVE_LOAD` 断掉整条连接，引擎据此降级为不带业务头部的 500（`h3_header_limit_exceeded`）。

控制流解析 `parsePeerControlStream(data, settings)` 返回 `ControlParseResult { parsed, incomplete, malformed }`；解析成功后控制流后续帧（GOAWAY/MAX_PUSH_ID/PRIORITY_UPDATE）合法但本端不消费，调用方可停止缓存并释放流缓冲。

QPACK 流初始化常量：`QPACK_ENCODER_STREAM_INIT` / `QPACK_DECODER_STREAM_INIT` —— RFC 9204 §4.2/§4.3 要求每个端点各自发起两条 QPACK 流；本端宣告 capacity=0 所以只写类型字节不发指令，但严格对端会校验其存在性（引擎 `ensureQpackSenderStreams` 负责打开）。

## 2. 请求解析与防线（`parseRequest`）

逐帧循环解析，防线全部来自真实攻击/互操作场景：

| 违例 | 错误 | 依据 |
|------|------|------|
| HEADERS 之前出现 DATA | `BodyBeforeHeaders` | 帧序违例 |
| 头部帧总长 > 64KB | `HeaderListTooLarge` | `SETTINGS_MAX_HEADER_LIST_SIZE` |
| 第三个 HEADERS 帧 | `TooManyHeadersFrames` | 只允许 headers + trailers |
| 单块头部条目 > 256 | `TooManyHeaders` | `MAX_HEADER_COUNT`：64KB 体积本身允许上万条 2 字节头部，逐条 append 会让单请求解析成本与内存放大失控 |
| 请求体跨帧累计 > 1MB | `RequestBodyTooLarge` | `MAX_REQUEST_BODY`（属"已经太多"而非"还没收完"，绝不继续等） |
| 单帧 payload 越界 | `decodeFrame` 拒绝 | `MAX_FRAME_PAYLOAD = 1MB`（防御畸形 varint 长度） |
| 控制类帧出现在请求流 | `FrameUnexpected` | RFC 9114 §7.2.4.1 / §7.2.6 |
| 伪头部缺失 | `MissingPseudoHeader{Method,Path,Scheme}` | RFC 9114 §4.3.1；`CONNECT` 允许省略 `:path`/`:scheme` |
| content-length 与 DATA 实收不一致 | `ContentLengthMismatch` / `InvalidContentLength` | 框帧矛盾必须判畸形，否则留下请求走私面 |

未知扩展帧类型按 RFC 9114 §7.2.1 忽略。请求体单帧保持**零拷贝**（指向流重组缓冲），多帧才落拼接缓冲（旧实现后帧覆盖前帧，只得到 `"fghij"`，现全量拼接并有测试锁定）。trailers 解码进 `req.trailers`，字符串所有权统一挂 `allocated_strings` 由 `Request.deinit` 回收。

## 3. 响应模板（零分配快路径）

- `ResponseTemplate`：编译期常量的 200/404 HEADERS 帧与三条完整响应（`ROOT_200_FINAL` "Hello Final"、`STATUS_200_FINAL` "UP-AND-OK"、`NOT_FOUND_404_FINAL` "Not Found"），绕过运行时 QPACK 线性扫描、varint 编码与堆分配；
- `PortTemplates.init(port)`：alt-svc 含端口这类运行时值，编译期常量只能覆盖单端口（历史硬编码 `:8443` 会把错误端口通告给客户端）。引擎在构造时按 `config.local_port` 用 `FixedBufferAllocator` 零堆分配预生成 5 条报文（200/404 头部 + 3 条完整响应）；生成失败（超长）时条目 `lens=0`，`get()` 自然回退通用编码路径 —— 宁可慢，不可发错内容；
- `isDefaultHeadersForPort`：alt-svc 必须**名字与值全等**才算命中模板。旧实现只比 name，会把调用方按真实端口算好的 alt-svc 覆盖成 `:8443`；且 `headers.len == 0` 也曾判命中，会给无头部业务响应强加 `content-type: text/plain`。两者已修正；
- `encodeResponse(resp, out, allocator)`：通用路径 = `:status` 伪头部 + 业务头部 QPACK 编码 + HEADERS 帧 [+ DATA 帧]。

## 4. 引擎侧的响应决策与降级

- `decideH3Response`：注册了 `Http3Dispatcher` 则交业务作答（dispatch 抛错 → 500）；未注册不代替业务作答 → **501 Not Implemented**（计 `h3_no_dispatcher`）；
- `respondTerminal(status, body)`：`FixedBufferAllocator` 512B 栈缓冲编码终态响应，写流失败/编码失败计 `h3_response_unavailable`（连 400 都编不出时只能提交 FIN 让对端立即失败）；
- 响应写入流缓冲失败 → 该流重新标记 pending 下轮重试（`h3_response_write_failed`），不中断本轮其余流；
- 同一连接内流级重复响应由 `Stream.response_sent` 哨兵挡住。

## 5. 客户端（client.zig）

`HttpClient3`（无状态控制块，`init(allocator)`）：

| 方法 | 职责 |
|------|------|
| `encodeRequest(req: ClientRequest, out)` | 伪头部（`:method`/`:path`/`:scheme`/`:authority`）+ 自定义头部 → HEADERS 帧；body 非空追加 DATA 帧 |
| `decodeResponse(data)` | 帧循环解析 `ClientResponse`：`status`（从 `:status` 伪头部）、`headers`/`trailers`、`body`、`goaway`、`priority`，所有权同样收敛到 `allocated_strings`（`deinit` 统一回收） |
| `encodeControlStreamInit(out)` | 客户端控制流序列：类型字节 `0x00` + SETTINGS 帧（capacity=0/blocked=0 宣告，与服务端一致） |
| `encodeQpackStreamInit(type, out)` | QPACK 编码器流（0x02）/解码器流（0x03）的类型字节初始化 |

`ClientRequest` 字段全部带默认值（`GET / https`），`ClientResponse` 的解析失败分类与 `Request` 一样区分"未收全"与"结构违例"（引擎侧 `parseErrorIsIncomplete` 统一裁决，见 [03-Ngtcp2-Engine.md](03-Ngtcp2-Engine.md) §4.8）。

## 6. Alt-Svc 通告

`DEFAULT_ALT_SVC = "h3=\":8443\"; ma=86400"`（编译期默认值）；生产路径使用 `PortTemplates.altSvc()` 生成的端口感知值（含 `persist=1`），保证"模板、响应头、文档口径"三者单一真值。

下一步阅读：[07-QPACK-Huffman.md](07-QPACK-Huffman.md)。
