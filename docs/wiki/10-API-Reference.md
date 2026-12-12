# 10 · API 参考

顶层入口按引擎切换：默认 native 为 [src/lib_native.zig](../../src/lib_native.zig)，hybrid/both 为 [src/lib.zig](../../src/lib.zig)，二者导出同一命名空间。上游（zlcore）通过 `@import("zlquic")` 后访问 `zlquic.engine`、`zlquic.quic`、`zlquic.http3`、`zlquic.transport`、`zlquic.config`、`zlquic.crypto_provider` 等。下面是各模块的公共 API 清单（按源码核查）。

## 1. 命名空间（[src/lib_native.zig](../../src/lib_native.zig) / [src/lib.zig](../../src/lib.zig)）

| 导出 | 指向 |
|------|------|
| `crypto_provider` / `transport_provider` / `tls_provider` | 三个 provider 接口（见 [02-Provider-Interfaces.md](02-Provider-Interfaces.md)） |
| `engine.trait` / `engine.native` | 引擎抽象与默认 native 实现（hybrid 下另有 `engine.ngtcp2` / `engine.crypto`，见 [03-Ngtcp2-Engine.md](03-Ngtcp2-Engine.md)） |
| `quic.connection` / `quic.stream` | 连接状态机与流（见 [04-Connection-and-Stream.md](04-Connection-and-Stream.md)） |
| `http3.server` / `client` / `qpack` / `qpack_dyn` / `huffman` | HTTP/3 与头部压缩（见 [06](06-HTTP3.md) / [07](07-QPACK-Huffman.md)） |
| `transport` / `config` / `errors` / `logging` | UDP 传输、配置、错误码、日志 |
| `QuicError` | `errors.QuicError` 的直接别名 |

> lib.zig 的 `test { refAllDecls(@This()); ... }` 块逐文件 `@import` 确保每个模块的声明都进入编译期检查，防止死代码 silently 退化。

## 2. Provider 接口

### CryptoProvider（[src/crypto_provider.zig](../../src/crypto_provider.zig)）

- 枚举 `AeadAlgorithm`（aes_128/256_gcm、chacha20_poly1305）、`HashAlgorithm`（sha256/384/512）；
- `CryptoProvider = struct { vtable: *const VTable, ... }`，`VTable` 10 方法：`aeadCreate / aeadEncrypt / aeadDecrypt / aeadDestroy`、`hkdfExtract / hkdfExpand`、`hpCreate / hpMask / hpDestroy`、`randomBytes`；薄封装 `pub fn` 转发到 vtable；
- `InitialSecrets`（`client/tx/rx` 密钥+hp 材料）与 `deriveInitialSecrets(provider, dcid)`（QUIC_V1_INITIAL_SALT + HKDF-Expand-Label）；
- `DefaultCryptoProvider`（基于 `std.crypto`，`init(allocator)`）：预计算 AES key schedule 的 `gcmEncryptWithCtx/gcmDecryptWithCtx` 快路径；
- 随机填充：`fillRandom / fillRandomBestEffort / fillRandomFallback`（getrandom 短读处理 + splitmix64 降级 + 限流日志）。

### TransportProvider（[src/transport_provider.zig](../../src/transport_provider.zig)）

- `UdpHandle = u64`、`UdpDatagram`（含零拷贝租约 `lease_handle`/`release_fn`、IPv6 字段、`toRemoteAddr()`）、`BatchMsg`；
- VTable：5 必需方法 + 5 可选（`recvDatagram / recvBatch / sendToAddr / sendBatch / flushTx`，为 null 时降级到基本路径）。

### TlsHandshakeProvider（[src/tls_provider.zig](../../src/tls_provider.zig)）

- `CipherSuite`（`keyLen/hpKeyLen/hashAlgorithm/secretLen`）、`ServerFlight`、`AppSecrets`（`secureClear`）；
- VTable 4 方法：`processClientHello(allocator, ch_data, transport_params) !ServerFlight`、`processClientFinished`、`freeFlight`、`freeSecrets`。

## 3. 引擎抽象（[src/engine/trait.zig](../../src/engine/trait.zig)）

- `ConnectionId`（20B 定长，`init/hash/eql/copy/slice` + `ConnectionIdContext` 供 HashMap）、`AddrFamily`、`RemoteAddr`（`ipv4Host/ipv4NetOrder/eql`）、`Stats`；
- `QuicEngine` VTable：`deinit / createConnection(conn_id) / closeConnection / onUdpPacket(data, addr) / getConnectionStats`。

### NativeQuicEngine（默认，[src/engine/native/engine.zig](../../src/engine/native/engine.zig)）

- 构造：`init(allocator, config)` / `initWithProviders(allocator, config, ...)`；`setTlsHandshakeProvider(provider)`；
- 统一句柄：`quicEngineV2()`；
- 协议细节按文件拆分在 `engine/native/`：`connection` / `packet` / `frame` / `crypto` / `recovery` / `retransmit` / `congestion` / `key_update` / `h3_adapter`（见 [12](12-Source-Code-Map.md) §1.2）。

### Ngtcp2Engine（hybrid 回退，[src/engine/ngtcp2/engine.zig](../../src/engine/ngtcp2/engine.zig)）

> 仅在 `-Dengine=hybrid|both` 时编入；冻结维护，不再扩展。

- `KeyMaterial`（`init()`）、`ConnectionContext`（rx/tx AEAD·HP 上下文、`initPath`）、`SockRaw`；
- 构造：`initWithCrypto(...)`（注册 18 个 ngtcp2 回调）/ `init(...)`；`initNgtcp2Path(...)`；
- `createConnectionCtx(...)`；`applyConfig` 把 QuicConfig 逐项接线到 settings/params（见 [03](03-Ngtcp2-Engine.md) §4.11）。
- **事件循环 / 连接生命周期方法**（运维视角详见 [11](11-Integration-Quickstart.md) §4–§5）：RX `onPacketIngest` / `ingestPacket`；TX `driveAllTx` / `driveConnectionTx` / `writePacket`；定时器 `getEarliestExpiry` / `checkAndHandleAllExpiries`；关闭 `closeConnectionWithSender(conn_id, sender)`（先冲出 CONNECTION_CLOSE 再销毁，区别于 VTable `closeConnection`）/ `beginDrain()`（向全连接发 GOAWAY）。

## 4. QUIC 连接与流

### Connection（[src/quic/connection.zig](../../src/quic/connection.zig)）

- `ConnectionState`（六态）+ `isValidTransition(from, to)`；`TimeoutAction { none, send_probe, enter_draining, close_idle, destroy_drained }`；
- `init / deinit`、`transitionTo(new_state, now_ns) !void`、`getOrCreateStream(id) !*Stream`、`getStream(id) ?*Stream`、`markStreamClosed / drainClosedStreams / closeStream / markStreamTxPending`；
- H3：`initHttp3ControlStream(id)`、`markH3StreamPending(id)`、`drainH3PendingStreams() []const i64`。

### Stream（[src/quic/stream.zig](../../src/quic/stream.zig)）

- `StreamType.fromId(id)`（`id & 0x03`）、`StreamState`、`ReassemblyChunk`；
- `init(allocator, id) !*Stream`、`deinit`、`ingestRxData(data, fin)` / `ingestRxDataAtOffset(offset, data, fin)`（乱序重组 + 流控校验，违例返回 `FlowControlViolation`）、`discardRx`。

## 5. UDP 传输（[src/transport.zig](../../src/transport.zig)）

`UdpTransport`：`initWithProvider(p, port)` / `init(port)`（原生模式）、`deinit`、`sendTo(dst_ip, dst_port, data)`、`sendToAddr(dst, data)`、`flushTx`、`sendmmsgBatch(msgs)`、`recvmmsgBatch(out_bufs, out_dgrams)`、`recvBatch(out)`（双栈、SO_REUSEPORT、批量收发与 errno 分类见 [05-Transport.md](05-Transport.md)）。

## 6. HTTP/3

### server（[src/http3/server.zig](../../src/http3/server.zig)）

- 常量结构 `FrameType` / `StreamType` / `SettingId` / `Setting`；
- 编解码：`encodeVarInt` / `decodeVarInt`（`DecodedVarInt`）、`decodeFrame`（`DecodedFrame`）、`encodeFrame`、`encodeSettingsFrame` / `decodeSettingsFrame`、`encodeGoaway` / `parseGoAway`（`GoAwayInfo`）、`parsePriorityUpdate`（`PriorityField`）/ `encodePriorityUpdate`；
- 请求/响应：`Request`、`Response`、`parseRequest`、`encodeResponse`；模板 `ResponseTemplate` 与 `PortTemplates.init(port)`；
- 对端视图：`PeerSettings`（`acceptsFieldSection`）、`ControlParseResult { parsed, incomplete, malformed }`、`parsePeerControlStream`；`Header`（re-export 自 qpack）。

### client（[src/http3/client.zig](../../src/http3/client.zig)）

- `ClientRequest` / `ClientResponse` / `HttpClient3`：`init(allocator)`、`encodeRequest`、`decodeResponse`、`encodeControlStreamInit`、`encodeQpackStreamInit`。

### QPACK / Huffman / 动态表

- qpack（[src/http3/qpack.zig](../../src/http3/qpack.zig)）：`Header`、`StaticEntry`、`STATIC_TABLE`（99 项）、`findStaticEntry`、`encodeHeaderField`、`encodeHeaders`、`decodeHeaders` / `decodeHeadersWithDyn`；
- huffman（[src/http3/huffman.zig](../../src/http3/huffman.zig)）：`HUFF_SYM_TABLE`、`TrieNode` / `TrieTable` / `buildTrie` / `TRIE` / `FAST_ROOT`、`isValidPaddingNode`、`decodeHuffman` / `decodeHuffmanAlloc`、`encodeHuffman` / `encodeHuffmanAlloc` / `encodedLength`；
- qpack_dyn（[src/http3/qpack_dyn.zig](../../src/http3/qpack_dyn.zig)）：`DynTable.init(allocator)`、`feedEncoderStream` / `insert` / `lookup` / `decodeRequiredInsertCount` / `canDecode`（**尚未接入请求解码主路径**，见 [07](07-QPACK-Huffman.md) §5）。

## 7. 配置、错误码、日志

- `QuicConfig`（[src/config.zig](../../src/config.zig)）：24 字段 + `validate()`（见 [08](08-Config-Errors-Logging.md) §1）；`CongestionControl { cubic, reno, bbr }`；
- `QuicError`（[src/errors.zig](../../src/errors.zig)）：`enum(u64)`（传输/CRYPTO/HTTP3/QPACK 四分区）+ `description()`；
- 日志（[src/logging.zig](../../src/logging.zig)）：`LogLevel`、`log/debug/info/warn/err`、`LogThrottle`（对端可触发日志限流，首次+每 1024 条放行）。

下一步阅读：[11-Integration-Quickstart.md](11-Integration-Quickstart.md)。
