# 02 · Provider 接口契约

zlquic 与外部世界的全部耦合收敛在三个 VTable 接口上，均遵循同一模式：`{ ptr: *anyopaque, vtable: *const VTable }` + 便捷转发方法。接口由 zlquic **定义**，由 zlcore **实现并注入**。

## 1. CryptoProvider — 加密提供者

定义：[src/crypto_provider.zig](../../src/crypto_provider.zig)

| VTable 方法 | 签名要点 | 用途 |
|-------------|----------|------|
| `aeadCreate` | `(ptr, AeadAlgorithm, key, iv) → AeadCtx` | 创建 AEAD 上下文（不透明句柄） |
| `aeadEncrypt` | `(ptr, ctx, out, plaintext, aad, nonce) → usize` | 加密，返回 密文+16B Tag 长度 |
| `aeadDecrypt` | 同上（ciphertext 视角） | 解密，认证失败必须报错 |
| `aeadDestroy` | `(ptr, ctx) → void` | 销毁上下文（实现方须清零密钥材料） |
| `hkdfExtract` / `hkdfExpand` | 带 `HashAlgorithm` | HKDF 原语 |
| `hpCreate` / `hpMask` / `hpDestroy` | hpMask 输出 5 字节掩码 | Header Protection |
| `randomBytes` | `(ptr, out) → void`（无错误返回） | CSPRNG 填充 |

算法枚举：`AeadAlgorithm = { aes_128_gcm, aes_256_gcm, chacha20_poly1305 }`；`HashAlgorithm = { sha256, sha384, sha512 }`。

### 1.1 zlquic 侧的组合逻辑（不属于加密原语）

- `hkdfExpandLabel` / `hkdfExpandLabelWithHash`：RFC 8446 §7.1 的 HkdfLabel 构造（`"tls13 " ++ label`），底层 Expand 走 provider；
- `deriveInitialSecrets(dcid)`：RFC 9001 §5.2 Initial 密钥派生（salt 常量 `QUIC_V1_INITIAL_SALT`），全部经 provider 的 Extract/Expand 组合完成；
- `InitialSecrets.secureClear()`：密钥材料用毕安全清零（P1-7）。

### 1.2 randomBytes 的熵缺口处理

`randomBytes` 的 vtable 返回类型为 `void`（与 zlcore 侧同一契约），无法传播错误。zlquic 提供的正确姿势在文件底部：

- `fillRandom(buf)`：直接调 `getrandom(2)`，处理短读与 `EINTR`，失败返回 `error.EntropyUnavailable` —— 可传播错误的边界（ngtcp2 回调返回码）必须用它并 fail-closed；
- `fillRandomBestEffort(buf)`：失败时降级为 splitmix64 混合（时间戳 + 指针 + PID + 原子序列号）填充 **并打 `[ENTROPY_FALLBACK]` 限流错误日志**，绝不留未初始化字节；仅供 void 返回的 C 回调边界使用。降级日志由 `logging.LogThrottle` 进程级限流，避免连接风暴刷屏。

### 1.3 DefaultCryptoProvider（内置参考实现）

基于 `std.crypto`（AES-GCM / HKDF / ChaCha20-Poly1305），用于单元测试与无 zlcore 的独立运行：

- 性能优化 P0-3/P1-1：`aeadCreate` 时预计算 AES key schedule 并缓存进 `AeadCtxImpl`，加解密走文件内的 `gcmEncryptWithCtx` / `gcmDecryptWithCtx`（复刻 `std.crypto` AESGCM 逻辑但复用 ctx），避免每次调用重建；
- `aeadDestroy` / `hpDestroy` 均先 `@memset` 清零密钥/轮密钥再释放；
- HP 掩码按 16/32 字节密钥选 AES-128/256-ECB，采样 <16 字节报 `SampleTooShort`；ChaCha20 系 HP 不由此 provider 处理（留给外部 provider）。

对应测试包括 RFC 9001 Appendix A.1 官方向量、NIST SP 800-38D Case 2/3 KAT、与 `std.crypto` 的 0..64B 长度差分对拍、篡改 tag 的 fail-closed 断言（详见 [09-Building-and-Testing.md](09-Building-and-Testing.md)）。

## 2. TransportProvider — UDP 传输提供者

定义：[src/transport_provider.zig](../../src/transport_provider.zig)

数据类型：

- `UdpHandle = u64`：句柄数值，与 POSIX fd / zlstack handle 统一；
- `UdpDatagram`：接收数据报视图，含 `data`、`remote_ip`(u32 主机序)、`remote_port`、`local_port`、零拷贝租约字段（`lease_handle` / `release_fn`，`isZeroCopy()` / `release()`）、IPv6 字段（`remote_family` / `remote_ip6` 网络序 16B）、可选预填 `remote_addr`；`toRemoteAddr()` 优先返回 provider 已填好的地址，否则按 family 合成；
- `BatchMsg = { data, dst: RemoteAddr }`。

必需方法：`open(local_port)` / `close(handle)` / `sendTo(handle, dst_ip, dst_port, data)` / `recv(handle, out)` / `release(*datagram)`。

可选方法（默认 `null`，便捷层带降级逻辑）：

| 可选方法 | 降级行为 |
|----------|----------|
| `sendToAddr` | 未实现时回退 `sendTo`（仅 `.ipv4`；IPv6 报 `AddressFamilyNotSupported`） |
| `sendBatch` | 未实现时逐个 `sendToAddr`，遇错中断并返回已成功数 |
| `flushTx` | 未实现时调用为 no-op |
| `recvDatagram` | 零拷贝单包收取（XDP 等后端） |
| `recvBatch` | RX 批量拉取；`UdpTransport.recvBatch` 优先走它 |

内置的 POSIX 参考实现见 [src/transport.zig](../../src/transport.zig)，文档：[05-Transport.md](05-Transport.md)。

## 3. TlsHandshakeProvider — TLS 握手提供者

定义：[src/tls_provider.zig](../../src/tls_provider.zig)

QUIC 上的 TLS 1.3 握手消息承载于 CRYPTO 帧（无记录层、无 ChangeCipherSpec）；报文保护由 ngtcp2 负责，本接口只需产出**原始握手消息与密钥材料**。

| VTable 方法 | 职责 |
|-------------|------|
| `processClientHello(ptr, allocator, ch_data, transport_params)` | 解析 ClientHello，返回 `ServerFlight`（ServerHello + EE/Cert/CV/Finished 拼接 + 握手密钥 + 客户端 TP 扩展 0x0039 提取结果） |
| `processClientFinished(ptr, allocator, state, finished_data)` | 验证客户端 Finished，返回 `AppSecrets`（1-RTT 密钥 + `quic ku` 密钥更新用 secret） |
| `freeFlight` / `freeSecrets` | 释放握手缓冲与状态 |

`CipherSuite` 枚举（协商结果，驱动 ngtcp2 crypto_ctx 装配）：

| suite | key/hp 长度 | hash | secret 长度 |
|-------|------------|------|-------------|
| `aes_128_gcm` | 16 | SHA-256 | 32 |
| `aes_256_gcm` | 32 | SHA-384 | 48 |
| `chacha20_poly1305` | 32 | SHA-256 | 32 |

`ServerFlight` / `AppSecrets` 的密钥数组按最长套件预留容量（32B/48B），有效长度由 `cipher_suite` 决定；两者都提供 `secureClear()`，且字段默认值保证老 v4 provider 的字面量构造向后兼容（默认 `aes_128_gcm`）。

握手事件在引擎侧的接线点见 [03-Ngtcp2-Engine.md](03-Ngtcp2-Engine.md) 的 `recvCryptoDataCallback`。

## 4. 加密归属边界速查

| 操作 | 归属 | 途径 |
|------|------|------|
| AEAD 加解密 | zlcore | CryptoProvider |
| HKDF | zlcore | CryptoProvider |
| Header Protection | zlcore | CryptoProvider |
| Initial Secrets 派生 | zlquic | 组合调用 provider 的 Extract/Expand |
| 随机数 | zlcore | `CryptoProvider.randomBytes`（降级策略见 §1.2） |
| TLS 握手消息 | zlcore | TlsHandshakeProvider |
| QUIC 帧/流控/拥塞/状态机 | zlquic（ngtcp2） | 纯协议逻辑 |

下一步阅读：[03-Ngtcp2-Engine.md](03-Ngtcp2-Engine.md)。
