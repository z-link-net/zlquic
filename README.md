# zlquic

QUIC / HTTP/3 协议库，Zig 实现。默认使用 native 引擎（`src/engine/native/`）；ngtcp2 引擎只在 `-Dengine=hybrid` 或 `both` 时编入。native 源码不包含 C 文件，也不链接 ngtcp2 / OpenSSL；所有构建仍链接平台 libc。

> 文档入口：[docs/wiki/00-Home.md](docs/wiki/00-Home.md)（15 篇正文，另有索引与页脚） · 架构图：[docs/archify/zlquic-architecture.html](docs/archify/zlquic-architecture.html)。

## 状态

截至 2026-12-31：

- `src/` 下 59 个 `.zig` 文件，共 32,877 行。
- 源码中 `^test` 静态计数为 314 个命名测试 + 5 个匿名测试 = 319（部分测试只在对应根模块下编入）；实际通过/跳过数量以 `zig build test` / `-Dengine=hybrid` 运行输出为准。

## 目录

主要文件如下，完整清单见 Wiki 的源码地图。

```
src/
├── lib.zig / lib_native.zig        # hybrid|both / native 根模块
├── config.zig                      # QuicConfig
├── errors.zig                      # QuicError
├── logging.zig / swallowed.zig     # 分级日志、吞错计数点
├── crypto_provider.zig             # CryptoProvider 接口 + DefaultCryptoProvider
├── transport_provider.zig          # TransportProvider 接口
├── transport.zig                   # UdpTransport：provider 注入 + 内置 POSIX UDP
├── tls_provider.zig                # TlsHandshakeProvider 接口（服务端握手）
├── client_tls.zig                  # 客户端 TLS 1.3 握手与密钥调度
├── client_peer_verify.zig          # 客户端证书校验
├── mldsa_cert.zig                  # ML-DSA-65 证书编解码（实验性）
├── engine/
│   ├── trait.zig                   # QuicEngine(V1) / QuicEngineV2 接口
│   ├── native/                     # 默认引擎：connection*/packet/frame/crypto/
│   │                               # recovery/retransmit/congestion/key_update/
│   │                               # connection_migration/connection_mtu/
│   │                               # connection_handshake/flow/ingress/response/tx/types/
│   │                               # transport_params/h3_adapter/h3_tunnel
│   └── ngtcp2/                     # hybrid/both：engine/callbacks/binding/crypto/h3_support
│                                   # + log_helper.c
├── quic/
│   ├── connection.zig              # QUIC 连接
│   └── stream.zig                  # QUIC 流
└── http3/
    ├── server.zig / server_control.zig / server_frames.zig
    ├── client.zig
    ├── qpack.zig / qpack_dyn.zig
    └── huffman.zig
```

## Provider 与内置实现

zlquic 定义三个 provider 接口，生产集成由 zlcore 注入实现；库内也带有默认的加密与传输实现（服务端 TLS 除外）。

| 接口 | zlcore 生产实现 | zlquic 内置实现 |
|------|-----------------|-----------------|
| `CryptoProvider` | `impl/quic/quic_crypto.zig` | `DefaultCryptoProvider`：AES-128/256-GCM、ChaCha20-Poly1305、HKDF-SHA256/384/512、AES Header Protection；ChaCha20 的 Header Protection 未实现 |
| `TransportProvider` | `impl/quic/quic_transport.zig` | `UdpTransport` 的 POSIX 实现：AF_INET6 双栈（内核无 IPv6 时回退 AF_INET）、`SO_REUSEPORT`、`sendmmsg` / `recvmmsg` |
| `TlsHandshakeProvider` | `impl/quic/quic_tls_handshake.zig` | 无内置服务端实现；客户端 TLS 在 `client_tls.zig` |

未注入 `CryptoProvider` 时，native 引擎会创建 `DefaultCryptoProvider`（见 `NativeQuicEngine.initWithProviders`）。传输层可用 `UdpTransport.initWithProvider` 注入，也可用 `UdpTransport.init` 直接走内置 POSIX UDP。

## 依赖方向与 C 边界

- zlcore 依赖 zlquic，并通过上述 provider 注入加密、传输与服务端握手实现。
- zlquic 源码不 `@import("zlcore")`，不包含 OpenSSL 头文件；`scripts/ci_gate.sh` 会检查这两项。
- native 构建没有 `@cImport`，不链接 ngtcp2；hybrid / both 链接 ngtcp2 v1.25.0 和 `log_helper.c`。
- `build.zig` 对所有构建设置 `link_libc = true`。因此“零 C 依赖”只能理解为不依赖第三方 C 库，不能理解为不链接 libc。

## 模块状态

| 模块 | 状态 | 说明 |
|------|------|------|
| `config.zig` | 可用 | `QuicConfig` 28 个字段，含 `validate()`；两个引擎读取的字段不完全相同，见「当前限制」 |
| `errors.zig` | 可用 | `QuicError` 37 个错误码：传输 16、CRYPTO 1、HTTP/3 17、QPACK 3 |
| `crypto_provider.zig` | 可用 | `CryptoProvider` VTable 与 `DefaultCryptoProvider` |
| `transport_provider.zig` | 可用 | `TransportProvider` VTable（open/close/send/recv/release） |
| `tls_provider.zig` | 可用 | 服务端 TLS 握手 provider VTable，引擎通过它接收 ServerFlight / AppSecrets |
| `transport.zig` | 可用 | `UdpTransport`：provider 注入与内置 POSIX UDP 两条路径 |
| `client_tls.zig` | 可用 | 客户端 TLS 1.3 报文、X25519MLKEM768 / X25519 key share、密钥调度 |
| `client_peer_verify.zig` | 可用 | 标准证书链与主机名校验；RSA/ECDSA/Ed25519 策略；ML-DSA 路径含 CRL 与 OCSP staple 校验 |
| `mldsa_cert.zig` | 实验性 | ML-DSA-65 自签/私有 CA 证书、证书链、CRL 与 OCSP 报文；不支持公共 CA、CT 与在线 OCSP 的 HTTP 获取 |
| `engine/trait.zig` | 可用 | V1：create/close/onUdpPacket/getConnectionStats；V2：ingestBatch/pollTransmit/onTxCommitted/nextDeadline/onTimeout/streamWrite/beginDrain |
| `engine/native/` | 默认引擎 | 连接状态机（`connection.zig` + `connection_handshake/flow/ingress/response/tx` 等独立模块）、丢包恢复与重传、CUBIC/Reno/BBR/BBR2/BBR3、密钥更新、连接迁移、PMTU、H3 适配/H3 tunnel、流回收 |
| `engine/ngtcp2/` | hybrid / both | ngtcp2 封装，注册 18 个回调；依赖 ngtcp2 v1.25.0；`h3_support.zig` 对齐 H3 推送/优先级/隧道 |
| `quic/connection.zig`、`quic/stream.zig` | 可用 | QUIC 连接状态机与流管理 |
| `http3/server*.zig` | 可用 | 帧编解码、控制流、响应模板 |
| `http3/client.zig` | 可用 | 请求编码、响应解析、控制流/QPACK 流初始化 |
| `http3/qpack.zig` | 可用，主路径无动态表 | 99 项静态表、Huffman、6-bit 前缀整数；`dyn_table` 为空时动态索引按协议错误处理 |
| `http3/qpack_dyn.zig` | 库内实现，主路径未接 | 动态表插入、驱逐、encoder stream 解码 |
| `http3/huffman.zig` | 可用 | Comptime Huffman Trie 解码 |

## 当前限制

| 项 | 现状 |
|----|------|
| 引擎选择 | 默认 native；hybrid / both 才编入 ngtcp2，需要 libngtcp2 1.25.0 |
| QUIC 版本 | 仅 v1，不支持 v2 与草案版本 |
| DATAGRAM | 未实现 RFC 9221，也不宣告 `max_datagram_frame_size` |
| 0-RTT | 服务端（native 与 hybrid/ngtcp2）及 native 内置客户端已接入 early data；`h3://` 上游客户端 0-RTT 仍为 native |
| AEAD 套件 | Initial 密钥固定 AES-128-GCM（RFC 9001）。`DefaultCryptoProvider` 数据面支持 AES-128/256-GCM、ChaCha20-Poly1305 与 HKDF-SHA256/384/512，但不支持 ChaCha20 Header Protection。服务端握手按 `TlsHandshakeProvider` 协商的套件安装密钥；native 内置客户端 TLS 与 `connection_keys` 辅助函数仍按 16 字节 key 固定 AES-128-GCM |
| 地址族 | 单 socket AF_INET6 + `IPV6_V6ONLY=0` 双栈；内核无 IPv6 时回退 AF_INET；native/hybrid 服务端请求可携带 IPv6 对端地址（`peer_ip6`/`peer_is_v6`）与 X.509 路径/用途约束校验 |
| 证书策略 | 拒绝弱签名算法证书（SHA-1/SHA-224 等）；未验证地址连接上限 `max_unvalidated_connections`（默认 512，超限驱逐最旧未验证连接） |
| QPACK 动态表 | `qpack_dyn.zig` 已有实现，但主路径 `dyn_table=null`；收到 0x80~0xbf 动态索引时失败关闭 |
| 配置覆盖 | 28 个字段并非全部被两个引擎读取。`initial_rtt_ms`、`ack_frequency` 已同时接线 native 引擎（播种 RTT 估计器与 ACK 抽取阈值）；`enable_pacing`/`pacing_burst_packets` 仅 native 读取（ngtcp2 内部恒定 pacing）；仅 hybrid/ngtcp2 读取的字段：`max_tx_burst`、`keep_alive_interval_ms`、`initial_ptu`、`enable_stateless_reset`。native 的初始流控传输参数使用固定 16 MiB 常量，不读取 `QuicConfig.initial_max_data` / `initial_max_stream_data_*` |
| 连接统计 | ngtcp2 实现 V1 `getConnectionStats`；native 只暴露 V2，未实现该统计方法。ngtcp2 的 `retransmissions` 是 `bytes_in_flight / 1200` 的近似上界，不是精确重传计数 |
| 传输路径 | 内置 POSIX UDP 直接调用 Linux `socket` / `sendmmsg` / `recvmmsg`，且根模块无条件导入 `transport.zig`；非 Linux 目标需要先对该文件做条件编译或替换实现 |

## 构建

```bash
# 默认 native
zig build

# ngtcp2 路径（需先安装 libngtcp2 1.25.0）
zig build -Dengine=hybrid
zig build -Dengine=both

# 发布模式
zig build -Doptimize=ReleaseFast
```

| 选项 | 默认值 | 说明 |
|------|--------|------|
| `-Dengine=native\|hybrid\|both` | `native` | native 根模块为 `lib_native.zig`；hybrid/both 为 `lib.zig` 并链接 ngtcp2 |
| `-Dnative-tracked-packets=<n>` | `64` | native 每个 PN 空间的在途包容量，取值 64..256，越界构建期报错 |
| `-Dtest-filter="<keyword>"` | `""` | 只运行名称匹配关键词的测试 |

## 测试与门禁

```bash
# 默认 native 测试（同时运行单仓 check_style.py）
zig build test

# hybrid 测试
zig build test -Dengine=hybrid

# 过滤 QPACK / Huffman 测试
zig build test -Dtest-filter="QPACK"
zig build test -Dtest-filter="Huffman"

# 本地 9 阶段门禁
./scripts/ci_gate.sh
```

`scripts/ci_gate.sh` 依次执行：`git diff --check`、全量测试、QPACK 静态表过滤测试、Huffman 过滤测试、加密/依赖边界审计、配置接线审计、`zig fmt --check`、ReleaseFast 构建、硬编码绝对路径审计。

## 文档

- Wiki 首页：[docs/wiki/00-Home.md](docs/wiki/00-Home.md)
- 本 README 只记录可从当前源码确认的行为；Wiki 与源码不一致时，以源码为准。

## 相关项目

- [zlcore](../zlcore/) — 通用运行时基座，引用 zlquic 并注入生产 provider
- [zlstack](../zlstack/) — 用户态网络栈
- [zlwebserver](../zlwebserver/) — HTTP 服务器，经 zlcore 的 QUIC facade 使用 zlquic
