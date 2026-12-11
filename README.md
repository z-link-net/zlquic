# zlquic

QUIC / HTTP/3 协议库，基于 Zig 开发；默认使用自研原生引擎（纯 Zig、零 C 依赖），ngtcp2 仅作为 hybrid 可选路径保留。

> 完整技术文档见 Repo Wiki：[docs/wiki/00-Home.md](docs/wiki/00-Home.md)（架构、Provider 接口、引擎、连接与流、传输、HTTP/3、QPACK、配置、构建门禁、API 参考、集成指南、源码地图、安全审计、协议合规共 17 篇）。
>
> 状态：CURRENT（2026-12-11 源码核查）。规模：`src/` 下 55 个 .zig 文件、27,669 行；顶层测试 287 命名 + 5 匿名 = 292。
>
> native 是默认引擎；ngtcp2 相关文档（[03-Ngtcp2-Engine.md](docs/wiki/03-Ngtcp2-Engine.md) 等）描述的是 **hybrid 路径**，仅在 `-Dengine=hybrid` 或 `both` 时编入。

## 架构

```
zlquic/
├── src/
│   ├── lib.zig                    # 模块入口
│   ├── config.zig                 # QUIC 配置（24 个参数，含流控/拥塞/ACK/MTU）
│   ├── errors.zig                 # 错误定义（QuicError，37 个错误码）
│   ├── crypto_provider.zig        # 加密提供者接口（CryptoProvider VTable）
│   ├── transport_provider.zig     # 传输提供者接口（TransportProvider VTable）
│   ├── tls_provider.zig           # TLS 握手提供者接口（TlsHandshakeProvider VTable）
│   ├── lib_native.zig             # 默认根模块（native 引擎）
│   ├── transport.zig              # UDP 传输层（基于 TransportProvider 接口）
│   ├── engine/
│   │   ├── trait.zig              # QUIC 引擎抽象（VTable 模式）
│   │   ├── native/                # 默认：自研纯 Zig QUIC 引擎（零 C 依赖）
│   │   │   ├── engine.zig         # 引擎主体与生命周期编排
│   │   │   ├── connection.zig     # 连接状态机
│   │   │   ├── packet.zig/frame.zig/crypto.zig
│   │   │   ├── recovery.zig/retransmit.zig/congestion.zig
│   │   │   └── h3_adapter.zig     # HTTP/3 适配
│   │   └── ngtcp2/                # 仅 hybrid 回退：ngtcp2 C 集成
│   │       ├── engine.zig         # ngtcp2 引擎实现
│   │       ├── binding.zig        # ngtcp2 C 绑定（@cImport，不含 OpenSSL）
│   │       └── crypto.zig         # ngtcp2 加密回调适配（通过 CryptoProvider 委托）
│   ├── quic/
│   │   ├── connection.zig         # QUIC 连接
│   │   └── stream.zig             # QUIC 流
│   └── http3/
│       ├── server.zig             # HTTP/3 服务器
│       ├── client.zig             # HTTP/3 客户端
│       ├── qpack.zig              # QPACK 编解码（99 项静态表 + 首字符分发）
│       ├── qpack_dyn.zig          # QPACK 动态表状态机（尚未接主路径）
│       └── huffman.zig            # Comptime Huffman Trie 解码
```

## 加密边界

**zlquic 不实现任何加密原语。** 所有 AEAD / HKDF / Header Protection 操作通过 `CryptoProvider` 接口由外部注入。

```
┌──────────────────────────────────────────────────────┐
│                    zlcore                             │
│  ┌─────────────┐    ┌──────────────────────────────┐ │
│  │ traits.crypto│    │ impl/quic/quic_crypto.zig   │ │
│  │ (AEAD/HKDF)  │◀──│ QuicCryptoProvider           │ │
│  └─────────────┘    │ (实现 CryptoProvider VTable) │ │
│                     └──────────┬───────────────────┘ │
│  ┌─────────────┐    ┌──────────┴───────────────────┐ │
│  │ protocols.udp│    │ impl/quic/quic_transport.zig│ │
│  │ (UDP 收发)   │◀──│ QuicTransportProvider        │ │
│  └─────────────┘    │ (实现 TransportProvider)     │ │
│                     └──────────┬───────────────────┘ │
│                                │ 注入                  │
└────────────────────────────────┼─────────────────────┘
                                 │
                    ┌────────────▼────────────────────┐
                    │           zlquic                  │
                    │  ┌─────────────────────────────┐ │
                    │  │ CryptoProvider 接口          │ │
                    │  │ (AEAD/HKDF/HP/random)       │ │
                    │  └─────────────────────────────┘ │
                    │  ┌─────────────────────────────┐ │
                    │  │ TransportProvider 接口       │ │
                    │  │ (open/close/sendTo/recv)    │ │
                    │  └─────────────────────────────┘ │
                    │  ┌─────────────────────────────┐ │
                    │  │ native engine (default)      │ │
                    │  │ ngtcp2 (hybrid fallback)     │ │
                    │  │ (QUIC 协议状态机)            │ │
                    │  └─────────────────────────────┘ │
                    └──────────────────────────────────┘
```

### 依赖方向

```
zlcore ──引用──▶ zlquic（zlcore 是引用方，向 zlquic 注入 provider）
```

- **zlcore** 引用 zlquic 来执行实际的 QUIC 协议操作
- **zlquic** 不依赖 zlcore，只实现 QUIC 协议逻辑
- **加密** 由 zlcore 实现（traits.crypto），通过 CryptoProvider 接口注入
- **传输** 由 zlcore 实现（protocols.udp），通过 TransportProvider 接口注入
- **app 应用** 使用 zlcore，zlcore 内部引用 zlquic 执行 QUIC

### 加密边界不越界

| 操作 | 归属 | 说明 |
|------|------|------|
| AEAD 加解密 | zlcore | 通过 CryptoProvider 接口暴露给 zlquic |
| HKDF 密钥派生 | zlcore | 通过 CryptoProvider 接口暴露给 zlquic |
| Header Protection | zlcore | 通过 CryptoProvider 接口暴露给 zlquic |
| Initial Secrets 派生 | zlquic | 调用 CryptoProvider.hkdfExtract/Expand 组合实现 |
| 随机数生成 | zlcore | 通过 CryptoProvider.randomBytes 暴露 |
| QUIC 帧解析 | zlquic | 纯协议逻辑 |
| QUIC 流控/拥塞 | zlquic | 纯协议逻辑 |
| QUIC 连接状态机 | zlquic | 纯协议逻辑 |

## 已实现 vs 待实现

| 模块 | 状态 | 说明 |
|------|------|------|
| `config.zig` | ✅ 完成 | 24 个配置参数，含 validate() 校验；native 引擎消费全部字段，hybrid 下 `handshake_timeout_ms` / `initial_rtt_ms` / `congestion_control` 等接线到 ngtcp2 settings |
| `errors.zig` | ✅ 完成 | QuicError 枚举，37 个错误码（传输/CRYPTO/HTTP3/QPACK 四分区） |
| `crypto_provider.zig` | ✅ 完成 | CryptoProvider VTable 接口 |
| `transport_provider.zig` | ✅ 完成 | TransportProvider VTable 接口 |
| `tls_provider.zig` | ✅ 完成 | TlsHandshakeProvider VTable 接口（processClientHello/Finished） |
| `transport.zig` | ✅ 完成 | 基于 TransportProvider 的 UDP 传输 |
| `engine/trait.zig` | ✅ 完成 | VTable 接口（create/close/onUdpPacket/stats） |
| `engine/native/` | ✅ 完成（默认） | 自研纯 Zig QUIC 引擎：连接/丢包恢复/重传/拥塞控制/密钥更新/连接迁移/PMTU/H3 适配 |
| `engine/ngtcp2/engine.zig` | ✅ 完成（hybrid 回退） | ngtcp2 集成，18 个回调已注册；仅 `-Dengine=hybrid\|both` 编入 |
| `engine/ngtcp2/binding.zig` | ✅ 完成（hybrid 回退） | @cImport ngtcp2.h（不含 OpenSSL） |
| `engine/ngtcp2/crypto.zig` | ✅ 完成（hybrid 回退） | ngtcp2 加密回调通过 CryptoProvider 委托 |
| `quic/connection.zig` | ✅ 完成 | QUIC 连接状态机 |
| `quic/stream.zig` | ✅ 完成 | QUIC 流管理 |
| `http3/server.zig` | ✅ 完成 | HTTP/3 服务器（帧编解码 + 响应模板） |
| `http3/client.zig` | ✅ 完成 | HTTP/3 客户端（请求编码 + 响应解析 + 控制流/QPACK 流初始化） |
| `http3/qpack.zig` | ✅ 完成 | QPACK 编解码（99 项静态表 + 6-bit prefix 溢出对合 + 首字符分发 + Comptime Huffman Trie；不支持动态表，peer 侧发 0x80~0xbf 视为协议错误） |

## 当前限制（CURRENT）

| 项 | 现状 | 说明 |
|----|------|------|
| 引擎 | 默认 native（自研纯 Zig），hybrid (ngtcp2 1.25.0) 需显式 `-Dengine=hybrid` | 根模块相应切换 `lib_native.zig` / `lib.zig`，并通过 `has_ngtcp2_engine` 能力标志供下游编译期门控 |
| QUIC 版本 | 仅 v1 | 不支持 QUIC v2 / draft |
| DATAGRAM | 不支持 | 未实现 RFC 9221，且不宣告 `max_datagram_frame_size` |
| 0-RTT | 不支持 | 无 early data 路径 |
| AEAD 数据面 | AES-128-GCM | `createAeadCtx` 当前按 16 字节密钥建 AES-128；AES-256/ChaCha20-Poly1305 需要 zlcore TLS 层先协商并派生 32B key 才能端到端生效 |
| 传输地址族 | 双栈监听 | `transport.zig` 用 AF_INET6 + IPV6_V6ONLY=0 单 socket 同时收 v4/v6（内核无 IPv6 时回退 AF_INET）；RemoteAddr 带 ipv6 字段，v4 以 v4-mapped 呈现 |
| QPACK 动态表 | 未实现 | 宣告 `qpack_max_table_capacity=0`；`decodeHeaders` 收到 0x80~0xbf 直接 fail-closed |
| 精确重传计数 | native 精确统计；hybrid 为近似 | native 侧按实际重传跟踪；hybrid 下 `Stats.retransmissions` 仍为 `bytes_in_flight / MTU` 上界近似（ngtcp2 conn_info 未暴露） |

## 2026-12 能力

- 大文件流式响应与客户端流回收：stream 池 `acquire`/`release`，`pending_stream_reclaim` 处理待回收流。
- 连接迁移路径校验：`engine/native/connection_migration.zig` 使用 PATH_CHALLENGE / PATH_RESPONSE 校验新路径，维护主候选与并发候选。
- PMTU 探测：由 `config.enable_pmtud` 控制，实现在 `engine/native/connection_mtu.zig`。

> 注：`src/lib.zig` 末尾「已删除死模块」注释称 `native_engine.zig` 不存在、实际只有 ngtcp2，该注释已滞后；native 是默认引擎（`src/engine/native/`），本 README 与 Wiki 以此为准。

## 设计原则

1. **加密边界不越界**：zlquic 不实现任何加密原语，全部通过 CryptoProvider 接口由 zlcore 注入
2. **传输边界不越界**：zlquic 不直接依赖任何网络后端，通过 TransportProvider 接口由 zlcore 注入
3. **引擎抽象**：通过 VTable 模式支持多引擎（native / ngtcp2），上层代码无感知；native 为默认主路径，ngtcp2 仅 hybrid 回退
4. **默认零 C 依赖**：native 引擎为纯 Zig；仅 hybrid 回退路径链接 ngtcp2 C 库，不依赖 OpenSSL
5. **P2 收敛**：zlcore 作为唯一外部契约面，app 应用通过 zlcore 间接使用 zlquic

## 依赖

- **Zig**: >= 0.16.0
- **ngtcp2**: 系统库（仅 hybrid 模式，QUIC 协议库）；CI 与本地统一用 `./scripts/install_ngtcp2.sh` 安装钉死的 v1.25.0（发行版包版本过旧）
- **不依赖 OpenSSL**: 加密通过 CryptoProvider 由 zlcore 注入
- **不依赖 zlcore**: 依赖方向已反转，zlcore 引用 zlquic

## 验证与门禁

```bash
# 本地 fail-closed 门禁（改动必跑：静态检查 + 全量回归 + 99项QPACK覆盖 + Huffman填充校验 + 边界审计）
./scripts/ci_gate.sh

# 运行全量单元与协议测试（顶层测试 287 命名 + 5 匿名 = 292。覆盖 QPACK 99 项全表 roundtrip + 6-bit 边界 + 手工 AES-128-GCM NIST/FIPS KAT + std.crypto 差分 + config 边界）
zig build test

# 按关键词过滤测试
zig build test -Dtest-filter="QPACK"
zig build test -Dtest-filter="Huffman"
```

## 构建

```bash
# 默认构建（native 自研引擎，零 C 依赖）
zig build

# 切换 ngtcp2（需先 ./scripts/install_ngtcp2.sh）
zig build -Dengine=hybrid

# 发布模式
zig build -Doptimize=ReleaseFast
```

## 构建选项

| 选项 | 默认值 | 说明 |
|------|--------|------|
| `-Dengine=hybrid\|native\|both` | `native` | QUIC 引擎实现；hybrid 链接 ngtcp2，both 同时编入两引擎 |
| `-Dnative-tracked-packets=<n>` | `64` | native 每个 PN 空间在途包容量，允许 64..256，越界构建期报错 |
| `-Dtest-filter="<keyword>"` | `""` | 仅运行名称匹配关键词的测试 |

## 协议栈

```
┌──────────────────────────────┐
│     HTTP/3                      │
│   server / client / qpack      │
│   huffman / response template  │
├──────────────────────────────┤
│     QUIC                     │
│   connection / stream        │
│   native engine (default)    │
│   ngtcp2 engine (hybrid)     │
├──────────────────────────────┤
│     CryptoProvider 接口      │
│   (AEAD/HKDF/HP — 由 zlcore) │
├──────────────────────────────┤
│     TransportProvider 接口   │
│   (UDP — 由 zlcore)          │
└──────────────────────────────┘
```

## 相关项目

- [zlcore](../zlcore/) — 通用运行时基座（引用 zlquic，注入加密和传输 provider）
- [zlstack](../zlstack/) — 用户态网络栈
- [zlwebserver](../zlwebserver/) — HTTP 服务器（通过 zlcore 间接使用 zlquic 实现 HTTP/3）
