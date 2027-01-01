# zlquic Wiki

状态：CURRENT（2026-12-31 源码核查）

QUIC / HTTP/3 协议库，基于 Zig 0.16 开发；默认使用自研原生引擎（纯 Zig、零 C 依赖），ngtcp2 混合引擎作为可选路径保留。

## 📚 文档导航

| 编号 | 文档 | 内容 | 适用读者 |
|------|------|------|----------|
| — | [Home](00-Home.md) | 文档导航、快速开始、架构概览、项目状态 | 全部 |
| 01 | [Architecture](01-Architecture.md) | 总体架构、模块分层、依赖方向、数据流 | 架构师、新成员 |
| 02 | [Provider Interfaces](02-Provider-Interfaces.md) | CryptoProvider / TransportProvider / TlsHandshakeProvider VTable 契约 | 集成开发者 |
| 03 | [Ngtcp2 Engine (Hybrid Fallback)](03-Ngtcp2-Engine.md) | ngtcp2 引擎：回调、收包、握手、TX 驱动、超时、GOAWAY（仅 hybrid 回退） | 引擎开发者 |
| 04 | [Connection & Stream](04-Connection-and-Stream.md) | 连接六态状态机、流乱序重组、流控 | 协议开发者 |
| 05 | [Transport](05-Transport.md) | UDP 双栈 socket、sendmmsg/recvmmsg 批量收发 | 传输层开发者 |
| 06 | [HTTP/3](06-HTTP3.md) | HTTP/3 帧编解码、服务端/客户端、响应模板 | HTTP/3 开发者 |
| 07 | [QPACK & Huffman](07-QPACK-Huffman.md) | QPACK 99 项静态表+动态表、Comptime Huffman Trie | HTTP/3 开发者 |
| 08 | [Config, Errors & Logging](08-Config-Errors-Logging.md) | 24 参数 QuicConfig、37 错误码、分级日志与限流 | 运维、调试 |
| 09 | [Building & Testing](09-Building-and-Testing.md) | 构建选项、CI 门禁 9 阶段、ngtcp2 安装、测试覆盖 | CI/CD、开发者 |
| 10 | [API Reference](10-API-Reference.md) | 全模块公共 API 清单 | 集成开发者 |
| 11 | [Integration & Quickstart](11-Integration-Quickstart.md) | zlcore 集成、provider 注入、事件循环、多 Worker | 上层集成者 |
| 12 | [Source Code Map](12-Source-Code-Map.md) | 源码地图、文件规模、维护任务清单 | 维护者 |
| 13 | [Security & Boundaries](13-Security-and-Boundaries.md) | 加密边界、fail-closed 策略、熵降级、Stateless Reset | 安全审计 |
| 14 | [Protocol Compliance](14-Protocol-Compliance.md) | RFC 覆盖矩阵、已落地/未实现项、对端行为矩阵 | 互操作评估 |
| 15 | [Roadmap](15-Roadmap.md) | TARGET 路线图：DATAGRAM → 0-RTT → QUIC v2，验收门槛 | 规划、选型 |

## 🚀 快速开始

```bash
# 1. 构建（默认 native 自研引擎，零 C 依赖；切换 ngtcp2 用 -Dengine=hybrid）
zig build

#    （仅 hybrid/both 需要）安装 ngtcp2 1.25.0
# ./scripts/install_ngtcp2.sh

# 2. 运行全量测试（顶层测试 314 命名 + 5 匿名 = 319，2026-12-31 静态计数）
zig build test

# 3. 本地 CI 门禁（9 阶段全量验证）
./scripts/ci_gate.sh
```

构建选项：`-Dengine=native`（默认）/ `hybrid` / `both`；`-Dnative-tracked-packets` 可选 64..256（默认 64，超出范围构建期报错）。

## 🏗 架构概览

```
┌──────────────────────────────────────────────┐
│  HTTP/3   server.zig / client.zig             │  src/http3/
│           qpack.zig / qpack_dyn.zig           │
│           huffman.zig                         │
├──────────────────────────────────────────────┤
│  QUIC     connection.zig / stream.zig         │  src/quic/
│  语义层    engine/trait.zig（引擎抽象 VTable）  │  src/engine/
│           engine/native/（默认，自研纯 Zig）    │
│           engine/ngtcp2/（hybrid 回退）         │
├──────────────────────────────────────────────┤
│  接口层   crypto_provider.zig                 │
│           transport_provider.zig              │  src/
│           tls_provider.zig                    │
│           transport.zig（内置 POSIX 实现）     │
├──────────────────────────────────────────────┤
│  基础设施  config.zig / errors.zig /          │
│           logging.zig / lib.zig               │
└──────────────────────────────────────────────┘
```

## 🔐 核心设计原则

1. **加密边界不越界** — zlquic 不实现任何加密原语，全部通过 `CryptoProvider` 接口由 zlcore 注入
2. **传输边界不越界** — zlquic 不直接依赖任何网络后端，通过 `TransportProvider` 接口由 zlcore 注入
3. **引擎抽象** — 通过 VTable 模式支持多引擎（native / ngtcp2），上层代码无需区分引擎；native 为默认主路径
4. **默认零 C 依赖** — native 引擎为纯 Zig；仅 hybrid 回退链接 ngtcp2 C 库，不依赖 OpenSSL
5. **P2 收敛** — zlcore 作为唯一外部契约面，app 应用通过 zlcore 间接使用 zlquic

## 🔗 相关项目

- **zlcore** — 通用运行时基座（引用 zlquic，注入加密和传输 provider）
- **zlstack** — 用户态网络栈
- **zlwebserver** — HTTP 服务器（通过 zlcore 间接使用 zlquic 实现 HTTP/3）
- **zlbench** — 压测工具

## 项目状态（CURRENT，2026-12-31 源码核查）

- 规模：`src/` 下 59 个 .zig 文件、32,877 行；顶层测试 314 个命名 + 5 个匿名 = 319；本 Wiki 18 页。
- 引擎：默认 `-Dengine=native`（纯 Zig、零 C 依赖，不链接 ngtcp2）；仅 `-Dengine=hybrid` 才链接 libngtcp2；`-Dnative-tracked-packets` 可选 64..256，默认 64。
- 2026-12 能力：
  - 大文件流式响应与客户端流回收（stream 池 `acquire`/`release`，`pending_stream_reclaim`）。
  - native send pacing（`enable_pacing`/`pacing_burst_packets`）；IPv6 对端地址贯穿 native/hybrid；`max_unvalidated_connections`；弱签名证书拒绝与 X.509 路径/用途约束；H3 tunnel（`native/h3_tunnel.zig`、`ngtcp2/h3_support.zig`）。
  - 连接迁移路径校验：`connection_migration.zig` 使用 PATH_CHALLENGE / PATH_RESPONSE，支持主候选与并发候选。
  - PMTU 探测由 `config.enable_pmtud` 控制（`connection_mtu.zig`）。
- 协议边界（native）：只支持 QUIC v1；不支持 QUIC v2 / draft、DATAGRAM（RFC 9221，且不宣告 `max_datagram_frame_size`）；0-RTT 服务端/客户端路径已实现（`[tls].enable_0rtt` 默认开启，单次票据防重放，见 zlwebserver `15-limitations-roadmap.md`）。

> 注：`src/lib.zig` 末尾保留了一条「已删除死模块」的旧注释，其中称 `native_engine.zig` 不存在、实际只有 ngtcp2。该注释**已滞后**：native 引擎是默认实现（`engine/native/`），文档以此为准。
