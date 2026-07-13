# zlquic

高性能 QUIC 协议库，基于 Zig 开发，支持 ngtcp2 混合引擎和自研原生引擎双模式。

## 架构

```
zlquic/
├── src/
│   ├── lib.zig                 # 模块入口
│   ├── config.zig              # QUIC 配置（25 个参数，含流控/拥塞/ACK/MTU）
│   ├── error.zig               # 错误定义（13 个错误码）
│   ├── transport.zig           # UDP 传输层（基于 zlcore.protocols.udp）
│   ├── engine/
│   │   ├── trait.zig           # QUIC 引擎抽象（VTable 模式）
│   │   └── ngtcp2/
│   │       ├── engine.zig      # ngtcp2 引擎实现（701 行）
│   │       └── binding.zig     # ngtcp2 C 绑定（@cImport）
│   ├── quic/
│   │   ├── connection.zig      # QUIC 连接（待实现）
│   │   └── stream.zig          # QUIC 流（待实现）
│   └── http3/
│       ├── server.zig          # HTTP/3 服务器（待实现）
│       ├── client.zig          # HTTP/3 客户端（待实现）
│       └── qpack.zig           # QPACK 编解码（待实现）
```

## 已实现 vs 待实现

| 模块 | 状态 | 说明 |
|------|------|------|
| `config.zig` | ✅ 完成 | 25 个配置参数，含 validate() 校验 |
| `error.zig` | ✅ 完成 | 13 个错误码 |
| `transport.zig` | ✅ 完成 | UDP 收发 + 零拷贝 recvFrom |
| `engine/trait.zig` | ✅ 完成 | VTable 接口（create/close/onUdpPacket/stats） |
| `engine/ngtcp2/engine.zig` | ✅ 完成 | ngtcp2 集成，22 个回调已注册 |
| `engine/ngtcp2/binding.zig` | ✅ 完成 | @cImport ngtcp2.h |
| `quic/connection.zig` | 🔶 待实现 | QUIC 连接状态机 |
| `quic/stream.zig` | 🔶 待实现 | QUIC 流管理 |
| `http3/server.zig` | 🔶 待实现 | HTTP/3 服务器 |
| `http3/client.zig` | 🔶 待实现 | HTTP/3 客户端 |
| `http3/qpack.zig` | 🔶 待实现 | QPACK 编解码 |

## 设计原则

1. **P2 收敛**：zlquic 只依赖 zlcore，所有 zlstack/zlink 类型通过 zlcore 间接访问
2. **引擎抽象**：通过 VTable 模式支持多引擎（ngtcp2 / native），上层代码无感知
3. **UDP 传输**：基于 `zlcore.protocols.udp`，不直接绑定 zlstack 实现
4. **零拷贝**：`recvFrom()` 返回 UdpPacket，直接操作原始缓冲，减少内存拷贝

## 依赖

- **Zig**: >= 0.13.0
- **zlcore**: `../zlcore`（本地依赖，提供 zlstack 后端和 UDP 抽象）
- **ngtcp2**: 系统库（仅 hybrid 模式）
- **OpenSSL**: 系统库（仅 hybrid 模式，用于 AEAD 加密）

## 构建

```bash
# Hybrid 模式（ngtcp2 + OpenSSL）
zig build -Dengine=hybrid -Dbackend-type=zlstack

# 原生模式（自研引擎占位）
zig build -Dengine=native -Dbackend-type=zlstack

# 发布模式
zig build -Dengine=hybrid -Dbackend-type=zlstack -Doptimize=ReleaseFast

# 运行测试
zig build test -Dengine=hybrid -Dbackend-type=zlstack
```

## 构建选项

| 选项 | 默认值 | 说明 |
|------|--------|------|
| `-Dengine=hybrid|native` | `hybrid` | QUIC 引擎实现 |
| `-Dbackend-type=posix|zlstack` | `zlstack` | 网络后端 |

## ngtcp2 引擎状态

`engine/ngtcp2/engine.zig`（701 行）实现了完整的 ngtcp2 集成：

| 功能 | 状态 | 说明 |
|------|------|------|
| 引擎初始化 | ✅ | 创建 ngtcp2 连接，设置传输参数 |
| 服务器连接创建 | ✅ | `ngtcp2_conn_server_new` |
| UDP 数据包处理 | ✅ | CID 解码 + `ngtcp2_conn_read_pkt` |
| 随机数生成 | ✅ | getrandom() 系统调用 |
| 连接 ID 管理 | ✅ | 随机 CID 生成 + 生命周期管理 |
| OpenSSL AEAD 上下文 | ✅ | EVP_CIPHER_CTX 创建/销毁 |
| 加密/解密回调 | 🔶 桩 | 返回 0（ngtcp2 内部处理） |
| 流数据回调 | 🔶 桩 | 收到数据后丢弃 |
| TLS 握手回调 | 🔶 桩 | 接收后记录日志 |
| 连接统计 | ✅ | 读取 ngtcp2_stats 并转换 |

## 协议栈

```
┌──────────────────────────────┐
│     HTTP/3 (待实现)          │
│   server / client / qpack    │
├──────────────────────────────┤
│     QUIC                     │
│   connection / stream (待实现)│
│   ngtcp2 engine / native     │
├──────────────────────────────┤
│     UDP Transport            │
│   zlcore.protocols.udp       │
├──────────────────────────────┤
│     Network Backend          │
│   zlstack / POSIX            │
└──────────────────────────────┘
```

## 配置参数

`QuicConfig` 包含 25 个可调参数，支持 `validate()` 校验：

| 类别 | 参数数 | 说明 |
|------|--------|------|
| 流控 | 6 | max_streams, max_data, max_stream_data |
| 连接 | 3 | idle_timeout, keep_alive |
| 拥塞 | 5 | cwnd, pacing |
| ACK | 3 | delay_exponent, max_delay, frequency |
| 连接 ID | 3 | active_limit, max_length |
| MTU | 3 | initial_ptu, max_ptu, max_datagram |
| TLS | 2 | cert_path, key_path |

## 相关项目

- [zlcore](../zlcore/) — 通用运行时基座（UDP 抽象依赖）
- [zlstack](../zlstack/) — 用户态网络栈
- [zlwebserver](../zlwebserver/) — HTTP 服务器（使用 zlquic 实现 HTTP/3）