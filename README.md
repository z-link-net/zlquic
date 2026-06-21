# zlquic

高性能 QUIC 协议库，基于 Zig 开发，支持 ngtcp2 混合引擎和自研原生引擎。

## 架构

```
zlquic/
├── src/
│   ├── lib.zig              # 库入口
│   ├── config.zig           # QUIC 配置
│   ├── error.zig            # 错误定义
│   ├── transport.zig        # UDP 传输层（基于 zlcore.protocols.udp）
│   ├── engine/
│   │   ├── trait.zig        # QUIC 引擎抽象（VTable 模式）
│   │   └── ngtcp2/
│   │       ├── engine.zig   # ngtcp2 引擎实现
│   │       └── binding.zig  # ngtcp2 C 绑定
│   ├── quic/
│   │   ├── connection.zig   # QUIC 连接（待实现）
│   │   └── stream.zig       # QUIC 流（待实现）
│   └── http3/
│       ├── server.zig       # HTTP/3 服务器（待实现）
│       ├── client.zig       # HTTP/3 客户端（待实现）
│       └── qpack.zig        # QPACK 编解码（待实现）
```

## 依赖

- **Zig**: >= 0.13.0
- **zlcore**: `../zlcore`（本地依赖，提供 zlstack 后端和 UDP 抽象）
- **ngtcp2**: 系统库（仅 hybrid 模式需要）
- **OpenSSL**: 系统库（仅 hybrid 模式需要，用于 AEAD 加密）

## 构建

```bash
# Hybrid 模式（ngtcp2 + OpenSSL）
zig build -Dengine=hybrid -Dbackend-type=zlstack -Doptimize=Debug

# 原生模式（自研引擎，占位）
zig build -Dengine=native -Dbackend-type=zlstack -Doptimize=Debug

# 发布模式
zig build -Dengine=hybrid -Dbackend-type=zlstack -Doptimize=ReleaseFast
```

### 构建选项

| 选项 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `engine` | `[]const u8` | `"hybrid"` | QUIC 引擎：`hybrid`（ngtcp2）或 `native`（自研） |
| `backend-type` | `enum` | `.zlstack` | 网络后端：`posix`（内核）或 `zlstack`（自研） |
| `optimize` | `enum` | `.Debug` | 优化级别：`Debug` / `ReleaseSafe` / `ReleaseFast` / `ReleaseSmall` |

## 运行测试

```bash
zig build test -Dengine=hybrid -Dbackend-type=zlstack
```

## 设计原则

1. **P2 收敛**: zlquic 只依赖 zlcore，所有 zlstack/zlink 类型通过 zlcore 间接访问
2. **引擎抽象**: 通过 VTable 模式支持多引擎（ngtcp2 / native），上层代码无感知
3. **UDP 传输**: 基于 `zlcore.protocols.udp`，不直接绑定 zlstack 实现
4. **零拷贝**: 传输层支持零拷贝接收（`recvZc`），减少内存拷贝开销

## 待实现

- [ ] `quic/connection.zig` — QUIC 连接状态机
- [ ] `quic/stream.zig` — QUIC 流管理
- [ ] `http3/server.zig` — HTTP/3 服务器
- [ ] `http3/client.zig` — HTTP/3 客户端
- [ ] `http3/qpack.zig` — QPACK 编解码
- [ ] `native` 引擎实现

## 协议栈

```
┌─────────────────────────┐
│       HTTP/3            │  ← 待实现
├─────────────────────────┤
│       QUIC              │  ← ngtcp2 / native
├─────────────────────────┤
│       UDP Transport     │  ← zlcore.protocols.udp
├─────────────────────────┤
│       zlstack / POSIX   │  ← 网络后端
└─────────────────────────┘
```
