# 05 · UDP 传输层

定义：[src/transport.zig](../../src/transport.zig)。两种形态共用同一 `UdpTransport` 结构：

- **provider 模式**（生产路径）：`initWithProvider(provider, port)`，收发全部转发给注入的 `TransportProvider`（zlcore 的 POSIX/XDP/DPDK/TAP 后端）；
- **原生模式**（独立运行/测试）：`init(port)` 直接建 Linux socket，自带批量收发。

## 1. 原生 socket 的初始化策略

`UdpTransport.init(port)`：

1. **双栈监听**：优先 `AF_INET6` + `IPV6_V6ONLY=0`，单个 socket 同时接收 IPv4/IPv6 UDP（v4 报文以 v4-mapped `::ffff:a.b.c.d` 呈现）；内核未启用 IPv6（`EAFNOSUPPORT`）时回退 `AF_INET` 单栈；
2. **`SO_REUSEPORT`**：在任何 bind 之前设置。多 worker HTTP/3 场景下每个 worker 都对同一 UDP 端口调用 `init()`，缺了这个选项第二个 worker 会 `EADDRINUSE`（曾是 12.5 启动阻塞项）；
3. socket 一律 `NONBLOCK | CLOEXEC`；双栈 bind 失败**不**轻易回退（可能只是端口占用），直接报 `AddressInUse` 让运维感知。

## 2. 地址解析：`fillPeer`

把内核回填的 `SockRaw`（128 字节 `sockaddr_storage` 等价物，Zig 0.16 std 未直接暴露故手写）转成 `UdpDatagram` 地址字段：

- `AF_INET`：`remote_ip` 给**主机字节序** u32（旧 v4 分支曾直接给网络序，跨层口径不一致，已统一）；
- `AF_INET6`：检测 v4-mapped 前缀（`0*10 || ff ff`）还原为 `.ipv4`，否则保留 16 字节网络序 `remote_ip6` + `.ipv6`；
- 其他地址族返回 null（调用方只交付已解析的前缀报文）。

## 3. 发送路径

- `sendToAddr(dst, data)`（主 API）：provider 存在则转发；原生路径按 `dst.family` 构造 `sockaddr_in` / `sockaddr_in6` 调 `sendto`（`MSG_NOSIGNAL`）；
- `sendTo(ip, port, data)`（兼容 API）：包装成 `.ipv4` 的 `RemoteAddr` 后走 `sendToAddr`；
- `sendmmsgBatch(msgs)`（UDP GSO 批量发送）：provider 有 `sendBatch` 则转发；原生路径栈上组装 `mmsghdr` 数组（上限 64，UIO_MAXIOV 内核约束下实际 64 足够）调 `sendmmsg`。**部分成功或整体失败时，剩余报文逐个 `sendToAddr` 补发** —— 批量接口对调用方的契约是"返回值即已投递数量"，静默丢弃会在 TX 路径留空洞。

> 回归背景：旧实现手写 `syscall3`，`sendmmsg` 少传第 4 参 flags（落在未初始化寄存器 = 给内核传随机 flags）；`recvmmsg` 的 vlen 传成 0（内核按"收 0 个报文"处理，批量收包恒返回 0）。现改用 `std.os.linux.sendmmsg/recvmmsg` 强类型封装，并有环回批量收发测试锁定。

## 4. 接收路径

- `recvmmsgBatch(out_bufs, out_dgrams)`：一次 `recvmmsg` 批量收取（≤64）；内核回填长度可能超缓冲（截断），`@min` 夹到可用长度再交付；errno 归一化与单包路径一致；
- `recvBatch(out)`（推荐入口）：
  - provider 实现 `recvBatch` → 直取批量；返回 0 视为 `error.WouldBlock`；
  - provider 只有 `recvDatagram`（零拷贝 XDP 等）→ **保持单包语义**（返回 0 或 1）：这条路径没有 syscall 摊薄空间，批量还会一次攥住 N 份租约；
  - provider 无批量接口或原生 socket → 走批量缓冲池路径；
- **批量收包缓冲池**：`RECV_BATCH = 64` 条 × 64KB，惰性分配（`ensureRecvPool`），池内每个视图独占一条缓冲、互不覆盖；任一条分配失败整体回退不留半初始化池，调用方把"拿不到池"当作"这轮只能单包收"。视图 `data` 的生命周期到下一次 `recvBatch` 为止。

返回值语义与 `recvDatagram` 对齐：`error.WouldBlock` = 本轮无可读报文，其余错误原样上报（不吞硬故障）；返回 0 只可能是 `out` 长度为 0。

## 5. errno → 语义错误分类（`SendError`）

早期除 `EAGAIN` 外全部塌缩成 `error.SystemResources`，调用方分不清三种性质完全不同的情况。现在 `posixSendErrnoToError` 细分：

| 类别 | errno | 语义 | 正确处置 |
|------|-------|------|----------|
| 稍后重试 | `EAGAIN` / `EINTR` / `ENOBUFS` | `WouldBlock` | 连接留在队列下轮续发 |
| 报文本身发不出去 | `EMSGSIZE` | `MessageOversize` | 丢弃该报文（超过路径 MTU） |
| 路径不通 | `EHOSTUNREACH` / `ENETUNREACH` / `ENETDOWN` | `NetworkUnreachable` | 关闭连接 |
| 对端拒绝 | `ECONNREFUSED` | `ConnectionRefused` | 关闭连接 |
| 权限 | `EPERM` / `EACCES` | `PermissionDenied` | 上报配置问题 |
| 其他 | … | `SystemResources` | 上报 |

## 6. flushTx

`flushTx()` 仅在 provider 模式生效（转发 `vtable.flushTx`），用于用户态后端（AF_XDP/DPDK）的 eventfd 通知；原生 socket 路径为 no-op。接口契约见 [02-Provider-Interfaces.md](02-Provider-Interfaces.md) §2。

## 7. 测试覆盖

- errno 分类逐条断言（不再混为一谈）；
- `recvBatch` 环回多报文收取：验证地址族不被压平（IPv6 视图的 `toRemoteAddr()` 若被默认成 `.ipv4`，回包会发往 `0.0.0.0`，连接直接不可达）；
- `sendmmsgBatch`/`recvmmsgBatch` 环回批量收发一致性（锁定 vlen/flags 回归）；非阻塞 socket 用有界重试 + poll 消除调度抖动导致的 flaky。

下一步阅读：[06-HTTP3.md](06-HTTP3.md)。
