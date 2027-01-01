# 15 · 路线图（TARGET）

> 状态：TARGET（2026-12-21 基于源码核对）。本文只列后续优先级与验收前提，
> 不把未实现能力写成 CURRENT；当前能力边界见 [14-Protocol-Compliance.md](14-Protocol-Compliance.md)。

## 1. 现状基线（CURRENT 摘要）

- 默认 `-Dengine=native`：纯 Zig、零 C 依赖；`-Dengine=hybrid` 为 ngtcp2 回退路径（仅显式选择时链接）。
- 协议版本仅 **QUIC v1**；不宣告 `max_datagram_frame_size`，未实现 RFC 9221 DATAGRAM。
- HTTP/3 仅 **QPACK 静态表**（动态表数据结构存在但主路径宣告 capacity=0）；不实现 HTTP/3 Push 消费。
- 0-RTT：服务端（native + hybrid/ngtcp2）与 native 内置客户端/`h3://` 上游客户端早期数据代码路径已贯通；权威双机互操作与降级验证仍待补（2026-12-21 源码核查）。
- `zlwebserver`/`zlcore` 通过 zlcore 间接消费 zlquic；hybrid/ngtcp2 仅作为回退路径保留。

## 2. 优先级路线

### P0：DATAGRAM（RFC 9221）

目标：在 native 引擎与 HTTP/3 上层提供真实可用的不可靠数据报能力，而不是只宣告参数。

- 协议层：`max_datagram_frame_size` 传输参数编解码、DATAGRAM 帧（type 0x30/0x31）解析/发送、拥塞控制与 PMTU/MTU 约束、丢包不计重传。
- HTTP/3 上层：`H3_DATAGRAM` SETTINGS（RFC 9297）协商与 API 出口；未协商/未启用时 fail-closed。
- 验收前提：
  - 协议符合性测试（帧边界/MTU/未协商拒绝/对端最大尺寸 0 语义）；
  - `zlbench` H3 aioquic 冒烟证据（含与不支持 DATAGRAM 对端的互通回退）；
  - 在未实现前继续保持“不宣告 `max_datagram_frame_size`”。

### P1：0-RTT 早期数据（贯通与防护）

目标：把已有 0-RTT 代码点收敛为可验证的端到端能力与安全降级。

- 客户端/服务端早期数据处理与拒绝回退（`onEarlyDataRejected` / 重试语义）、票据与密钥生命周期一致性；
- 防重放边界与配置开关（默认关闭，显式启用）；
- 验收前提：native/hybrid 双引擎行为对齐测试 + aioquic/自研客户端回环 + `zlbench` H3 aioquic 冒烟。

### P2：QUIC v2 及其他扩展

- QUIC v2（RFC 9369）版本号/类型映射与版本协商；
- 其他扩展按真实上层需求评估（如 QPACK 动态表接入主路径需先满足 HTTP/3 互操作证据）。

### 回退路径策略

- `engine=hybrid`（ngtcp2）仅作为回退路径，不新增独有能力；新增协议能力先在 native 落地并以兼容性测试锁定，再评估是否需要在 hybrid 对齐。

## 3. 每项发布门槛

1. `zig build test --summary all`；
2. `zig build test-fuzz-smoke` / `zig build test-fuzz-corpus`（解析边界，必要时补 corpus）；
3. `zig build fuzz-asan`（构建并运行 ASAN/UBSAN 自 fuzz）；
4. `./scripts/ci_gate.sh` 全绿；
5. 更新 [14-Protocol-Compliance.md](14-Protocol-Compliance.md) 与本路线图状态，附可复现证据。
