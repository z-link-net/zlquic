# 13 · 安全边界与 Fail-Closed 策略

> 默认引擎为 native（纯 Zig，`@cImport` 为零）；本页涉及 ngtcp2 回调的段落描述的是 hybrid 回退路径。native 侧的密钥材料在 `engine/native/crypto.zig` / `key_update.zig` 中管理，同样遵循"密钥用毕清零、认证失败 fail-closed"的约束。

## 1. 加密边界

zlquic 在加密方面遵循严格的设计原则：**不实现任何加密原语，全部通过 provider 接口注入**。

### 1.1 边界审计

CI 门禁第 5 阶段（`audit_boundary`）静态扫描源码：

- `grep -r "openssl/" src/` —— 零匹配（不引入 OpenSSL 头文件）；
- `grep -r '@import("zlcore")' src/` —— 零匹配（不反向依赖 zlcore）；
- `grep -r '@cImport' src/` —— 默认 native 构建为零；仅 hybrid 回退的 [binding.zig](../../src/engine/ngtcp2/binding.zig) 引入 ngtcp2.h。

### 1.2 密钥材料生命周期

| 阶段 | 操作 | 安全措施 |
|------|------|----------|
| 派生 | `deriveInitialSecrets(dcid)` | 用毕 `defer secureClear()` |
| 安装 | `recvClientInitialCallback` | AEAD/HP 上下文包装进 ngtcp2 |
| 轮换 | `updateKeyCallback` | `KeyMaterial` 用毕 `secureClear`；`AppSecrets` 的 `secureClear` 由 provider 实现负责 |
| 销毁 | `deleteCryptoAeadCtxCallback` | wrapper 释放前 `@memset` 清零 |
| 引擎销毁 | `Ngtcp2Engine.deinit` | 安全清零 rx/tx KeyMaterial |

`DefaultCryptoProvider` 的 `aeadDestroy` / `hpDestroy` 均先 `@memset` 清零密钥/轮密钥再释放。

## 2. Fail-Closed 策略

"宁可断连接，不可带着错误状态继续跑"是贯穿全引擎的安全基线：

| 场景 | Fail-Closed 行为 |
|------|-----------------|
| `processClientHello` 失败 | 返回 `NGTCP2_ERR_CALLBACK_FAILURE`，ngtcp2 销毁连接 |
| `processClientFinished` 失败 | 同上 |
| `updateKeyCallback` 失败 | 同上（不带着旧密钥继续收 1-RTT） |
| AEAD 解密认证失败 | `NGTCP2_ERR_TLS_DECRYPT` → ngtcp2 丢弃报文 |
| 版本协商触发 | `versionNegotiationCallback` 返回非 v1 → 销毁连接（继续跑会静默损坏连接） |
| 熵源不可用（Stateless Reset） | 跳过发无状态复位，打 `[QUIC_SRES_SKIP]` 限流日志 |
| QPACK 动态表索引（未启用时） | `decodeHeadersWithDyn(..., null)` 对 `10xxxxxx` / `0100xxxx` 报 `InvalidQpackInstruction` |
| 建连安全门 | <1200B 或非 Initial 的未知 CID 报文直接丢弃，不分配连接 |
| 未验证地址连接上限 | `max_unvalidated_connections`（默认 512，受 `max_connections` 约束）；超限驱逐最旧的未验证连接（2026-12-21） |
| 弱签名证书 | X.509 校验拒绝 SHA-1/SHA-224 等弱签名算法证书；`x509_constraints.zig` 校验路径长度、KeyUsage、ExtendedKeyUsage 等约束（2026-12-21） |
| `aeadCreate` 密钥长度不匹配 | 返回 null（fail-closed，防止 AES-256 用 16B key） |

## 3. 熵降级处理

`CryptoProvider.randomBytes` 返回类型为 `void`（无错误传播），zlquic 提供两档策略：

- **`fillRandom(buf)`**：直接调 `getrandom(2)`，失败返回 `error.EntropyUnavailable` —— **用于可传播错误的 C 回调边界，必须 fail-closed**；
- **`fillRandomBestEffort(buf)`**：失败时降级为 splitmix64 混合（时间戳 + 指针 + PID + 原子序列号）填充 **并打 `[ENTROPY_FALLBACK]` 限流错误日志**，绝不留未初始化字节 —— **仅供 void 返回的 C 回调边界使用**。

降级属可观测安全事件：`LogThrottle` 进程级限流（首次 + 每 1024 次放行一条），避免连接风暴刷屏但绝不静默。

## 4. Stateless Reset

RFC 9000 §10.3 的 Stateless Reset 机制：

- **发送侧**：无法关联到活跃连接的报文，若来源地址在 `reset_registry` 中命中，`buildStatelessReset` 用 `ngtcp2_pkt_write_stateless_reset` 组包回注复位报文；只对已登记过的地址回注，避免对任意源地址滥发；已关闭连接的 token 进入 1024 槽环形墓碑缓存（`MAX_RESET_TOMBSTONES`），供死连接继续应答。
- **接收侧**：`recvStatelessResetCallback` 视为"对端已丢弃该连接"的确定信号，显式失败销毁连接，而不是继续 PTO 重传。
- **门控**：`config.enable_stateless_reset = false` 时完全跳过 reset 回注路径与 TP token 宣告。

## 5. 反放大与建连防护

- **Initial 反放大**（RFC 9000 §8.1）：ngtcp2 内部在 `writev_stream` 的 transmission limit 中强制执行，zlquic 不保留自建计数器（避免"看起来能配但数据路径从不查询"的假配置）。
- **建连安全门**（RFC 9000 §14.1）：对未知 CID 的报文，仅当 `data.len ≥ 1200` 且为 Long-Header Initial 才允许建连；非 Initial 或 <1200 的残缺 Initial 直接静默丢弃（从源头消除"用伪造源地址灌 Initial 撑爆连接表"的内存耗尽攻击）。
- **连接表上限**：`config.max_connections`（默认 65536）达到时返回 `error.ConnectionTableFull`，不再建连。

## 6. 头部处理安全

- **QPACK 动态表 fail-closed**：SETTINGS 宣告 `qpack_max_table_capacity = 0`，`decodeHeaders` 对动态表索引报 `InvalidQpackInstruction`（"宣告能力 = 实现能力"）；
- **头部大小限制**：`MAX_HEADER_LIST_SIZE = 65536`、`MAX_HEADER_COUNT = 256`、`MAX_FRAME_PAYLOAD = 1MB`、`MAX_REQUEST_BODY = 1MB`；
- **Huffman 填充校验**：RFC 7541 §5.2 末尾剩余比特必须是合法 EOS 前缀路径，防御畸形编码导致的解码器差异攻击面；
- **未知帧类型忽略**：RFC 9114 §7.2.1，不中断连接但也不处理。

## 7. 日志限流与可观测性

对端可触发的日志站点全部过 `LogThrottle`（首次 + 每 1024 条放行一条），避免对端通过畸形报文定价日志 IO。13 个引擎站点 + 1 个 provider 站点各自独立限流。降级/丢弃全部计入 `EngineCounters`（16 个只增计数器），`noteDrop` 首次及此后每 1024 次打一条 warn —— **静默丢弃必须可观测**。

详见 [08-Config-Errors-Logging.md](08-Config-Errors-Logging.md) §3。

下一步阅读：[14-Protocol-Compliance.md](14-Protocol-Compliance.md)。
