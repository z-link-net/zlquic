# 09 · 构建与测试门禁

## 1. 构建配置（[build.zig](../../build.zig)）

- 语言与最低版本：Zig **0.16.0**（[build.zig.zon](../../build.zig.zon) 的 `minimum_zig_version`，`version = 0.16.0`）；
- 唯一产物：`zlquic` 库模块（`b.addModule("zlquic", ...)`）；根文件按引擎切换——默认 `native` 为 [src/lib_native.zig](../../src/lib_native.zig)，`hybrid`/`both` 为 [src/lib.zig](../../src/lib.zig)，供上游 zlcore 以路径依赖消费；
- `dependencies` 为空——**依赖方向已反转**：zlquic 不引用 zlcore；加密与传输经 provider 由引用方 zlcore 注入，也不直接链接 OpenSSL（见 [01-Architecture.md](01-Architecture.md)、[02-Provider-Interfaces.md](02-Provider-Interfaces.md)）。

### 构建选项

| 选项 | 取值 | 行为 |
|------|------|------|
| `-Dengine` | `native`（默认）/ `hybrid` / `both` | native：根模块 `lib_native.zig`，零 C 依赖，不链接也不头探 ngtcp2；hybrid：`link_libc` + `linkSystemLibrary("ngtcp2")` + 编译 `src/engine/ngtcp2/log_helper.c`，根模块 `lib.zig`；both：两引擎均编入且链接 ngtcp2；其他值 `@panic` fail-closed |
| `-Dngtcp2-includedir` | 绝对路径 | 显式指定 ngtcp2 头文件目录（跨前缀/容器场景的唯一可靠入口），非绝对路径会被警告并忽略 |
| `-Dtest-filter` | 字符串 | 透传给 `addTest.filters`，用于 QPACK/Huffman 专项门禁 |
| fuzz steps | `test-fuzz-smoke` / `test-fuzz-corpus` / `fuzz-asan` | 确定性解析边界冒烟、固定 seed 语料回归、native 引擎 ASAN/UBSAN 自 fuzz 二进制（`tests/fuzz.zig`） |
| `-Doptimize` | Zig 标准 | `ReleaseFast` 由门禁第 8 阶段专门验证 |

`engine_type` 通过 `b.addOptions()` 注入为 `build_options` 模块供运行期分支。

### ngtcp2 头文件目录三级探测（`ngtcp2IncludeDir`）

1. `-Dngtcp2-includedir=<dir>`（仅当为绝对路径时采纳）；
2. `pkg-config --cflags-only-I --silence-errors libngtcp2`（跟随实际安装位置，取第一个 `-I` 绝对路径）；
3. 兜底 `/usr/local/include`（源码包默认 prefix；该行标注 `allow-hardcoded-path`，是门禁第 9 阶段唯一例外）。

设计意图：换安装前缀、换机器、CI 容器都不需要改构建脚本——头文件路径不再写死。

## 2. 本地门禁 `scripts/ci_gate.sh`（Fail-Closed，9 阶段）

`set -Eeuo pipefail` + `trap finish EXIT`：任一阶段非零退出即整条红，并把结果元数据（`TEST_GATE_RESULT`/`process_exit_code`/起止时间）写入 `run-*/ci_gate_metadata.txt`（日志根由 `CI_GATE_LOG_ROOT` 覆盖，默认 `/tmp/zlquic_ci_gate_runs`；`latest-run-path` 记录最近一次运行目录）。

| 阶段 | 命令 | 作用 |
|------|------|------|
| 1 静态差异 | `git diff --check` | 阻断空白错误/合并冲突残留 |
| 2 全量测试 | `zig build test --summary all` | 协议回归（含 RFC 9001 §A.1 KAT、批量收发契约） |
| 3 QPACK 专项 | `zig build test -Dtest-filter="QPACK"` | 静态表 99 项全表 roundtrip + 前缀边界 |
| 4 Huffman 专项 | `zig build test -Dtest-filter="Huffman"` | RFC 7541 官方向量 + 填充合法性（见 [07-QPACK-Huffman.md](07-QPACK-Huffman.md) §4） |
| 5 加密/依赖边界 | `audit_boundary` | `grep` 断言源码零 `openssl/` 引用、零 `@import("zlcore")` 反向依赖 |
| 6 配置接线 | `python3 scripts/check_config_wiring.py` | 哑火配置审计（见 §4） |
| 7 格式一致 | `zig fmt --check src/` | 不一致直接红，避免 diff 噪音掩盖真实改动 |
| 8 ReleaseFast | `zig build -Doptimize=ReleaseFast` | Debug 绿≠优化模式绿：未初始化变量/被吞 UB 只在 ReleaseFast 暴露 |
| 9 可移植性 | `audit_portability` | 断言 `build.zig`/`build.zig.zon`/`src/` 无 `"(/usr/local/\|/root/\|/home/)` 硬编码绝对路径，除非行尾带 `allow-hardcoded-path` |

## 3. ngtcp2 安装 `scripts/install_ngtcp2.sh`

- 版本钉定 `NGTCP2_VERSION=v1.25.0`，并进一步钉到 commit `NGTCP2_PIN_COMMIT=f9e9ff01ad2c8116bc09de4f644b0028a61486a6`：tag 是可移动引用，上游移 tag 或仓库被投毒会让构建内容悄悄变化，升级流程 = 显式改钉值；解析后与钉值不符即校验失败退出；
- 不用发行版包：Ubuntu 24.04 的 `libngtcp2-dev` 是 0.12.1，与 1.25.0 API 不兼容；
- 已满足版本（`pkg-config --atleast-version=1.25.0 libngtcp2`）时短路跳过；
- `--enable-lib-only`：只构建 QUIC 协议库本体，**不链接任何 TLS 后端**（加密归 CryptoProvider）；
- 环境开关：`NGTCP2_PREFIX`（默认 `/usr/local`）、`NGTCP2_SRC_DIR`（默认 `/tmp/ngtcp2-src`）；需 git/make/autoconf/automake/libtool/pkg-config。

## 4. 哑火配置审计 `scripts/check_config_wiring.py`

解析 `pub const QuicConfig = struct { ... }` 的**顶层字段**（跳过嵌套 struct/enum/fn，排除 `pub` 成员），再收集 config.zig 之外的全部 `.zig` 源码，逐字段检查是否存在 `.字段名` 读取点；任一字段无外部读取即判"哑火配置"红。背景：历史上曾有 15 个字段（拥塞窗口/pacing/证书路径/DATAGRAM 尺寸）进了结构体、被 `validate()` 校验、却无任何一处被读取。原则：**无旋钮可接的字段应删除，而非留着假装可配**（见 [08-Config-Errors-Logging.md](08-Config-Errors-Logging.md) §1）。

## 5. GitHub Actions（[.github/workflows/ci.yml](../../.github/workflows/ci.yml)）

触发：push 到 `main`/`dev`、pull_request、workflow_dispatch；`concurrency` 按 ref 分组并 cancel-in-progress；`permissions.contents: read`；`ZIG_VERSION=0.16.0`，`runs-on: ubuntu-24.04`。契约与 `ci_gate.sh` 一致，不在 workflow 里另起一套。

| job | 内容 |
|-----|------|
| `gate` | checkout zlquic → setup Zig → 装 autoconf/automake/libtool/pkg-config/build-essential/python3 → `install_ngtcp2.sh` → `ci_gate.sh` |
| `downstream-contract`（`needs: gate`） | 额外 checkout zlcore（路径依赖）、zlstack-abi，对**本 zlquic revision** 执行 `zig build` + `zig build test`。私有仓库需 `WORKSPACE_PAT`，公开后回退内置 token |

`downstream-contract` 存在的理由：zlquic 的 pub API 由 zlcore 消费，"本仓库零调用者所以不被语义分析"的错误只有下游构建才会暴露（本仓库实测踩过）。

## 6. 测试分层

- **单元/协议回归**：`zig build test`；
- **fuzz / 语料**：`zig build test-fuzz-smoke`、`zig build test-fuzz-corpus`（CI 门禁 2b 阶段）、`zig build fuzz-asan`（本地/可选 job，`-Dengine=native`）；
- **专项门禁**：`-Dtest-filter="QPACK"`（99 项全表 roundtrip + 前缀边界）、`-Dtest-filter="Huffman"`（RFC 7541 向量 + 填充合法性）——CI 第 3、4 阶段单列，失败信号更清晰；
- **已知向量**：crypto_provider 含 RFC 9001 Appendix A KAT、NIST SP 800-38D、与 `std.crypto` 差分；
- **边界审计**（非测试但同等重要）：加密/依赖边界、配置接线、格式、ReleaseFast、可移植性——见 §2 九阶段。

改动 `engine.zig` / `server.zig` / provider 接口后，最低验证组合：`zig build test --summary all` → `zig build -Doptimize=ReleaseFast` → `./scripts/ci_gate.sh`。

下一步阅读：[10-API-Reference.md](10-API-Reference.md)。
