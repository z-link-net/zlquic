#!/usr/bin/env bash
# zlquic 本地 CI 门禁脚本 (Fail-Closed)
# 适用：本地快速验证、改动提交前阻断、协议全量回归

set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; NC='\033[0m'
pass() { echo -e "${GREEN}[✓]${NC} $*"; }
fail() { echo -e "${RED}[✗]${NC} $*" >&2; }
step() { echo -e "\n${CYAN}=== $* ===${NC}"; }

LOG_ROOT="${CI_GATE_LOG_ROOT:-/tmp/zlquic_ci_gate_runs}"
mkdir -p "$LOG_ROOT"
RUN_DIR="$(mktemp -d "$LOG_ROOT/run-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
FINISHED=false

finish() {
    local rc=$?
    local status=FAIL
    [[ "$FINISHED" == true && "$rc" -eq 0 ]] && status=PASS
    {
        printf 'TEST_GATE_RESULT=%s\n' "$status"
        printf 'status=%s\n' "$status"
        printf 'process_exit_code=%s\n' "$rc"
        printf 'started_at=%s\n' "$STARTED_AT"
        printf 'finished_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } > "$RUN_DIR/ci_gate_metadata.txt"

    echo ""
    if [[ "$status" == "PASS" ]]; then
        echo -e "${GREEN}======================================================${NC}"
        echo -e "${GREEN}  zlquic CI Gate PASSED (All Verification Passed)     ${NC}"
        echo -e "${GREEN}======================================================${NC}"
    else
        echo -e "${RED}======================================================${NC}"
        echo -e "${RED}  zlquic CI Gate FAILED (Exit Code: $rc)             ${NC}"
        echo -e "${RED}  Logs available at: $RUN_DIR                       ${NC}"
        echo -e "${RED}======================================================${NC}"
    fi
    printf 'TEST_GATE_RESULT=%s process_exit_code=%s run_dir=%s\n' "$status" "$rc" "$RUN_DIR"
    exit "$rc"
}
trap finish EXIT
printf '%s\n' "$RUN_DIR" > "$LOG_ROOT/latest-run-path"

run_stage() {
    local name="$1"; shift
    local rc
    set +e
    "$@" > "$RUN_DIR/$name.log" 2>&1
    rc=$?
    set -e
    if [[ "$rc" -ne 0 ]]; then
        fail "$name failed (rc=$rc)"
        echo -e "${YELLOW}--- Tail $name.log ---${NC}" >&2
        tail -n 40 "$RUN_DIR/$name.log" >&2
        return "$rc"
    fi
    pass "$name"
    return 0
}

# 1. 静态差异检查
step "1. 静态差异检查 (git diff --check)"
run_stage "diff_check" git diff --check

# 2. 全量单元测试与协议回归
step "2. 全量单元测试与协议回归"
run_stage "unit_tests" zig build test --summary all

# 2b. 确定性 fuzz 冒烟与语料回放（native 解析边界）
step "2b. 确定性 fuzz 冒烟与语料回放"
run_stage "fuzz_smoke" zig build test-fuzz-smoke --summary all
run_stage "fuzz_corpus" zig build test-fuzz-corpus --summary all

# 3. QPACK 静态表全覆盖测试专项
step "3. QPACK 静态表 99 项全表测试"
run_stage "qpack_tests" zig build test -Dtest-filter="QPACK" --summary all

# 4. Huffman 解码与填充校验专项
step "4. Huffman 解码与 RFC 7541 填充校验"
run_stage "huffman_tests" zig build test -Dtest-filter="Huffman" --summary all

# 5. 加密边界审计（确保零 OpenSSL 依赖、零反向依赖 zlcore）
step "5. 加密与依赖边界审计"
audit_boundary() {
    # 检查源码中是否直接包含 openssl 头文件
    if grep -rnE '(@cInclude|<)#?.*openssl/' src/ 2>/dev/null; then
        echo "Error: OpenSSL headers found in zlquic/src/" >&2
        return 1
    fi
    # 检查是否反向 @import("zlcore")
    if grep -rn '@import("zlcore")' src/ 2>/dev/null; then
        echo "Error: Reverse dependency on zlcore found in zlquic/src/" >&2
        return 1
    fi
    return 0
}
run_stage "boundary_audit" audit_boundary

# 6. 配置接线审计（QuicConfig 字段必须被真实读取，杜绝哑火配置）
step "6. 配置接线审计 (check_config_wiring.py)"
run_stage "config_wiring_audit" python3 scripts/check_config_wiring.py

# 7. 格式一致性（格式化不是可选项：不一致直接红，避免 diff 噪音掩盖真实改动）
step "7. zig fmt 一致性检查"
run_stage "fmt_check" zig fmt --check src/

# 8. ReleaseFast 编译（Debug 绿不代表 ReleaseFast 绿：优化期才暴露未初始化变量/吞掉的 UB 路径）
step "8. ReleaseFast 编译验证"
run_stage "release_fast" zig build -Doptimize=ReleaseFast

# 9. 构建可移植性审计（禁止把绝对安装路径写死在构建脚本/源码里）
step "9. 构建可移植性审计（禁止硬编码绝对路径）"
audit_portability() {
    # 例外必须显式标注：行尾带 allow-hardcoded-path 的行才放行，避免"临时写死"沉淀成惯例。
    local hits
    hits="$(grep -rnE '"(/usr/local/|/root/|/home/)' build.zig build.zig.zon src/ 2>/dev/null | grep -v 'allow-hardcoded-path' || true)"
    if [[ -n "$hits" ]]; then
        echo "$hits" >&2
        echo "Error: 构建脚本/源码存在硬编码绝对路径，请改用 -D 选项 / pkg-config 探测（确需保留请加 allow-hardcoded-path 标注）" >&2
        return 1
    fi
    return 0
}
run_stage "portability_audit" audit_portability

FINISHED=true
