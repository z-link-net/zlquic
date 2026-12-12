#!/usr/bin/env python3
"""配置接线审计（fail-closed）：QuicConfig 的每个字段必须在 config.zig 之外被读取。

背景：本仓库曾有 15 个配置字段（拥塞窗口/pacing/证书路径/DATAGRAM 尺寸等）写进了
结构体、也被 validate() 校验，但协议栈没有任何一处读取它们——调用方改了配置却
完全没有效果，属于最难排查的一类"哑火配置"。此门禁把"字段必须被消费"变成硬约束。

无旋钮可接的字段应当从 QuicConfig 删除，而不是留在这里假装可配。
"""
import os
import re
import sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
cfg_path = os.path.join(root, "src", "config.zig")

with open(cfg_path, encoding="utf-8") as f:
    cfg_src = f.read()

# 只取 pub const QuicConfig = struct { ... } 顶层成员，遇到嵌套 struct/enum/fn 跳过其内部
start = cfg_src.index("pub const QuicConfig = struct {")
depth = 0
i = cfg_src.index("{", start)
body_start = i + 1
while True:
    ch = cfg_src[i]
    if ch == "{":
        depth += 1
    elif ch == "}":
        depth -= 1
        if depth == 0:
            break
    i += 1
body = cfg_src[body_start:i]

top_lines = []
d = 0
for line in body.splitlines():
    stripped = line.strip()
    if d == 0:
        top_lines.append(line)
    d += line.count("{") - line.count("}")

fields = []
for line in top_lines:
    m = re.match(r"^([a-z_][a-z0-9_]*)\s*:\s*[^=]+?(?:=\s*(.*))?,\s*$", line.strip())
    if not m:
        continue
    # 排除 pub const / pub fn 之类的成员（它们不是配置字段）
    if line.strip().startswith("pub "):
        continue
    fields.append(m.group(1))

if not fields:
    print("ERROR: 未解析到任何 QuicConfig 字段（结构体形态变化？请同步更新本审计）")
    sys.exit(1)

# 收集 config.zig 之外的所有 .zig 源码
outside = []
for dirpath, dirnames, filenames in os.walk(os.path.join(root, "src")):
    dirnames[:] = [d for d in dirnames if d not in (".zig-cache", "zig-out")]
    for fn in filenames:
        if not fn.endswith(".zig"):
            continue
        p = os.path.join(dirpath, fn)
        if os.path.abspath(p) == os.path.abspath(cfg_path):
            continue
        with open(p, encoding="utf-8") as f:
            outside.append(f.read())
joined = "\n".join(outside)

unwired = [name for name in fields if re.search(r"\." + re.escape(name) + r"\b", joined) is None]

print(f"QuicConfig 字段 {len(fields)} 个，已接线 {len(fields) - len(unwired)} 个")
if unwired:
    print("ERROR: 以下配置字段在 config.zig 之外没有任何读取点（哑火配置）：")
    for name in unwired:
        print(f"  - {name}")
    print("修复方式二选一：接到 ngtcp2 settings/transport_params/回调，或删除该字段。")
    sys.exit(1)
print("OK: 所有配置字段均被消费")
