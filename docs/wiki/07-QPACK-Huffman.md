# 07 · QPACK 与 Huffman 编码

## 1. QPACK 静态表与查找（[src/http3/qpack.zig](../../src/http3/qpack.zig)）

- `STATIC_TABLE`：RFC 9204 Appendix A 的 **99 项**静态表（索引 0..98，后 27 项按 RFC 定义只有名称、值为空串），`StaticEntry = { name, value }`；
- `findStaticEntry(name, value)` 返回 `{ exact, name_only }`：用**首字符 switch 分发**把 99 项线性扫描缩减到首字符匹配的候选闭区间列表（`StaticRange`，如 `':'` 只扫 `[0,1] [15,28] [63,71]` 三段），区间内名称用 `eqlIgnoreCase` 匹配、值精确匹配，区分精确命中与仅名称命中；
- `Header = { name, value }` 为全项目统一的头部类型（HTTP/3 server/client 均 re-export 此类型）。

## 2. 字段行编码（`encodeHeaderField` / `encodeHeaders`）

三条编码路径（RFC 9204 §4.5）：

| 命中情况 | 线格式 | 前缀溢出处理 |
|----------|--------|--------------|
| 精确命中静态表 | Indexed Field Line - Static `11xxxxxx`（6-bit index） | `idx < 63` 直接写 `0xc0\|idx`；`idx == 63` 是续接标记，写 `0xff + varint(idx-63)` |
| 仅名称命中 | Literal with Name Reference - Static `01NTxxxx`（4-bit index，N=1 表示值 Huffman 择优） | `idx < 15` 写 `0x50\|idx`；15 为续接标记，写 `0x5f + varint(idx-15)` |
| 全字面量 | Literal without Name Reference `001Nxxxx` → `0x20` | 名称与值各自 `encodeString`（逐字段择优 Huffman） |

6-bit/4-bit 前缀的"满值即续接"是**对合**关系（编码端与解码端在同一个边界值上互为标记），边界 62/63/64 有专门的 wire-bytes 测试锁定。

`encodeHeaders` 输出 = 2 字节 Section Prefix（RIC=0 (1B) + Sign & Delta Base=0 (1B) → `0x00 0x00`，静态表 only 模式）+ 逐字段编码；`encodeResponseHeaders` 是响应侧封装（同前缀，并用栈上 `bufPrint` 直接前置编码 `:status` 伪头部，避免临时 ArrayList 分配）。字符串编码用 7-bit 前缀长度（0..126，127 续接 varint），Huffman 时最高位 `H=1`（`encodeString` 内部比较原始长度与 `encodedLength` 逐字段择优）。

## 3. 头部块解码（`decodeHeaders` / `decodeHeadersWithDyn`）

`decodeHeaders` 是 `decodeHeadersWithDyn(..., null)` 的兼容入口。**`allocated_strings` 必传**：Huffman 字面量是解码期新分配的内存，只经此列表回传所有权，传 null 等于把这段内存丢掉（Header 切片指向它）。

流程：

1. 跳过 Section Prefix：RIC（8-bit 前缀，`0xff` 续接 varint）+ Delta Base（7-bit，`(b & 0x7f) == 0x7f` 续接）；
2. 首字节位模式分发字段行：
   - `11xxxxxx` Indexed-Static（6-bit，0x3f 续接）：`idx >= 99` 报 `InvalidStaticIndex`；
   - `10xxxxxx` Indexed-Dynamic：**`dyn_table == null` 时 fail-closed 报 `InvalidQpackInstruction`**（与 SETTINGS 宣告 capacity=0 一致）；有表时 `lookup(dyn_idx)` 未命中报 `InvalidQpackIndex`；
   - `0101xxxx` Literal-NameRef-Static（4-bit，0x0f 续接）+ 值字符串；
   - `0100xxxx` Literal-NameRef-Dynamic：同样要求 dyn_table；
   - `001Nxxxx` / `000Nxxxx` 全字面量路径；
3. 数据不足报 `IncompleteHeaderBlock`（调用方据此区分"未收全"与"结构违例"，见 [06-HTTP3.md](06-HTTP3.md) §2）。

## 4. Huffman（[src/http3/huffman.zig](../../src/http3/huffman.zig)）

- `HUFF_SYM_TABLE`：RFC 7541 Appendix A 的 257 项码表（0..255 + EOS，最长 30 位）；
- **Comptime Trie**：`buildTrie()` 在编译期把全部码字按位插入二叉树（`TrieNode{children[2], sym}`，容量 `MAX_TRIE_NODES = 1024`），导出常量 `TRIE`；`@setEvalBranchQuota(100000)` 支撑编译期循环；
- **8-bit 根快表 `FAST_ROOT[256]`**：编译期预演 256 种字节前缀从根出发的走树结果，处于根节点时 1 次数组查表直接命中 ≤8 位的常见符号，消除逐比特遍历与分支跳转（HTTP 头部绝大多数符号 ≤8 位，命中率极高）；
- `decodeHuffman`：按比特走 Trie（先查 FAST_ROOT），遇到 0 孩子即失败；**RFC 7541 §5.2 填充校验** —— 末尾剩余比特必须是"全 1 且长度 ≤7 位"的合法 EOS 前缀路径，`isValidPaddingNode` 沿根的 `children[1]` 链验证 7 步；不合法报 padding 错误（防御畸形编码导致的解码器差异攻击面）；
- `encodeHuffman` / `encodeHuffmanAlloc` / `encodedLength`：编码侧 + 长度预估（供 `encodeString` 择优）；`decodeHuffmanAlloc` 便捷分配版。

## 5. QPACK 动态表状态机（[src/http3/qpack_dyn.zig](../../src/http3/qpack_dyn.zig)）

**实现状态**：数据结构与指令解析已落地，但**尚未接入请求解码主路径** —— 服务端 SETTINGS 宣告 `qpack_max_table_capacity = 0`（理由见 [06-HTTP3.md](06-HTTP3.md) §1），`parseRequest` 走不带 DynTable 的 `decodeHeaders`。动态表完整上线还需要 Section Prefix Base 计算与 decoder stream 反馈闭环，届时把宣告值调回 4096。

`DynTable`（环形缓冲，单线程使用——一连接一个，回调不重入）：

| 成员 | 语义 |
|------|------|
| `entries[MAX_ENTRIES=256]` | 环形表：`entries[insert_count % 256]` 为最新；动态索引 0 = 最新插入（RFC 9204 §3.2.4） |
| `insert_count` | RFC 语义的 Insert Count（每条插入 +1，只增不清） |
| `current_size` / `max_capacity` | 条目大小 = `name + value + 32` 字节开销（RFC 9204 §3.2.1）；默认容量 4096 |
| `drained_count` | 已驱逐条目数（P2-2：计算实际有效表长） |
| `allocated` | encoder stream 分配的字符串，`deinit` 统一释放 |

接口：

- `feedEncoderStream(data)`：解析 `Insert With Name Reference` / `Insert Literal Name` / `Set Capacity` / `Duplicate` 指令序列，返回消耗字节数；
- `insert(name, value)`：插入 + 按容量驱逐；
- `lookup(dyn_index)`：动态索引 → 条目（供 `decodeHeadersWithDyn` 的 `10xxxxxx` / `0100xxxx` 路径）；
- `decodeRequiredInsertCount(data)`：从字段块前缀解出 RIC；
- `canDecode(ric)`：判断本端 Insert Count 是否已追上解码所需（阻塞/就绪裁决）。

动态索引从 `STATIC_TABLE.len`（99）开始计数的 RFC 约定由 `qpack.zig` 与 `qpack_dyn.zig` 共享 `STATIC_TABLE_LEN` 常量保证。

## 6. 测试覆盖（`zig build test -Dtest-filter="QPACK"` / `"Huffman"`）

- 静态表 **99 项全表 roundtrip**（逐项编码→解码对拍，覆盖 6-bit 边界 62/63/64 与 4-bit 边界 14/15 的 varint 续接分支）；
- `findStaticEntry` 关键条目与首字符分发区间正确性；
- Huffman：RFC 7541 官方向量 + 填充合法性（非法填充必须拒绝，门禁第 4 阶段专项）；
- 动态表路径单测：`decodeHeadersWithDyn` 对 `0x80`（Indexed-Dynamic）在 null 表时 fail-closed、有表时按 `lookup` 命中；RIC 前缀 127 vs 255 两种续接形态。

下一步阅读：[08-Config-Errors-Logging.md](08-Config-Errors-Logging.md)。
