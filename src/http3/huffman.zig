// http3/huffman.zig
// RFC 7541 / RFC 9204 规范 Huffman 静态解码器
// 采用 Comptime 预构建紧凑二叉 Trie 树，零动态内存分配，微秒级高效解码
const std = @import("std");

pub const HuffSym = struct {
    nbits: u8,
    code: u32,
};

pub const HUFF_SYM_TABLE = [257]HuffSym{
    .{ .nbits = 13, .code = 0xFFC00000 }, .{ .nbits = 23, .code = 0xFFFFB000 },
    .{ .nbits = 28, .code = 0xFFFFFE20 }, .{ .nbits = 28, .code = 0xFFFFFE30 },
    .{ .nbits = 28, .code = 0xFFFFFE40 }, .{ .nbits = 28, .code = 0xFFFFFE50 },
    .{ .nbits = 28, .code = 0xFFFFFE60 }, .{ .nbits = 28, .code = 0xFFFFFE70 },
    .{ .nbits = 28, .code = 0xFFFFFE80 }, .{ .nbits = 24, .code = 0xFFFFEA00 },
    .{ .nbits = 30, .code = 0xFFFFFFF0 }, .{ .nbits = 28, .code = 0xFFFFFE90 },
    .{ .nbits = 28, .code = 0xFFFFFEA0 }, .{ .nbits = 30, .code = 0xFFFFFFF4 },
    .{ .nbits = 28, .code = 0xFFFFFEB0 }, .{ .nbits = 28, .code = 0xFFFFFEC0 },
    .{ .nbits = 28, .code = 0xFFFFFED0 }, .{ .nbits = 28, .code = 0xFFFFFEE0 },
    .{ .nbits = 28, .code = 0xFFFFFEF0 }, .{ .nbits = 28, .code = 0xFFFFFF00 },
    .{ .nbits = 28, .code = 0xFFFFFF10 }, .{ .nbits = 28, .code = 0xFFFFFF20 },
    .{ .nbits = 30, .code = 0xFFFFFFF8 }, .{ .nbits = 28, .code = 0xFFFFFF30 },
    .{ .nbits = 28, .code = 0xFFFFFF40 }, .{ .nbits = 28, .code = 0xFFFFFF50 },
    .{ .nbits = 28, .code = 0xFFFFFF60 }, .{ .nbits = 28, .code = 0xFFFFFF70 },
    .{ .nbits = 28, .code = 0xFFFFFF80 }, .{ .nbits = 28, .code = 0xFFFFFF90 },
    .{ .nbits = 28, .code = 0xFFFFFFA0 }, .{ .nbits = 28, .code = 0xFFFFFFB0 },
    .{ .nbits = 6, .code = 0x50000000 },  .{ .nbits = 10, .code = 0xFE000000 },
    .{ .nbits = 10, .code = 0xFE400000 }, .{ .nbits = 12, .code = 0xFFA00000 },
    .{ .nbits = 13, .code = 0xFFC80000 }, .{ .nbits = 6, .code = 0x54000000 },
    .{ .nbits = 8, .code = 0xF8000000 },  .{ .nbits = 11, .code = 0xFF400000 },
    .{ .nbits = 10, .code = 0xFE800000 }, .{ .nbits = 10, .code = 0xFEC00000 },
    .{ .nbits = 8, .code = 0xF9000000 },  .{ .nbits = 11, .code = 0xFF600000 },
    .{ .nbits = 8, .code = 0xFA000000 },  .{ .nbits = 6, .code = 0x58000000 },
    .{ .nbits = 6, .code = 0x5C000000 },  .{ .nbits = 6, .code = 0x60000000 },
    .{ .nbits = 5, .code = 0x00000000 },  .{ .nbits = 5, .code = 0x08000000 },
    .{ .nbits = 5, .code = 0x10000000 },  .{ .nbits = 6, .code = 0x64000000 },
    .{ .nbits = 6, .code = 0x68000000 },  .{ .nbits = 6, .code = 0x6C000000 },
    .{ .nbits = 6, .code = 0x70000000 },  .{ .nbits = 6, .code = 0x74000000 },
    .{ .nbits = 6, .code = 0x78000000 },  .{ .nbits = 6, .code = 0x7C000000 },
    .{ .nbits = 7, .code = 0xB8000000 },  .{ .nbits = 8, .code = 0xFB000000 },
    .{ .nbits = 15, .code = 0xFFF80000 }, .{ .nbits = 6, .code = 0x80000000 },
    .{ .nbits = 12, .code = 0xFFB00000 }, .{ .nbits = 10, .code = 0xFF000000 },
    .{ .nbits = 13, .code = 0xFFD00000 }, .{ .nbits = 6, .code = 0x84000000 },
    .{ .nbits = 7, .code = 0xBA000000 },  .{ .nbits = 7, .code = 0xBC000000 },
    .{ .nbits = 7, .code = 0xBE000000 },  .{ .nbits = 7, .code = 0xC0000000 },
    .{ .nbits = 7, .code = 0xC2000000 },  .{ .nbits = 7, .code = 0xC4000000 },
    .{ .nbits = 7, .code = 0xC6000000 },  .{ .nbits = 7, .code = 0xC8000000 },
    .{ .nbits = 7, .code = 0xCA000000 },  .{ .nbits = 7, .code = 0xCC000000 },
    .{ .nbits = 7, .code = 0xCE000000 },  .{ .nbits = 7, .code = 0xD0000000 },
    .{ .nbits = 7, .code = 0xD2000000 },  .{ .nbits = 7, .code = 0xD4000000 },
    .{ .nbits = 7, .code = 0xD6000000 },  .{ .nbits = 7, .code = 0xD8000000 },
    .{ .nbits = 7, .code = 0xDA000000 },  .{ .nbits = 7, .code = 0xDC000000 },
    .{ .nbits = 7, .code = 0xDE000000 },  .{ .nbits = 7, .code = 0xE0000000 },
    .{ .nbits = 7, .code = 0xE2000000 },  .{ .nbits = 7, .code = 0xE4000000 },
    .{ .nbits = 8, .code = 0xFC000000 },  .{ .nbits = 7, .code = 0xE6000000 },
    .{ .nbits = 8, .code = 0xFD000000 },  .{ .nbits = 13, .code = 0xFFD80000 },
    .{ .nbits = 19, .code = 0xFFFE0000 }, .{ .nbits = 13, .code = 0xFFE00000 },
    .{ .nbits = 14, .code = 0xFFF00000 }, .{ .nbits = 6, .code = 0x88000000 },
    .{ .nbits = 15, .code = 0xFFFA0000 }, .{ .nbits = 5, .code = 0x18000000 },
    .{ .nbits = 6, .code = 0x8C000000 },  .{ .nbits = 5, .code = 0x20000000 },
    .{ .nbits = 6, .code = 0x90000000 },  .{ .nbits = 5, .code = 0x28000000 },
    .{ .nbits = 6, .code = 0x94000000 },  .{ .nbits = 6, .code = 0x98000000 },
    .{ .nbits = 6, .code = 0x9C000000 },  .{ .nbits = 5, .code = 0x30000000 },
    .{ .nbits = 7, .code = 0xE8000000 },  .{ .nbits = 7, .code = 0xEA000000 },
    .{ .nbits = 6, .code = 0xA0000000 },  .{ .nbits = 6, .code = 0xA4000000 },
    .{ .nbits = 6, .code = 0xA8000000 },  .{ .nbits = 5, .code = 0x38000000 },
    .{ .nbits = 6, .code = 0xAC000000 },  .{ .nbits = 7, .code = 0xEC000000 },
    .{ .nbits = 6, .code = 0xB0000000 },  .{ .nbits = 5, .code = 0x40000000 },
    .{ .nbits = 5, .code = 0x48000000 },  .{ .nbits = 6, .code = 0xB4000000 },
    .{ .nbits = 7, .code = 0xEE000000 },  .{ .nbits = 7, .code = 0xF0000000 },
    .{ .nbits = 7, .code = 0xF2000000 },  .{ .nbits = 7, .code = 0xF4000000 },
    .{ .nbits = 7, .code = 0xF6000000 },  .{ .nbits = 15, .code = 0xFFFC0000 },
    .{ .nbits = 11, .code = 0xFF800000 }, .{ .nbits = 14, .code = 0xFFF40000 },
    .{ .nbits = 13, .code = 0xFFE80000 }, .{ .nbits = 28, .code = 0xFFFFFFC0 },
    .{ .nbits = 20, .code = 0xFFFE6000 }, .{ .nbits = 22, .code = 0xFFFF4800 },
    .{ .nbits = 20, .code = 0xFFFE7000 }, .{ .nbits = 20, .code = 0xFFFE8000 },
    .{ .nbits = 22, .code = 0xFFFF4C00 }, .{ .nbits = 22, .code = 0xFFFF5000 },
    .{ .nbits = 22, .code = 0xFFFF5400 }, .{ .nbits = 23, .code = 0xFFFFB200 },
    .{ .nbits = 22, .code = 0xFFFF5800 }, .{ .nbits = 23, .code = 0xFFFFB400 },
    .{ .nbits = 23, .code = 0xFFFFB600 }, .{ .nbits = 23, .code = 0xFFFFB800 },
    .{ .nbits = 23, .code = 0xFFFFBA00 }, .{ .nbits = 23, .code = 0xFFFFBC00 },
    .{ .nbits = 24, .code = 0xFFFFEB00 }, .{ .nbits = 23, .code = 0xFFFFBE00 },
    .{ .nbits = 24, .code = 0xFFFFEC00 }, .{ .nbits = 24, .code = 0xFFFFED00 },
    .{ .nbits = 22, .code = 0xFFFF5C00 }, .{ .nbits = 23, .code = 0xFFFFC000 },
    .{ .nbits = 24, .code = 0xFFFFEE00 }, .{ .nbits = 23, .code = 0xFFFFC200 },
    .{ .nbits = 23, .code = 0xFFFFC400 }, .{ .nbits = 23, .code = 0xFFFFC600 },
    .{ .nbits = 23, .code = 0xFFFFC800 }, .{ .nbits = 21, .code = 0xFFFEE000 },
    .{ .nbits = 22, .code = 0xFFFF6000 }, .{ .nbits = 23, .code = 0xFFFFCA00 },
    .{ .nbits = 22, .code = 0xFFFF6400 }, .{ .nbits = 23, .code = 0xFFFFCC00 },
    .{ .nbits = 23, .code = 0xFFFFCE00 }, .{ .nbits = 24, .code = 0xFFFFEF00 },
    .{ .nbits = 22, .code = 0xFFFF6800 }, .{ .nbits = 21, .code = 0xFFFEE800 },
    .{ .nbits = 20, .code = 0xFFFE9000 }, .{ .nbits = 22, .code = 0xFFFF6C00 },
    .{ .nbits = 22, .code = 0xFFFF7000 }, .{ .nbits = 23, .code = 0xFFFFD000 },
    .{ .nbits = 23, .code = 0xFFFFD200 }, .{ .nbits = 21, .code = 0xFFFEF000 },
    .{ .nbits = 23, .code = 0xFFFFD400 }, .{ .nbits = 22, .code = 0xFFFF7400 },
    .{ .nbits = 22, .code = 0xFFFF7800 }, .{ .nbits = 24, .code = 0xFFFFF000 },
    .{ .nbits = 21, .code = 0xFFFEF800 }, .{ .nbits = 22, .code = 0xFFFF7C00 },
    .{ .nbits = 23, .code = 0xFFFFD600 }, .{ .nbits = 23, .code = 0xFFFFD800 },
    .{ .nbits = 21, .code = 0xFFFF0000 }, .{ .nbits = 21, .code = 0xFFFF0800 },
    .{ .nbits = 22, .code = 0xFFFF8000 }, .{ .nbits = 21, .code = 0xFFFF1000 },
    .{ .nbits = 23, .code = 0xFFFFDA00 }, .{ .nbits = 22, .code = 0xFFFF8400 },
    .{ .nbits = 23, .code = 0xFFFFDC00 }, .{ .nbits = 23, .code = 0xFFFFDE00 },
    .{ .nbits = 20, .code = 0xFFFEA000 }, .{ .nbits = 22, .code = 0xFFFF8800 },
    .{ .nbits = 22, .code = 0xFFFF8C00 }, .{ .nbits = 22, .code = 0xFFFF9000 },
    .{ .nbits = 23, .code = 0xFFFFE000 }, .{ .nbits = 22, .code = 0xFFFF9400 },
    .{ .nbits = 22, .code = 0xFFFF9800 }, .{ .nbits = 23, .code = 0xFFFFE200 },
    .{ .nbits = 26, .code = 0xFFFFF800 }, .{ .nbits = 26, .code = 0xFFFFF840 },
    .{ .nbits = 20, .code = 0xFFFEB000 }, .{ .nbits = 19, .code = 0xFFFE2000 },
    .{ .nbits = 22, .code = 0xFFFF9C00 }, .{ .nbits = 23, .code = 0xFFFFE400 },
    .{ .nbits = 22, .code = 0xFFFFA000 }, .{ .nbits = 25, .code = 0xFFFFF600 },
    .{ .nbits = 26, .code = 0xFFFFF880 }, .{ .nbits = 26, .code = 0xFFFFF8C0 },
    .{ .nbits = 26, .code = 0xFFFFF900 }, .{ .nbits = 27, .code = 0xFFFFFBC0 },
    .{ .nbits = 27, .code = 0xFFFFFBE0 }, .{ .nbits = 26, .code = 0xFFFFF940 },
    .{ .nbits = 24, .code = 0xFFFFF100 }, .{ .nbits = 25, .code = 0xFFFFF680 },
    .{ .nbits = 19, .code = 0xFFFE4000 }, .{ .nbits = 21, .code = 0xFFFF1800 },
    .{ .nbits = 26, .code = 0xFFFFF980 }, .{ .nbits = 27, .code = 0xFFFFFC00 },
    .{ .nbits = 27, .code = 0xFFFFFC20 }, .{ .nbits = 26, .code = 0xFFFFF9C0 },
    .{ .nbits = 27, .code = 0xFFFFFC40 }, .{ .nbits = 24, .code = 0xFFFFF200 },
    .{ .nbits = 21, .code = 0xFFFF2000 }, .{ .nbits = 21, .code = 0xFFFF2800 },
    .{ .nbits = 26, .code = 0xFFFFFA00 }, .{ .nbits = 26, .code = 0xFFFFFA40 },
    .{ .nbits = 28, .code = 0xFFFFFFD0 }, .{ .nbits = 27, .code = 0xFFFFFC60 },
    .{ .nbits = 27, .code = 0xFFFFFC80 }, .{ .nbits = 27, .code = 0xFFFFFCA0 },
    .{ .nbits = 20, .code = 0xFFFEC000 }, .{ .nbits = 24, .code = 0xFFFFF300 },
    .{ .nbits = 20, .code = 0xFFFED000 }, .{ .nbits = 21, .code = 0xFFFF3000 },
    .{ .nbits = 22, .code = 0xFFFFA400 }, .{ .nbits = 21, .code = 0xFFFF3800 },
    .{ .nbits = 21, .code = 0xFFFF4000 }, .{ .nbits = 23, .code = 0xFFFFE600 },
    .{ .nbits = 22, .code = 0xFFFFA800 }, .{ .nbits = 22, .code = 0xFFFFAC00 },
    .{ .nbits = 25, .code = 0xFFFFF700 }, .{ .nbits = 25, .code = 0xFFFFF780 },
    .{ .nbits = 24, .code = 0xFFFFF400 }, .{ .nbits = 24, .code = 0xFFFFF500 },
    .{ .nbits = 26, .code = 0xFFFFFA80 }, .{ .nbits = 23, .code = 0xFFFFE800 },
    .{ .nbits = 26, .code = 0xFFFFFAC0 }, .{ .nbits = 27, .code = 0xFFFFFCC0 },
    .{ .nbits = 26, .code = 0xFFFFFB00 }, .{ .nbits = 26, .code = 0xFFFFFB40 },
    .{ .nbits = 27, .code = 0xFFFFFCE0 }, .{ .nbits = 27, .code = 0xFFFFFD00 },
    .{ .nbits = 27, .code = 0xFFFFFD20 }, .{ .nbits = 27, .code = 0xFFFFFD40 },
    .{ .nbits = 27, .code = 0xFFFFFD60 }, .{ .nbits = 28, .code = 0xFFFFFFE0 },
    .{ .nbits = 27, .code = 0xFFFFFD80 }, .{ .nbits = 27, .code = 0xFFFFFDA0 },
    .{ .nbits = 27, .code = 0xFFFFFDC0 }, .{ .nbits = 27, .code = 0xFFFFFDE0 },
    .{ .nbits = 27, .code = 0xFFFFFE00 }, .{ .nbits = 26, .code = 0xFFFFFB80 },
    .{ .nbits = 30, .code = 0xFFFFFFFC }, // 256: EOS
};

pub const TrieNode = struct {
    children: [2]u16 = .{ 0, 0 },
    sym: u16 = 0xffff,
};

pub const MAX_TRIE_NODES = 1024;

pub const TrieTable = struct {
    nodes: [MAX_TRIE_NODES]TrieNode,
    count: usize,
};

pub fn buildTrie() TrieTable {
    @setEvalBranchQuota(100000);
    var table: TrieTable = undefined;
    for (&table.nodes) |*n| {
        n.* = .{};
    }
    var next_node: u16 = 1;

    for (HUFF_SYM_TABLE, 0..) |entry, sym_idx| {
        var curr: u16 = 0;
        const nbits = entry.nbits;
        const code = entry.code;

        var i: u5 = 0;
        while (i < nbits) : (i += 1) {
            const shift: u5 = @intCast(31 - i);
            const bit: u1 = @truncate((code >> shift) & 1);
            if (table.nodes[curr].children[bit] == 0) {
                table.nodes[curr].children[bit] = next_node;
                curr = next_node;
                next_node += 1;
            } else {
                curr = table.nodes[curr].children[bit];
            }
        }
        table.nodes[curr].sym = @intCast(sym_idx);
    }
    table.count = next_node;
    return table;
}

pub const TRIE: TrieTable = buildTrie();

/// RFC 7541 §5.2: 校验尾部填充节点是否属于合法的 EOS 前缀路径（全 1 且长度 <= 7 位）
pub fn isValidPaddingNode(node: u16) bool {
    var n: u16 = 0;
    var i: usize = 0;
    while (i < 7) : (i += 1) {
        n = TRIE.nodes[n].children[1];
        if (n == 0) break;
        if (n == node) return true;
    }
    return false;
}

/// 将 RFC 7541 / RFC 9204 Huffman 编码字节流解码为 UTF-8 字符串
pub fn decodeHuffman(src: []const u8, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    var curr: u16 = 0;
    for (src) |byte| {
        var bit_idx: usize = 8;
        while (bit_idx > 0) {
            bit_idx -= 1;
            const shift: u3 = @intCast(bit_idx);
            const bit: u1 = @truncate((byte >> shift) & 1);
            curr = TRIE.nodes[curr].children[bit];
            if (curr == 0) return error.InvalidHuffmanCode;
            const sym = TRIE.nodes[curr].sym;
            if (sym != 0xffff) {
                if (sym == 256) {
                    // RFC 7541 §5.2: 字符串中出现 EOS 必须视为解码错误
                    return error.EosInHuffmanString;
                }
                try out.append(allocator, @as(u8, @truncate(sym)));
                curr = 0;
            }
        }
    }

    // RFC 7541 §5.2: 检查尾部填充（Padding）
    // 如果 curr != 0，说明有剩余 bits 未闭合。此时这些剩余 bits 必须对应 EOS 的最高位前缀（全 1 且 <= 7 bits）
    if (curr != 0) {
        if (!isValidPaddingNode(curr)) {
            return error.InvalidPadding;
        }
    }
}

pub fn decodeHuffmanAlloc(src: []const u8, allocator: std.mem.Allocator) ![]const u8 {
    var out: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    errdefer out.deinit(allocator);
    try decodeHuffman(src, &out, allocator);
    return out.toOwnedSlice(allocator);
}

test "Huffman trie build and decode" {
    const allocator = std.testing.allocator;

    // aioquic 发送的 "/api/status" Huffman 编码字节序列：
    // \x60\x75\x99\x84\x24\x69\xb5\x1f
    const encoded = [_]u8{ 0x60, 0x75, 0x99, 0x84, 0x24, 0x69, 0xb5, 0x1f };
    var out: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer out.deinit(allocator);

    try decodeHuffman(&encoded, &out, allocator);
    try std.testing.expectEqualStrings("/api/status", out.items);
}

test "Huffman decode rejects invalid padding with zeroes" {
    const allocator = std.testing.allocator;

    // 原始 "/api/status" 最后一个字节是 0x1f (0001 1111)，后 5 位是全 1 的有效 padding
    // 如果将最后一位改成 0 (0x1e -> 0001 1110)，padding 含有 0，必须报错 InvalidPadding
    const invalid_padded = [_]u8{ 0x60, 0x75, 0x99, 0x84, 0x24, 0x69, 0xb5, 0x1e };
    var out: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer out.deinit(allocator);

    try std.testing.expectError(error.InvalidPadding, decodeHuffman(&invalid_padded, &out, allocator));
}
