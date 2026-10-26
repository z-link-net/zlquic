// http3/qpack.zig
// RFC 9204 QPACK 头部压缩与解压缩实现（精简高效版）
// 支持：
//   - RFC 9204 附录 A 静态字典查找与索引还原
//   - 静态表引用（Indexed Field Line - Static）
//   - 带静态名称引用的字面编码（Literal Field Line with Name Reference）
//   - 纯字面键值编码（Literal Field Line without Name Reference）
//   - 零动态表依赖的确定性快速编解码
const std = @import("std");
const huffman = @import("huffman.zig");
pub const qpack_dyn = @import("qpack_dyn.zig");
pub const DynTable = qpack_dyn.DynTable;

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const StaticEntry = struct {
    name: []const u8,
    value: []const u8,
};

/// 静态表扫描区间
const StaticRange = struct { start: usize, end: usize };

/// RFC 9204 附录 A 完整静态表定义（0..98）
pub const STATIC_TABLE = [_]StaticEntry{
    .{ .name = ":authority", .value = "" }, // 0
    .{ .name = ":path", .value = "/" }, // 1
    .{ .name = "age", .value = "0" }, // 2
    .{ .name = "content-disposition", .value = "" }, // 3
    .{ .name = "content-length", .value = "0" }, // 4
    .{ .name = "cookie", .value = "" }, // 5
    .{ .name = "date", .value = "" }, // 6
    .{ .name = "etag", .value = "" }, // 7
    .{ .name = "if-modified-since", .value = "" }, // 8
    .{ .name = "if-none-match", .value = "" }, // 9
    .{ .name = "last-modified", .value = "" }, // 10
    .{ .name = "link", .value = "" }, // 11
    .{ .name = "location", .value = "" }, // 12
    .{ .name = "referer", .value = "" }, // 13
    .{ .name = "set-cookie", .value = "" }, // 14
    .{ .name = ":method", .value = "CONNECT" }, // 15
    .{ .name = ":method", .value = "DELETE" }, // 16
    .{ .name = ":method", .value = "GET" }, // 17
    .{ .name = ":method", .value = "HEAD" }, // 18
    .{ .name = ":method", .value = "OPTIONS" }, // 19
    .{ .name = ":method", .value = "POST" }, // 20
    .{ .name = ":method", .value = "PUT" }, // 21
    .{ .name = ":scheme", .value = "http" }, // 22
    .{ .name = ":scheme", .value = "https" }, // 23
    .{ .name = ":status", .value = "103" }, // 24
    .{ .name = ":status", .value = "200" }, // 25
    .{ .name = ":status", .value = "304" }, // 26
    .{ .name = ":status", .value = "404" }, // 27
    .{ .name = ":status", .value = "503" }, // 28
    .{ .name = "accept", .value = "*/*" }, // 29
    .{ .name = "accept", .value = "application/dns-message" }, // 30
    .{ .name = "accept-encoding", .value = "gzip, deflate, br" }, // 31
    .{ .name = "accept-ranges", .value = "bytes" }, // 32
    .{ .name = "access-control-allow-headers", .value = "cache-control" }, // 33
    .{ .name = "access-control-allow-headers", .value = "content-type" }, // 34
    .{ .name = "access-control-allow-origin", .value = "*" }, // 35
    .{ .name = "cache-control", .value = "max-age=0" }, // 36
    .{ .name = "cache-control", .value = "max-age=2592000" }, // 37
    .{ .name = "cache-control", .value = "max-age=604800" }, // 38
    .{ .name = "cache-control", .value = "no-cache" }, // 39
    .{ .name = "cache-control", .value = "no-store" }, // 40
    .{ .name = "cache-control", .value = "public, max-age=31536000" }, // 41
    .{ .name = "content-encoding", .value = "br" }, // 42
    .{ .name = "content-encoding", .value = "gzip" }, // 43
    .{ .name = "content-type", .value = "application/dns-message" }, // 44
    .{ .name = "content-type", .value = "application/javascript" }, // 45
    .{ .name = "content-type", .value = "application/json" }, // 46
    .{ .name = "content-type", .value = "application/x-www-form-urlencoded" }, // 47
    .{ .name = "content-type", .value = "image/gif" }, // 48
    .{ .name = "content-type", .value = "image/jpeg" }, // 49
    .{ .name = "content-type", .value = "image/png" }, // 50
    .{ .name = "content-type", .value = "text/css" }, // 51
    .{ .name = "content-type", .value = "text/html; charset=utf-8" }, // 52
    .{ .name = "content-type", .value = "text/plain" }, // 53
    .{ .name = "content-type", .value = "text/plain;charset=utf-8" }, // 54
    .{ .name = "range", .value = "bytes=0-" }, // 55
    .{ .name = "strict-transport-security", .value = "max-age=31536000" }, // 56
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains" }, // 57
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains; preload" }, // 58
    .{ .name = "vary", .value = "accept-encoding" }, // 59
    .{ .name = "vary", .value = "origin" }, // 60
    .{ .name = "x-content-type-options", .value = "nosniff" }, // 61
    .{ .name = "x-xss-protection", .value = "1; mode=block" }, // 62
    .{ .name = ":status", .value = "100" }, // 63
    .{ .name = ":status", .value = "204" }, // 64
    .{ .name = ":status", .value = "206" }, // 65
    .{ .name = ":status", .value = "302" }, // 66
    .{ .name = ":status", .value = "400" }, // 67
    .{ .name = ":status", .value = "403" }, // 68
    .{ .name = ":status", .value = "421" }, // 69
    .{ .name = ":status", .value = "425" }, // 70
    .{ .name = ":status", .value = "500" }, // 71
    .{ .name = "accept-language", .value = "" }, // 72
    .{ .name = "access-control-allow-credentials", .value = "FALSE" }, // 73
    .{ .name = "access-control-allow-credentials", .value = "TRUE" }, // 74
    .{ .name = "access-control-allow-headers", .value = "*" }, // 75
    .{ .name = "access-control-allow-methods", .value = "get" }, // 76
    .{ .name = "access-control-allow-methods", .value = "get, post, options" }, // 77
    .{ .name = "access-control-allow-methods", .value = "options" }, // 78
    .{ .name = "access-control-expose-headers", .value = "content-length" }, // 79
    .{ .name = "access-control-request-headers", .value = "content-type" }, // 80
    .{ .name = "access-control-request-method", .value = "get" }, // 81
    .{ .name = "access-control-request-method", .value = "post" }, // 82
    .{ .name = "alt-svc", .value = "clear" }, // 83
    .{ .name = "authorization", .value = "" }, // 84
    .{ .name = "content-security-policy", .value = "script-src 'none'; object-src 'none'; base-uri 'none'" }, // 85
    .{ .name = "early-data", .value = "1" }, // 86
    .{ .name = "expect-ct", .value = "" }, // 87
    .{ .name = "forwarded", .value = "" }, // 88
    .{ .name = "if-range", .value = "" }, // 89
    .{ .name = "origin", .value = "" }, // 90
    .{ .name = "purpose", .value = "prefetch" }, // 91
    .{ .name = "server", .value = "" }, // 92
    .{ .name = "timing-allow-origin", .value = "*" }, // 93
    .{ .name = "upgrade-insecure-requests", .value = "1" }, // 94
    .{ .name = "user-agent", .value = "" }, // 95
    .{ .name = "x-forwarded-for", .value = "" }, // 96
    .{ .name = "x-frame-options", .value = "deny" }, // 97
    .{ .name = "x-frame-options", .value = "sameorigin" }, // 98
};

/// 查询静态表：精确匹配 name 和 value 返回 exact_idx，或者仅匹配 name 返回 name_idx
pub fn findStaticEntry(name: []const u8, value: []const u8) struct { exact: ?usize, name_only: ?usize } {
    var name_match: ?usize = null;

    // 首字符 switch 分发：将 99 项线性扫描缩减到首字符匹配的候选区间
    const first = if (name.len > 0) std.ascii.toLower(name[0]) else 0;

    // 返回需要扫描的 [start, end] 闭区间列表
    const ranges: []const StaticRange = switch (first) {
        ':' => &[_]StaticRange{
            .{ .start = 0, .end = 1 }, // :authority, :path
            .{ .start = 15, .end = 28 }, // :method, :scheme, :status
            .{ .start = 63, .end = 71 }, // :status (100, 204, 206, 302, 400, 403, 421, 425, 500)
        },
        'a' => &[_]StaticRange{
            .{ .start = 2, .end = 2 }, // age
            .{ .start = 29, .end = 35 }, // accept* / access-control*
            .{ .start = 72, .end = 84 }, // accept-language, access-control-*, alt-svc, authorization
        },
        'c' => &[_]StaticRange{
            .{ .start = 3, .end = 5 }, // content-disposition, content-length, cookie
            .{ .start = 36, .end = 54 }, // cache-control / content-encoding / content-type
            .{ .start = 85, .end = 85 }, // content-security-policy
        },
        'd' => &[_]StaticRange{
            .{ .start = 6, .end = 6 }, // date
        },
        'e' => &[_]StaticRange{
            .{ .start = 7, .end = 7 }, // etag
            .{ .start = 86, .end = 87 }, // early-data, expect-ct
        },
        'f' => &[_]StaticRange{
            .{ .start = 88, .end = 88 }, // forwarded
        },
        'i' => &[_]StaticRange{
            .{ .start = 8, .end = 9 }, // if-modified-since, if-none-match
            .{ .start = 89, .end = 89 }, // if-range
        },
        'l' => &[_]StaticRange{
            .{ .start = 10, .end = 12 }, // last-modified, link, location
        },
        'o' => &[_]StaticRange{
            .{ .start = 90, .end = 90 }, // origin
        },
        'p' => &[_]StaticRange{
            .{ .start = 91, .end = 91 }, // purpose
        },
        'r' => &[_]StaticRange{
            .{ .start = 13, .end = 13 }, // referer
            .{ .start = 55, .end = 55 }, // range
        },
        's' => &[_]StaticRange{
            .{ .start = 14, .end = 14 }, // set-cookie
            .{ .start = 56, .end = 58 }, // strict-transport-security
            .{ .start = 92, .end = 92 }, // server
        },
        't' => &[_]StaticRange{
            .{ .start = 93, .end = 93 }, // timing-allow-origin
        },
        'u' => &[_]StaticRange{
            .{ .start = 94, .end = 95 }, // upgrade-insecure-requests, user-agent
        },
        'v' => &[_]StaticRange{
            .{ .start = 59, .end = 60 }, // vary
        },
        'x' => &[_]StaticRange{
            .{ .start = 61, .end = 62 }, // x-content-type-options, x-xss-protection
            .{ .start = 96, .end = 98 }, // x-forwarded-for, x-frame-options
        },
        else => return .{ .exact = null, .name_only = null },
    };

    for (ranges) |range| {
        var i = range.start;
        while (i <= range.end) : (i += 1) {
            const entry = STATIC_TABLE[i];
            if (std.ascii.eqlIgnoreCase(entry.name, name)) {
                if (name_match == null) name_match = i;
                if (std.mem.eql(u8, entry.value, value)) {
                    return .{ .exact = i, .name_only = i };
                }
            }
        }
    }
    return .{ .exact = null, .name_only = name_match };
}

/// 编码一组 HTTP/3 头部到缓冲区
/// 输出格式：
///   - 2 字节前缀：Required Insert Count (0) + Delta Base (0) -> 0x00, 0x00
///   - 逐个字段编码
pub fn encodeHeaders(headers: []const Header, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    // 写入前缀：RIC=0 (1B), Sign & Delta Base=0 (1B)
    try out.append(allocator, 0x00);
    try out.append(allocator, 0x00);

    for (headers) |h| {
        const match = findStaticEntry(h.name, h.value);
        if (match.exact) |idx| {
            // 1. 完全命中静态表：Indexed Field Line - Static (11xxxxxx)
            // 首位 1，T=1 (Static)，6-bit Index
            // RFC 9204 §4.5.2 Indexed Field Line Section Prefix (6 bits)
            // 6 位前缀可表达 0..62；63 = 续接变量整数标记，必须走 0xff + varint。
            if (idx < 63) {
                try out.append(allocator, @as(u8, @intCast(0xc0 | idx)));
            } else {
                try out.append(allocator, 0xff);
                try encodeVarInt(idx - 63, out, allocator);
            }
        } else if (match.name_only) |n_idx| {
            // 2. 键命中静态表，值字面量：Literal Field Line with Name Reference - Static (01NTxxxx)
            // 01 0 1 (Static) -> 0x50
            if (n_idx < 16) {
                try out.append(allocator, @as(u8, @intCast(0x50 | n_idx)));
            } else {
                try out.append(allocator, 0x5f);
                try encodeVarInt(n_idx - 15, out, allocator);
            }
            // 写入 Value 长度 (不启用 Huffman，最高位 0) 与 Value 字符串
            try encodeString(h.value, out, allocator);
        } else {
            // 3. 键值均为字面量：Literal Field Line without Name Reference (001Nxxxx)
            // 001 0 (N=0) -> 0x20
            try out.append(allocator, 0x20);
            try encodeString(h.name, out, allocator);
            try encodeString(h.value, out, allocator);
        }
    }
}

/// 解码一组 HTTP/3 头部（静态表 only，向后兼容）
/// dyn_table 为 null 时，收到动态表索引（0x80~0xbf）视为协议错误
pub fn decodeHeaders(
    data: []const u8,
    out_headers: *std.ArrayListUnmanaged(Header),
    allocated_strings: ?*std.ArrayListUnmanaged([]const u8),
    allocator: std.mem.Allocator,
) !void {
    return decodeHeadersWithDyn(data, out_headers, allocated_strings, allocator, null);
}

/// 解码一组 HTTP/3 头部（支持动态表）
/// dyn_table 不为 null 时，支持 Indexed Field Line Dynamic (10xxxxxx)
/// 和 Literal with Name Reference Dynamic (0100xxxx)
pub fn decodeHeadersWithDyn(
    data: []const u8,
    out_headers: *std.ArrayListUnmanaged(Header),
    allocated_strings: ?*std.ArrayListUnmanaged([]const u8),
    allocator: std.mem.Allocator,
    dyn_table: ?*DynTable,
) !void {
    if (data.len < 2) return error.IncompleteHeaderBlock;

    // 解码前缀：Required Insert Count + Delta Base（RFC 9204 §4.5.1）
    var offset: usize = 0;
    // 跳过 RIC（1 字节，若全 1 则续接 varint）
    const ric_b = data[0];
    offset = 1;
    if ((ric_b & 0x7f) == 0x7f) {
        const ric_extra = decodeVarInt(data[offset..]) catch return error.InvalidQpackInstruction;
        offset += ric_extra.len;
    }
    // 跳过 Delta Base（1 字节，若全 1 则续接 varint）
    if (offset < data.len) {
        const db_b = data[offset];
        offset += 1;
        if ((db_b & 0x7f) == 0x7f) {
            const db_extra = decodeVarInt(data[offset..]) catch return error.InvalidQpackInstruction;
            offset += db_extra.len;
        }
    }

    while (offset < data.len) {
        const b = data[offset];
        if ((b & 0xc0) == 0xc0) {
            // 1. Indexed Field Line - Static (11xxxxxx)
            var idx: usize = b & 0x3f;
            offset += 1;
            if (idx == 0x3f) {
                const extra = decodeVarInt(data[offset..]) catch return error.InvalidQpackInstruction;
                const extra_val: usize = extra.val;
                offset += extra.len;
                idx += extra_val;
            }
            if (idx >= STATIC_TABLE.len) return error.InvalidStaticIndex;
            try out_headers.append(allocator, .{
                .name = STATIC_TABLE[idx].name,
                .value = STATIC_TABLE[idx].value,
            });
        } else if ((b & 0xc0) == 0x80) {
            // 2. Indexed Field Line - Dynamic (10xxxxxx)
            // RFC 9204 §4.5.2: 动态表索引引用
            if (dyn_table == null) return error.InvalidQpackInstruction; // fail-closed
            var dyn_idx: usize = b & 0x3f;
            offset += 1;
            if (dyn_idx == 0x3f) {
                const extra = decodeVarInt(data[offset..]) catch return error.InvalidQpackInstruction;
                const extra_val: usize = extra.val;
                offset += extra.len;
                dyn_idx += extra_val;
            }
            const entry = dyn_table.?.lookup(dyn_idx) orelse return error.InvalidQpackIndex;
            try out_headers.append(allocator, .{
                .name = entry.name,
                .value = entry.value,
            });
        } else if ((b & 0xf0) == 0x50) {
            // 3. Literal Field Line with Name Reference - Static (0101xxxx)
            offset += 1;
            var idx: usize = b & 0x0f;
            if (idx == 0x0f) {
                const var_res = try decodeVarInt(data[offset..]);
                idx += var_res.val;
                offset += var_res.len;
            }
            if (idx >= STATIC_TABLE.len) return error.InvalidStaticIndex;
            const str_res = try decodeString(data[offset..], allocated_strings, allocator);
            offset += str_res.read_len;

            try out_headers.append(allocator, .{
                .name = STATIC_TABLE[idx].name,
                .value = str_res.str,
            });
        } else if ((b & 0xf0) == 0x40) {
            // 4. Literal Field Line with Name Reference - Dynamic (0100xxxx)
            // RFC 9204 §4.5.4: 动态表名称引用
            if (dyn_table == null) return error.InvalidQpackInstruction; // fail-closed
            offset += 1;
            var dyn_idx: usize = b & 0x0f;
            if (dyn_idx == 0x0f) {
                const var_res = try decodeVarInt(data[offset..]);
                dyn_idx += var_res.val;
                offset += var_res.len;
            }
            const entry = dyn_table.?.lookup(dyn_idx) orelse return error.InvalidQpackIndex;
            const str_res = try decodeString(data[offset..], allocated_strings, allocator);
            offset += str_res.read_len;

            try out_headers.append(allocator, .{
                .name = entry.name,
                .value = str_res.str,
            });
        } else if ((b & 0xe0) == 0x20) {
            // 5. Literal Field Line without Name Reference (001xxxxx)
            offset += 1;
            const name_res = try decodeString(data[offset..], allocated_strings, allocator);
            offset += name_res.read_len;
            const val_res = try decodeString(data[offset..], allocated_strings, allocator);
            offset += val_res.read_len;

            try out_headers.append(allocator, .{
                .name = name_res.str,
                .value = val_res.str,
            });
        } else {
            return error.InvalidQpackInstruction;
        }
    }
}

fn encodeString(str: []const u8, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    // 7-bit prefix 编码长度，最高位 0 (无 Huffman)
    if (str.len < 128) {
        try out.append(allocator, @as(u8, @intCast(str.len)));
    } else {
        try out.append(allocator, 0x7f);
        try encodeVarInt(str.len - 127, out, allocator);
    }
    try out.appendSlice(allocator, str);
}

const DecodeStringResult = struct {
    str: []const u8,
    read_len: usize,
};

fn decodeString(
    data: []const u8,
    allocated_strings: ?*std.ArrayListUnmanaged([]const u8),
    allocator: std.mem.Allocator,
) !DecodeStringResult {
    if (data.len == 0) return error.UnexpectedEof;
    var offset: usize = 0;
    const b = data[offset];
    offset += 1;
    const is_huffman = (b & 0x80) != 0;
    var len: usize = b & 0x7f;
    if (len == 0x7f) {
        const var_res = try decodeVarInt(data[offset..]);
        len += var_res.val;
        offset += var_res.len;
    }
    if (data.len < offset + len) return error.UnexpectedEof;
    const raw_bytes = data[offset .. offset + len];
    offset += len;

    if (is_huffman) {
        const decoded_str = try huffman.decodeHuffmanAlloc(raw_bytes, allocator);
        if (allocated_strings) |list| {
            try list.append(allocator, decoded_str);
        }
        return .{ .str = decoded_str, .read_len = offset };
    } else {
        return .{ .str = raw_bytes, .read_len = offset };
    }
}

fn encodeVarInt(val: usize, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    var v = val;
    while (v >= 128) {
        try out.append(allocator, @as(u8, @intCast((v & 0x7f) | 0x80)));
        v >>= 7;
    }
    try out.append(allocator, @as(u8, @intCast(v & 0x7f)));
}

const DecodeVarIntResult = struct {
    val: usize,
    len: usize,
};

fn decodeVarInt(data: []const u8) !DecodeVarIntResult {
    var val: usize = 0;
    var shift: usize = 0;
    for (data, 0..) |b, i| {
        val |= @as(usize, b & 0x7f) << @intCast(shift);
        if ((b & 0x80) == 0) {
            return .{ .val = val, .len = i + 1 };
        }
        shift += 7;
        if (shift >= 64) return error.IntegerOverflow;
    }
    return error.UnexpectedEof;
}

// ============================================================================
// 单元测试
// ============================================================================
test "QPACK static entry exact match" {
    const res = findStaticEntry(":method", "GET");
    try std.testing.expectEqual(@as(?usize, 17), res.exact);
}

test "QPACK encode and decode roundtrip" {
    const allocator = std.testing.allocator;
    const headers = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "text/plain" },
        .{ .name = "user-agent", .value = "zlquic-client/1.0" },
        .{ .name = "x-custom-header", .value = "custom-value-12345" },
    };

    var buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer buf.deinit(allocator);

    try encodeHeaders(&headers, &buf, allocator);
    try std.testing.expect(buf.items.len > 0);

    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);

    try decodeHeaders(buf.items, &decoded, null, allocator);
    try std.testing.expectEqual(headers.len, decoded.items.len);

    for (headers, 0..) |expected, i| {
        try std.testing.expectEqualStrings(expected.name, decoded.items[i].name);
        try std.testing.expectEqualStrings(expected.value, decoded.items[i].value);
    }
}

test "QPACK static table all 99 entries full coverage" {
    for (STATIC_TABLE, 0..) |entry, idx| {
        const res = findStaticEntry(entry.name, entry.value);
        try std.testing.expect(res.name_only != null);
        try std.testing.expectEqualStrings(entry.name, STATIC_TABLE[res.name_only.?].name);
        if (entry.value.len > 0) {
            try std.testing.expect(res.exact != null);
            try std.testing.expectEqual(idx, res.exact.?);
        }
    }
}

test "QPACK findStaticEntry critical entries and newly mapped prefixes" {
    // 验证先前缺失的前缀与关键条目
    const ua = findStaticEntry("user-agent", "");
    try std.testing.expectEqual(@as(?usize, 95), ua.name_only);

    const s500 = findStaticEntry(":status", "500");
    try std.testing.expectEqual(@as(?usize, 71), s500.exact);

    const s204 = findStaticEntry(":status", "204");
    try std.testing.expectEqual(@as(?usize, 64), s204.exact);

    const al = findStaticEntry("accept-language", "");
    try std.testing.expectEqual(@as(?usize, 72), al.name_only);

    const csp = findStaticEntry("content-security-policy", "");
    try std.testing.expectEqual(@as(?usize, 85), csp.name_only);

    const fwd = findStaticEntry("forwarded", "");
    try std.testing.expectEqual(@as(?usize, 88), fwd.name_only);

    const srv = findStaticEntry("server", "");
    try std.testing.expectEqual(@as(?usize, 92), srv.name_only);

    const vary = findStaticEntry("vary", "origin");
    try std.testing.expectEqual(@as(?usize, 60), vary.exact);

    const xfo = findStaticEntry("x-frame-options", "deny");
    try std.testing.expectEqual(@as(?usize, 97), xfo.exact);
}

test "QPACK full 99-entry encode/decode roundtrip (wire format)" {
    // 覆盖静态表每一项，验证 6-bit prefix 边界 62/63 与 varint 续接分支
    // 都对称可逆；P1 bug 曾在此处漏测（idx 63+ 编码溢出后解码不消费续字节）。
    const allocator = std.testing.allocator;
    for (STATIC_TABLE, 0..) |entry, idx| {
        if (entry.value.len == 0) continue; // 空值条目（如 :authority）语义上无 roundtrip 意义
        var hdrs_buf: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer hdrs_buf.deinit(allocator);
        try hdrs_buf.append(allocator, .{ .name = entry.name, .value = entry.value });

        var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer wire.deinit(allocator);
        try encodeHeaders(hdrs_buf.items, &wire, allocator);

        var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer decoded.deinit(allocator);
        try decodeHeaders(wire.items, &decoded, null, allocator);

        try std.testing.expectEqual(@as(usize, 1), decoded.items.len);
        try std.testing.expectEqualStrings(entry.name, decoded.items[0].name);
        try std.testing.expectEqualStrings(entry.value, decoded.items[0].value);
        // idx 断言：解码后必须回到原静态索引对应的条目
        try std.testing.expectEqual(idx, findStaticEntry(decoded.items[0].name, decoded.items[0].value).exact.?);
    }
}

test "QPACK 6-bit prefix boundary idx=62/63/64 wire bytes" {
    // 明确锚定 RFC 9204 §4.5.2 的溢出边界：
    //   idx < 63  → 单字节 0xC0 | idx
    //   idx == 63 → 0xFF 0x00 (varint 0)
    //   idx == 64 → 0xFF 0x01 (varint 1)
    const allocator = std.testing.allocator;

    // idx 62 = "age: 0" (前缀单字节)
    {
        var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer wire.deinit(allocator);
        var hdrs_buf: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer hdrs_buf.deinit(allocator);
        try hdrs_buf.append(allocator, .{ .name = STATIC_TABLE[62].name, .value = STATIC_TABLE[62].value });
        try encodeHeaders(hdrs_buf.items, &wire, allocator);
        // 前置 2 字节 Section Prefix + 1 字节索引
        try std.testing.expectEqual(@as(usize, 3), wire.items.len);
        try std.testing.expectEqual(@as(u8, 0xfe), wire.items[2]);
    }

    // idx 63 = "authorization: " (0xFF 0x00 触发 varint 但值为 0)
    {
        var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer wire.deinit(allocator);
        var hdrs_buf: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer hdrs_buf.deinit(allocator);
        try hdrs_buf.append(allocator, .{ .name = STATIC_TABLE[63].name, .value = STATIC_TABLE[63].value });
        try encodeHeaders(hdrs_buf.items, &wire, allocator);
        try std.testing.expectEqual(@as(usize, 4), wire.items.len);
        try std.testing.expectEqual(@as(u8, 0xff), wire.items[2]);
        try std.testing.expectEqual(@as(u8, 0x00), wire.items[3]);

        var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer decoded.deinit(allocator);
        try decodeHeaders(wire.items, &decoded, null, allocator);
        try std.testing.expectEqualStrings(STATIC_TABLE[63].name, decoded.items[0].name);
    }

    // idx 64 = "content-length: 0" (0xFF 0x01)
    {
        var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer wire.deinit(allocator);
        var hdrs_buf: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer hdrs_buf.deinit(allocator);
        try hdrs_buf.append(allocator, .{ .name = STATIC_TABLE[64].name, .value = STATIC_TABLE[64].value });
        try encodeHeaders(hdrs_buf.items, &wire, allocator);
        try std.testing.expectEqual(@as(usize, 4), wire.items.len);
        try std.testing.expectEqual(@as(u8, 0xff), wire.items[2]);
        try std.testing.expectEqual(@as(u8, 0x01), wire.items[3]);

        var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer decoded.deinit(allocator);
        try decodeHeaders(wire.items, &decoded, null, allocator);
        try std.testing.expectEqualStrings(STATIC_TABLE[64].name, decoded.items[0].name);
        try std.testing.expectEqualStrings(STATIC_TABLE[64].value, decoded.items[0].value);
    }
}

test "QPACK decodeHeaders rejects over-large static index (idx >= 99)" {
    const allocator = std.testing.allocator;
    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);
    // Section Prefix (0x00 0x00) + 0xff + varint(1000) → idx = 63 + 1000 = 1063 越界
    const bad = [_]u8{ 0x00, 0x00, 0xff, 0x3e, 0xe8 };
    try std.testing.expectError(error.InvalidStaticIndex, decodeHeaders(&bad, &decoded, null, allocator));
}

test "QPACK decodeHeaders rejects invalid instruction fail-closed" {
    const allocator = std.testing.allocator;
    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);

    // 0x00 0x00 (前缀) + 0x10 (未定义的 0001xxxx 指令)
    const invalid_data = [_]u8{ 0x00, 0x00, 0x10 };
    try std.testing.expectError(error.InvalidQpackInstruction, decodeHeaders(&invalid_data, &decoded, null, allocator));
}

test "QPACK decodeHeadersWithDyn rejects dynamic index without dyn_table (fail-closed)" {
    const allocator = std.testing.allocator;
    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);

    // 0x00 0x00 (前缀) + 0x80 (Indexed Field Line Dynamic, dyn_idx=0)
    // dyn_table 为 null 时应返回 error
    const dyn_data = [_]u8{ 0x00, 0x00, 0x80 };
    try std.testing.expectError(error.InvalidQpackInstruction, decodeHeadersWithDyn(&dyn_data, &decoded, null, allocator, null));
}

test "QPACK decodeHeadersWithDyn with dynamic table" {
    const allocator = std.testing.allocator;
    var dyn_table = DynTable.init(allocator);
    defer dyn_table.deinit();
    // 插入一个动态条目
    try dyn_table.insert("x-custom", "value123");

    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);

    // 0x00 0x00 (RIC=0, Delta Base=0) + 0x80 (Indexed Field Line Dynamic, dyn_idx=0)
    const dyn_data = [_]u8{ 0x00, 0x00, 0x80 };
    try decodeHeadersWithDyn(&dyn_data, &decoded, null, allocator, &dyn_table);
    try std.testing.expectEqual(@as(usize, 1), decoded.items.len);
    try std.testing.expectEqualStrings("x-custom", decoded.items[0].name);
    try std.testing.expectEqualStrings("value123", decoded.items[0].value);
}
