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
const swallowed = @import("../swallowed.zig");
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
            if (entry.name.len == name.len and std.ascii.eqlIgnoreCase(entry.name, name)) {
                if (name_match == null) name_match = i;
                if (std.mem.eql(u8, entry.value, value)) {
                    return .{ .exact = i, .name_only = i };
                }
            }
        }
    }
    return .{ .exact = null, .name_only = name_match };
}

/// 编码单个 HTTP/3 头部字段
pub fn encodeHeaderField(h: Header, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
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
        // 4 位前缀可表达 0..14；15 = 续接变量整数标记，必须走 0x5f + varint。
        if (n_idx < 15) {
            try out.append(allocator, @as(u8, @intCast(0x50 | n_idx)));
        } else {
            try out.append(allocator, 0x5f);
            try encodeVarInt(n_idx - 15, out, allocator);
        }
        // Value 字面量：长度前缀 + 载荷（encodeString 内部逐字段择优 Huffman）
        try encodeString(h.value, out, allocator);
    } else {
        // 3. 键值均为字面量：Literal Field Line without Name Reference (001Nxxxx)
        // 001 0 (N=0) -> 0x20
        try encodePrefixedString(h.name, out, allocator, 0x20, 3);
        try encodeString(h.value, out, allocator);
    }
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
        try encodeHeaderField(h, out, allocator);
    }
}

/// 编码 HTTP/3 响应头集合（直接前置编码 :status 伪头，避免临时 ArrayList 分配）
pub fn encodeResponseHeaders(
    status: u16,
    headers: []const Header,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    // 写入前缀：RIC=0 (1B), Sign & Delta Base=0 (1B)
    try out.append(allocator, 0x00);
    try out.append(allocator, 0x00);

    // 格式化状态码并编码 :status 伪头
    var status_buf: [8]u8 = undefined;
    const status_str = try std.fmt.bufPrint(&status_buf, "{d}", .{status});
    try encodeHeaderField(.{ .name = ":status", .value = status_str }, out, allocator);

    for (headers) |h| {
        try encodeHeaderField(h, out, allocator);
    }
}

/// 解码一组 HTTP/3 头部（静态表 only，向后兼容）
/// dyn_table 为 null 时，收到动态表索引（0x80~0xbf）视为协议错误
/// allocated_strings 必传：Huffman 字面量是解码期新分配的内存，只经此列表回传所有权；
/// 传 null 等于把这段内存丢掉（Header 里的切片指向它），因此不再提供该选项。
pub fn decodeHeaders(
    data: []const u8,
    out_headers: *std.ArrayListUnmanaged(Header),
    allocated_strings: *std.ArrayListUnmanaged([]const u8),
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
    allocated_strings: *std.ArrayListUnmanaged([]const u8),
    allocator: std.mem.Allocator,
    dyn_table: ?*DynTable,
) !void {
    if (data.len < 2) return error.IncompleteHeaderBlock;

    var offset: usize = 1;
    var encoded: u64 = data[0];
    if (encoded == 255) {
        const extra = decodeVarInt(data[offset..]) catch return error.InvalidQpackInstruction;
        encoded = std.math.add(u64, encoded, extra.val) catch return error.InvalidQpackInstruction;
        offset += extra.len;
    }
    const max_entries: u64 = if (dyn_table) |table| table.allowed_capacity / 32 else 0;
    var required: u64 = 0;
    if (encoded != 0) {
        const full_range = max_entries * 2;
        if (full_range == 0 or encoded > full_range) return error.InvalidQpackInstruction;
        const total = dyn_table.?.insert_count;
        const max_value = std.math.add(u64, total, max_entries) catch return error.InvalidQpackInstruction;
        const wrapped = (max_value / full_range) * full_range;
        required = std.math.add(u64, wrapped, encoded - 1) catch return error.InvalidQpackInstruction;
        if (required > max_value) {
            if (required <= full_range) return error.InvalidQpackInstruction;
            required -= full_range;
        }
        if (required == 0) return error.InvalidQpackInstruction;
    }
    if (offset >= data.len) return error.IncompleteHeaderBlock;
    const delta_byte = data[offset];
    offset += 1;
    var delta: u64 = delta_byte & 0x7f;
    if (delta == 127) {
        const extra = decodeVarInt(data[offset..]) catch return error.InvalidQpackInstruction;
        delta = std.math.add(u64, delta, extra.val) catch return error.InvalidQpackInstruction;
        offset += extra.len;
    }
    const base = if ((delta_byte & 0x80) != 0) blk: {
        if (required <= delta) return error.InvalidQpackInstruction;
        break :blk required - delta - 1;
    } else std.math.add(u64, required, delta) catch return error.InvalidQpackInstruction;
    if (dyn_table) |table| if (required > table.insert_count) return error.QpackBlocked;

    // 性能优化：为高频请求解析预分配初始容量，避免 1->2->4->8->16 逐级重新分配与内存拷贝
    if (out_headers.capacity == 0) {
        out_headers.ensureTotalCapacity(allocator, 16) catch {
            swallowed.note(.qpack_alloc);
        };
    }
    if (allocated_strings.capacity == 0) {
        allocated_strings.ensureTotalCapacity(allocator, 8) catch {
            swallowed.note(.qpack_alloc);
        };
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
                idx = std.math.add(usize, idx, extra_val) catch return error.IntegerOverflow;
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
                dyn_idx = std.math.add(usize, dyn_idx, extra_val) catch return error.IntegerOverflow;
            }
            const entry = lookupRelative(dyn_table.?, base, required, dyn_idx) orelse return error.InvalidQpackIndex;
            try out_headers.append(allocator, .{
                .name = entry.name,
                .value = entry.value,
            });
        } else if ((b & 0xd0) == 0x50) {
            // 3. Literal Field Line with Name Reference - Static (0101xxxx)
            offset += 1;
            var idx: usize = b & 0x0f;
            if (idx == 0x0f) {
                const var_res = try decodeVarInt(data[offset..]);
                idx = std.math.add(usize, idx, var_res.val) catch return error.IntegerOverflow;
                offset += var_res.len;
            }
            if (idx >= STATIC_TABLE.len) return error.InvalidStaticIndex;
            const str_res = try decodeString(data[offset..], allocated_strings, allocator);
            offset += str_res.read_len;

            try out_headers.append(allocator, .{
                .name = STATIC_TABLE[idx].name,
                .value = str_res.str,
            });
        } else if ((b & 0xd0) == 0x40) {
            // 4. Literal Field Line with Name Reference - Dynamic (0100xxxx)
            // RFC 9204 §4.5.4: 动态表名称引用
            if (dyn_table == null) return error.InvalidQpackInstruction; // fail-closed
            offset += 1;
            var dyn_idx: usize = b & 0x0f;
            if (dyn_idx == 0x0f) {
                const var_res = try decodeVarInt(data[offset..]);
                dyn_idx = std.math.add(usize, dyn_idx, var_res.val) catch return error.IntegerOverflow;
                offset += var_res.len;
            }
            const entry = lookupRelative(dyn_table.?, base, required, dyn_idx) orelse return error.InvalidQpackIndex;
            const str_res = try decodeString(data[offset..], allocated_strings, allocator);
            offset += str_res.read_len;

            try out_headers.append(allocator, .{
                .name = entry.name,
                .value = str_res.str,
            });
        } else if ((b & 0xe0) == 0x20) {
            // 5. Literal Field Line without Name Reference (001xxxxx)
            const name_res = try decodePrefixedString(data[offset..], allocated_strings, allocator, 3);
            offset += name_res.read_len;
            const val_res = try decodeString(data[offset..], allocated_strings, allocator);
            offset += val_res.read_len;

            try out_headers.append(allocator, .{
                .name = name_res.str,
                .value = val_res.str,
            });
        } else if ((b & 0xf0) == 0x10 or (b & 0xf0) == 0x00) {
            const table = dyn_table orelse return error.InvalidQpackInstruction;
            const indexed = (b & 0xf0) == 0x10;
            const mask: usize = if (indexed) 0x0f else 0x07;
            var index: usize = b & mask;
            offset += 1;
            if (index == mask) {
                const extra = decodeVarInt(data[offset..]) catch return error.InvalidQpackInstruction;
                index = std.math.add(usize, index, extra.val) catch return error.IntegerOverflow;
                offset += extra.len;
            }
            const absolute = std.math.add(u64, base, index) catch return error.InvalidQpackIndex;
            if (absolute >= required or absolute >= table.insert_count) return error.InvalidQpackIndex;
            const entry = table.lookup(@intCast(table.insert_count - absolute - 1)) orelse return error.InvalidQpackIndex;
            if (indexed) {
                try out_headers.append(allocator, .{ .name = entry.name, .value = entry.value });
            } else {
                const value = try decodeString(data[offset..], allocated_strings, allocator);
                offset += value.read_len;
                try out_headers.append(allocator, .{ .name = entry.name, .value = value.str });
            }
        } else {
            return error.InvalidQpackInstruction;
        }
    }
}

fn lookupRelative(table: *DynTable, base: u64, required: u64, relative: usize) ?qpack_dyn.DynEntry {
    if (relative >= base) return null;
    const absolute = base - @as(u64, @intCast(relative)) - 1;
    if (absolute >= required or absolute >= table.insert_count) return null;
    const distance = table.insert_count - absolute - 1;
    if (distance > std.math.maxInt(usize)) return null;
    return table.lookup(@intCast(distance));
}

fn encodeString(str: []const u8, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    return encodePrefixedString(str, out, allocator, 0, 7);
}

fn encodePrefixedString(str: []const u8, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, prefix: u8, bits: u3) !void {
    // RFC 9204 §4.5.1 的 H 位：逐字段择优，只在 Huffman 真正缩短时才压缩。
    // 收益来自小写字母与 0/1/2（5 位码）、常见符号（6~7 位）；而控制字符与多字节 UTF-8 是 20~30 位码，
    // Huffman 反而膨胀（例如 "a\nb" 原文 3 字节 -> 编码 6 字节），这类字段必须保持原文。
    // 长度前缀的字节数随长度单调不减，所以"载荷更短"必然推出"整体更短"，无需比较前缀开销。
    const huff_len = huffman.encodedLength(str);
    const use_huffman = huff_len < str.len;
    const wire_len: usize = if (use_huffman) huff_len else str.len;

    const max_len: usize = (@as(usize, 1) << bits) - 1;
    const huffman_bit: u8 = @as(u8, 1) << bits;
    const flags = prefix | (if (use_huffman) huffman_bit else @as(u8, 0));
    if (wire_len < max_len) {
        try out.append(allocator, flags | @as(u8, @intCast(wire_len)));
    } else {
        try out.append(allocator, flags | @as(u8, @intCast(max_len)));
        try encodeVarInt(wire_len - max_len, out, allocator);
    }
    if (use_huffman) {
        try huffman.encodeHuffman(str, out, allocator);
    } else {
        try out.appendSlice(allocator, str);
    }
}

const DecodeStringResult = struct {
    str: []const u8,
    read_len: usize,
};

fn decodeString(
    data: []const u8,
    allocated_strings: *std.ArrayListUnmanaged([]const u8),
    allocator: std.mem.Allocator,
) !DecodeStringResult {
    return decodePrefixedString(data, allocated_strings, allocator, 7);
}

fn decodePrefixedString(
    data: []const u8,
    allocated_strings: *std.ArrayListUnmanaged([]const u8),
    allocator: std.mem.Allocator,
    bits: u3,
) !DecodeStringResult {
    if (data.len == 0) return error.UnexpectedEof;
    var offset: usize = 0;
    const b = data[offset];
    offset += 1;
    const max_len: u8 = (@as(u8, 1) << bits) - 1;
    const is_huffman = (b & (@as(u8, 1) << bits)) != 0;
    var len: usize = b & max_len;
    if (len == max_len) {
        const var_res = try decodeVarInt(data[offset..]);
        len = std.math.add(usize, len, var_res.val) catch return error.IntegerOverflow;
        offset += var_res.len;
    }
    if (len > data.len - offset) return error.UnexpectedEof;
    const raw_bytes = data[offset .. offset + len];
    offset += len;

    if (is_huffman) {
        const decoded_str = try huffman.decodeHuffmanAlloc(raw_bytes, allocator);
        errdefer allocator.free(decoded_str);
        try allocated_strings.append(allocator, decoded_str);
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
        const part = @as(usize, b & 0x7f);
        if (shift >= @bitSizeOf(usize) or part > (@as(usize, std.math.maxInt(usize)) >> @intCast(shift))) return error.IntegerOverflow;
        val |= part << @intCast(shift);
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

/// Huffman 字面量的所有权由 decodeHeaders 经 allocated_strings 回传，测试里必须显式回收，
/// 否则 std.testing.allocator 会把泄漏判为用例失败（这正是该参数不再允许传 null 的原因）。
fn freeOwnedStrings(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged([]const u8)) void {
    for (list.items) |s| allocator.free(s);
    list.deinit(allocator);
}

test "qpack: QPACK static entry exact match" {
    const res = findStaticEntry(":method", "GET");
    try std.testing.expectEqual(@as(?usize, 17), res.exact);
}

test "qpack: QPACK encode and decode roundtrip" {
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
    var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer freeOwnedStrings(allocator, &owned);

    try decodeHeaders(buf.items, &decoded, &owned, allocator);
    try std.testing.expectEqual(headers.len, decoded.items.len);

    for (headers, 0..) |expected, i| {
        try std.testing.expectEqualStrings(expected.name, decoded.items[i].name);
        try std.testing.expectEqualStrings(expected.value, decoded.items[i].value);
    }
}

test "qpack: QPACK 发送侧逐字段择优 Huffman：H 位与净收益" {
    // 这条用例锚定"择优"的两个方向：ASCII 字面量确实压短并置 H=1；
    // 多字节 UTF-8 会膨胀，必须保持原文 H=0（否则对端解出来的字节和发送侧语义不一致、且白白多耗带宽）。
    const allocator = std.testing.allocator;

    // 1) name 15->11、value 18->13：整块从 38 字节（全原文）降到 29 字节
    {
        const headers = [_]Header{.{ .name = "x-custom-header", .value = "custom-value-12345" }};
        var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer wire.deinit(allocator);
        try encodeHeaders(&headers, &wire, allocator);

        try std.testing.expectEqual(@as(usize, 29), wire.items.len);
        try std.testing.expectEqual(@as(u8, 0x00), wire.items[0]); // Required Insert Count
        try std.testing.expectEqual(@as(u8, 0x00), wire.items[1]); // Delta Base
        try std.testing.expectEqual(@as(u8, 0x2f), wire.items[2]); // H=1, 名称长度前缀饱和
        try std.testing.expectEqual(@as(u8, 0x04), wire.items[3]); // 名称长度 7+4
        try std.testing.expectEqual(@as(u8, 0x8d), wire.items[15]); // H=1, 取值长度 13（3+1+11 之后）

        var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer decoded.deinit(allocator);
        var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
        defer freeOwnedStrings(allocator, &owned);
        try decodeHeaders(wire.items, &decoded, &owned, allocator);
        try std.testing.expectEqualStrings("x-custom-header", decoded.items[0].name);
        try std.testing.expectEqualStrings("custom-value-12345", decoded.items[0].value);
    }

    // 2) "你好" 的 UTF-8 是 6 字节，Huffman 要 17 字节 -> 保持原文
    {
        const headers = [_]Header{.{ .name = "x-title", .value = "你好" }};
        var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer wire.deinit(allocator);
        try encodeHeaders(&headers, &wire, allocator);

        try std.testing.expectEqual(@as(usize, 15), wire.items.len);
        try std.testing.expectEqual(@as(u8, 0x2d), wire.items[2]); // 名称仍走 Huffman（7->5）
        try std.testing.expectEqual(@as(u8, 0x06), wire.items[8]); // 取值 H=0，长度 6
        try std.testing.expectEqualStrings("你好", wire.items[9..]); // 原文字节逐字节可见

        var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer decoded.deinit(allocator);
        var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
        defer freeOwnedStrings(allocator, &owned);
        try decodeHeaders(wire.items, &decoded, &owned, allocator);
        try std.testing.expectEqualStrings("你好", decoded.items[0].value);
    }
}

test "qpack: QPACK static table all 99 entries full coverage" {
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

test "qpack: QPACK findStaticEntry critical entries and newly mapped prefixes" {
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

test "qpack: QPACK full 99-entry encode/decode roundtrip (wire format)" {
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
        var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
        defer freeOwnedStrings(allocator, &owned);
        try decodeHeaders(wire.items, &decoded, &owned, allocator);

        try std.testing.expectEqual(@as(usize, 1), decoded.items.len);
        try std.testing.expectEqualStrings(entry.name, decoded.items[0].name);
        try std.testing.expectEqualStrings(entry.value, decoded.items[0].value);
        // idx 断言：解码后必须回到原静态索引对应的条目
        try std.testing.expectEqual(idx, findStaticEntry(decoded.items[0].name, decoded.items[0].value).exact.?);
    }
}

test "qpack: QPACK 6-bit prefix boundary idx=62/63/64 wire bytes" {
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
        var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
        defer freeOwnedStrings(allocator, &owned);
        try decodeHeaders(wire.items, &decoded, &owned, allocator);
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
        var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
        defer freeOwnedStrings(allocator, &owned);
        try decodeHeaders(wire.items, &decoded, &owned, allocator);
        try std.testing.expectEqualStrings(STATIC_TABLE[64].name, decoded.items[0].name);
        try std.testing.expectEqualStrings(STATIC_TABLE[64].value, decoded.items[0].value);
    }
}

test "qpack: QPACK decodeHeaders rejects over-large static index (idx >= 99)" {
    const allocator = std.testing.allocator;
    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);
    var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer freeOwnedStrings(allocator, &owned);
    // Section Prefix (0x00 0x00) + 0xff + varint(1000) → idx = 63 + 1000 = 1063 越界
    const bad = [_]u8{ 0x00, 0x00, 0xff, 0x3e, 0xe8 };
    try std.testing.expectError(error.InvalidStaticIndex, decodeHeaders(&bad, &decoded, &owned, allocator));
}

test "qpack: QPACK decodeHeaders rejects invalid instruction fail-closed" {
    const allocator = std.testing.allocator;
    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);

    var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer freeOwnedStrings(allocator, &owned);
    // 0x00 0x00 (前缀) + 0x10 (未定义的 0001xxxx 指令)
    const invalid_data = [_]u8{ 0x00, 0x00, 0x10 };
    try std.testing.expectError(error.InvalidQpackInstruction, decodeHeaders(&invalid_data, &decoded, &owned, allocator));
}

test "qpack: QPACK decodeHeadersWithDyn rejects dynamic index without dyn_table (fail-closed)" {
    const allocator = std.testing.allocator;
    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);

    var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer freeOwnedStrings(allocator, &owned);
    // 0x00 0x00 (前缀) + 0x80 (Indexed Field Line Dynamic, dyn_idx=0)
    // dyn_table 为 null 时应返回 error
    const dyn_data = [_]u8{ 0x02, 0x00, 0x80 };
    try std.testing.expectError(error.InvalidQpackInstruction, decodeHeadersWithDyn(&dyn_data, &decoded, &owned, allocator, null));
}

test "qpack: QPACK decodeHeadersWithDyn with dynamic table" {
    const allocator = std.testing.allocator;
    var dyn_table = DynTable.init(allocator);
    defer dyn_table.deinit();
    // 插入一个动态条目
    try dyn_table.insert("x-custom", "value123");

    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);

    var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer freeOwnedStrings(allocator, &owned);
    // 0x02 0x00 (RIC=1, Delta Base=0) + 0x80 (Indexed Field Line Dynamic, dyn_idx=0)
    const dyn_data = [_]u8{ 0x02, 0x00, 0x80 };
    try decodeHeadersWithDyn(&dyn_data, &decoded, &owned, allocator, &dyn_table);
    try std.testing.expectEqual(@as(usize, 1), decoded.items.len);
    try std.testing.expectEqualStrings("x-custom", decoded.items[0].name);
    try std.testing.expectEqualStrings("value123", decoded.items[0].value);
}

test "QPACK encode/decode string length boundary: 126, 127, 128 bytes" {
    const allocator = std.testing.allocator;

    const lens = [_]usize{ 126, 127, 128 };
    for (lens) |len| {
        // 构造固定长度字符串
        var test_str: [130]u8 = undefined;
        for (0..len) |i| {
            test_str[i] = @as(u8, @intCast('a' + (i % 26)));
        }
        const val = test_str[0..len];

        // 构造带字面量值的 Header
        const hdrs = [_]Header{
            .{ .name = "x-test-boundary", .value = val },
        };
        var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer wire.deinit(allocator);

        try encodeHeaders(&hdrs, &wire, allocator);

        var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer decoded.deinit(allocator);
        var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
        defer freeOwnedStrings(allocator, &owned);

        try decodeHeaders(wire.items, &decoded, &owned, allocator);
        try std.testing.expectEqual(@as(usize, 1), decoded.items.len);
        try std.testing.expectEqualStrings("x-test-boundary", decoded.items[0].name);
        try std.testing.expectEqualStrings(val, decoded.items[0].value);
    }
}

test "QPACK encode/decode static name reference boundary: index 14, 15, 16" {
    const allocator = std.testing.allocator;

    // 静态表 14: set-cookie, 15: :method (CONNECT), 16: :method (DELETE)
    // 测试针对命中名称但值不匹配时的 4-bit prefix 边界
    const test_cases = [_]struct { name: []const u8, custom_val: []const u8 }{
        .{ .name = "set-cookie", .custom_val = "session=123" }, // 命中索引 14 (< 15)
        .{ .name = ":method", .custom_val = "CUSTOM_METHOD" }, // 命中索引 15 (>= 15 且首项为 15)
    };

    for (test_cases) |tc| {
        const hdrs = [_]Header{
            .{ .name = tc.name, .value = tc.custom_val },
        };
        var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer wire.deinit(allocator);

        try encodeHeaders(&hdrs, &wire, allocator);

        var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer decoded.deinit(allocator);
        var owned: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
        defer freeOwnedStrings(allocator, &owned);

        try decodeHeaders(wire.items, &decoded, &owned, allocator);
        try std.testing.expectEqual(@as(usize, 1), decoded.items.len);
        try std.testing.expectEqualStrings(tc.name, decoded.items[0].name);
        try std.testing.expectEqualStrings(tc.custom_val, decoded.items[0].value);
    }
}

test "QPACK decodeHeadersWithDyn RIC prefix: 127 vs 255" {
    const allocator = std.testing.allocator;

    // RIC=127 (0x7F) 不应被判为 varint 溢出；Delta Base=0 (0x00)；跟着 Static Indexed: :path=/ (0xc1)
    const data_127 = [_]u8{ 0x7f, 0x00, 0xc1 };
    var decoded1: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded1.deinit(allocator);
    var owned1: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer freeOwnedStrings(allocator, &owned1);

    try std.testing.expectError(error.InvalidQpackInstruction, decodeHeadersWithDyn(&data_127, &decoded1, &owned1, allocator, null));

    // RIC=255 (0xFF) 是 8-bit 溢出标志，后接 varint 0 (0x00)；Delta Base=0 (0x00)；跟着 :path=/ (0xc1)
    const data_255 = [_]u8{ 0xff, 0x00, 0x00, 0xc1 };
    var decoded2: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded2.deinit(allocator);
    var owned2: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer freeOwnedStrings(allocator, &owned2);

    try std.testing.expectError(error.InvalidQpackInstruction, decodeHeadersWithDyn(&data_255, &decoded2, &owned2, allocator, null));
}

test "qpack: QPACK continuation integer overflow is rejected" {
    try std.testing.expectError(error.IntegerOverflow, decodeVarInt(&.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f }));
}

test "qpack: QPACK literal name standard wire and following field" {
    const allocator = std.testing.allocator;
    var wire: std.ArrayListUnmanaged(u8) = .empty;
    defer wire.deinit(allocator);
    try wire.appendSlice(allocator, &.{ 0, 0, 0x27, 0x02 });
    try wire.appendSlice(allocator, "x-example");
    try wire.appendSlice(allocator, &.{ 0x7f, 0x81, 0x07 }); // 127 + 897 = 1024
    try wire.appendNTimes(allocator, 'v', 1024);
    try wire.append(allocator, 0xd1); // :method GET
    var decoded: std.ArrayListUnmanaged(Header) = .empty;
    defer decoded.deinit(allocator);
    var owned: std.ArrayListUnmanaged([]const u8) = .empty;
    defer freeOwnedStrings(allocator, &owned);
    try decodeHeaders(wire.items, &decoded, &owned, allocator);
    try std.testing.expectEqual(@as(usize, 2), decoded.items.len);
    try std.testing.expectEqualStrings("x-example", decoded.items[0].name);
    try std.testing.expectEqual(@as(usize, 1024), decoded.items[0].value.len);
    try std.testing.expectEqualStrings(":method", decoded.items[1].name);
    try std.testing.expectEqualStrings("GET", decoded.items[1].value);
}

test "qpack: QPACK literal name three bit length boundaries" {
    const allocator = std.testing.allocator;
    for ([_]usize{ 1, 6, 7, 8, 134, 135 }) |len| {
        var name: [135]u8 = undefined;
        @memset(name[0..len], '~'); // Huffman expands this character.
        var wire: std.ArrayListUnmanaged(u8) = .empty;
        defer wire.deinit(allocator);
        try encodeHeaders(&.{.{ .name = name[0..len], .value = "" }}, &wire, allocator);
        try std.testing.expectEqual((@as(u8, 0x20) | @as(u8, @intCast(@min(len, 7)))), wire.items[2]);
        if (len >= 7) {
            try std.testing.expectEqual(@as(u8, @intCast((len - 7) & 0x7f)) | (if (len >= 135) @as(u8, 0x80) else 0), wire.items[3]);
            if (len >= 135) try std.testing.expectEqual(@as(u8, 1), wire.items[4]);
        }
        var decoded: std.ArrayListUnmanaged(Header) = .empty;
        defer decoded.deinit(allocator);
        var owned: std.ArrayListUnmanaged([]const u8) = .empty;
        defer freeOwnedStrings(allocator, &owned);
        try decodeHeaders(wire.items, &decoded, &owned, allocator);
        try std.testing.expectEqualStrings(name[0..len], decoded.items[0].name);
    }
}

test "qpack: QPACK literal name Huffman standard bytes and truncation" {
    const allocator = std.testing.allocator;
    // RFC 7541 Huffman representation of www.example.com, embedded in QPACK.
    const wire = [_]u8{ 0, 0, 0x2f, 5, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff, 0, 0xd1 };
    var decoded: std.ArrayListUnmanaged(Header) = .empty;
    defer decoded.deinit(allocator);
    var owned: std.ArrayListUnmanaged([]const u8) = .empty;
    defer freeOwnedStrings(allocator, &owned);
    try decodeHeaders(&wire, &decoded, &owned, allocator);
    try std.testing.expectEqual(@as(usize, 2), decoded.items.len);
    try std.testing.expectEqualStrings("www.example.com", decoded.items[0].name);
    try std.testing.expectEqualStrings("GET", decoded.items[1].value);
    var truncated: std.ArrayListUnmanaged(Header) = .empty;
    defer truncated.deinit(allocator);
    var truncated_owned: std.ArrayListUnmanaged([]const u8) = .empty;
    defer freeOwnedStrings(allocator, &truncated_owned);
    try std.testing.expectError(error.UnexpectedEof, decodeHeaders(wire[0..8], &truncated, &truncated_owned, allocator));
}

test "qpack: QPACK RFC 9204 required count wrapping and base references" {
    const a = std.testing.allocator;
    var table = DynTable.initWithLimit(a, 100);
    defer table.deinit();
    table.max_capacity = 100;
    for (0..10) |_| try table.insert("a", "b");
    var headers: std.ArrayListUnmanaged(Header) = .empty;
    defer headers.deinit(a);
    var owned: std.ArrayListUnmanaged([]const u8) = .empty;
    defer freeOwnedStrings(a, &owned);
    // RFC 9204 section 4.5.1.1: 10 inserts and encoded count 4 imply RIC 9.
    // Delta Base 0 makes relative index 0 refer to absolute index 8.
    try decodeHeadersWithDyn(&.{ 4, 0, 0x80 }, &headers, &owned, a, &table);
    try std.testing.expectEqualStrings("a", headers.items[0].name);
    headers.clearRetainingCapacity();
    // Base 8, post-base index 0 also references absolute index 8.
    try decodeHeadersWithDyn(&.{ 4, 0x80, 0x10 }, &headers, &owned, a, &table);
    try std.testing.expectEqual(@as(usize, 1), headers.items.len);
    try std.testing.expectError(error.InvalidQpackIndex, decodeHeadersWithDyn(&.{ 0, 0, 0x80 }, &headers, &owned, a, &table));
    try std.testing.expectError(error.InvalidQpackInstruction, decodeHeadersWithDyn(&.{ 7, 0 }, &headers, &owned, a, &table));
    try std.testing.expectError(error.InvalidQpackInstruction, decodeHeadersWithDyn(&.{ 4, 0x89 }, &headers, &owned, a, &table));
    try std.testing.expectError(error.QpackBlocked, decodeHeadersWithDyn(&.{ 6, 0 }, &headers, &owned, a, &table));
}
