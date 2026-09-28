// http3/qpack.zig
// RFC 9204 QPACK 头部压缩与解压缩实现（精简高效版）
// 支持：
//   - RFC 9204 附录 A 静态字典查找与索引还原
//   - 静态表引用（Indexed Field Line - Static）
//   - 带静态名称引用的字面编码（Literal Field Line with Name Reference）
//   - 纯字面键值编码（Literal Field Line without Name Reference）
//   - 零动态表依赖的确定性快速编解码
const std = @import("std");

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const StaticEntry = struct {
    name: []const u8,
    value: []const u8,
};

/// RFC 9204 附录 A 静态表定义（部分高频静态条目）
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
    .{ .name = "access-control-allow-headers", .value = "cache-control, content-type" }, // 33
    .{ .name = "access-control-allow-headers", .value = "content-type" }, // 34
    .{ .name = "access-control-allow-origin", .value = "*" }, // 35
    .{ .name = "content-type", .value = "application/octet-stream" }, // 36
    .{ .name = "content-type", .value = "text/plain" }, // 37
    .{ .name = "content-type", .value = "text/html; charset=utf-8" }, // 38
};

/// 查询静态表：精确匹配 name 和 value 返回 exact_idx，或者仅匹配 name 返回 name_idx
pub fn findStaticEntry(name: []const u8, value: []const u8) struct { exact: ?usize, name_only: ?usize } {
    var name_match: ?usize = null;
    for (STATIC_TABLE, 0..) |entry, i| {
        if (std.ascii.eqlIgnoreCase(entry.name, name)) {
            if (name_match == null) name_match = i;
            if (std.mem.eql(u8, entry.value, value)) {
                return .{ .exact = i, .name_only = i };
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
            if (idx < 64) {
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

/// 解码一组 HTTP/3 头部
pub fn decodeHeaders(data: []const u8, out_headers: *std.ArrayListUnmanaged(Header), allocator: std.mem.Allocator) !void {
    if (data.len < 2) return error.IncompleteHeaderBlock;

    // 跳过前缀：2 字节（RIC 和 Delta Base）
    var offset: usize = 2;

    while (offset < data.len) {
        const b = data[offset];
        if ((b & 0xc0) == 0xc0) {
            // 1. Indexed Field Line - Static (11xxxxxx)
            offset += 1;
            const idx: usize = b & 0x3f;
            if (idx >= STATIC_TABLE.len) return error.InvalidStaticIndex;
            try out_headers.append(allocator, .{
                .name = STATIC_TABLE[idx].name,
                .value = STATIC_TABLE[idx].value,
            });
        } else if ((b & 0xf0) == 0x50) {
            // 2. Literal Field Line with Name Reference - Static (0101xxxx)
            offset += 1;
            var idx: usize = b & 0x0f;
            if (idx == 0x0f) {
                const var_res = try decodeVarInt(data[offset..]);
                idx += var_res.val;
                offset += var_res.len;
            }
            if (idx >= STATIC_TABLE.len) return error.InvalidStaticIndex;
            const str_res = try decodeString(data[offset..]);
            offset += str_res.read_len;

            try out_headers.append(allocator, .{
                .name = STATIC_TABLE[idx].name,
                .value = str_res.str,
            });
        } else if ((b & 0xe0) == 0x20) {
            // 3. Literal Field Line without Name Reference (001xxxxx)
            offset += 1;
            const name_res = try decodeString(data[offset..]);
            offset += name_res.read_len;
            const val_res = try decodeString(data[offset..]);
            offset += val_res.read_len;

            try out_headers.append(allocator, .{
                .name = name_res.str,
                .value = val_res.str,
            });
        } else {
            // 跳过未知指令
            offset += 1;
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

fn decodeString(data: []const u8) !DecodeStringResult {
    if (data.len == 0) return error.UnexpectedEof;
    var offset: usize = 0;
    const b = data[offset];
    offset += 1;
    var len: usize = b & 0x7f;
    if (len == 0x7f) {
        const var_res = try decodeVarInt(data[offset..]);
        len += var_res.val;
        offset += var_res.len;
    }
    if (data.len < offset + len) return error.UnexpectedEof;
    const str = data[offset .. offset + len];
    offset += len;
    return .{ .str = str, .read_len = offset };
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
        .{ .name = "x-custom-header", .value = "custom-value-12345" },
    };

    var buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer buf.deinit(allocator);

    try encodeHeaders(&headers, &buf, allocator);
    try std.testing.expect(buf.items.len > 0);

    var decoded: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer decoded.deinit(allocator);

    try decodeHeaders(buf.items, &decoded, allocator);
    try std.testing.expectEqual(headers.len, decoded.items.len);

    for (headers, 0..) |expected, i| {
        try std.testing.expectEqualStrings(expected.name, decoded.items[i].name);
        try std.testing.expectEqualStrings(expected.value, decoded.items[i].value);
    }
}
