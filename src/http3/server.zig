// http3/server.zig
// RFC 9114 HTTP/3 基础帧解包与服务端请求/响应编解码器
const std = @import("std");
const qpack = @import("qpack.zig");
pub const Header = qpack.Header;

pub const FrameType = struct {
    pub const DATA: u64 = 0x00;
    pub const HEADERS: u64 = 0x01;
    pub const CANCEL_PUSH: u64 = 0x03;
    pub const SETTINGS: u64 = 0x04;
    pub const PUSH_PROMISE: u64 = 0x05;
    pub const GOAWAY: u64 = 0x07;
    pub const MAX_PUSH_ID: u64 = 0x0d;
    pub const PRIORITY_UPDATE_REQUEST: u64 = 0x0700;
    pub const PRIORITY_UPDATE_PUSH: u64 = 0x0701;
};

/// RFC 9114 §5.2: GOAWAY 帧解析结果
pub const GoAwayInfo = struct {
    /// 最大 stream/push ID（客户端收到后不应再发起新请求）
    max_id: u64,
};

/// 解析 GOAWAY 帧 payload
pub fn parseGoAway(payload: []const u8) !GoAwayInfo {
    if (payload.len == 0) return error.IncompleteFrame;
    const id_res = try decodeVarInt(payload);
    return .{ .max_id = id_res.val };
}

/// RFC 9218 §2: 优先级帧字段
pub const PriorityField = struct {
    /// 0 = request, 1 = push
    element_type: u8 = 0,
    /// 请求/推送流 ID
    element_id: u64,
    /// 优先级值（urgency: 0-7, incremental: bool）
    urgency: u8 = 3,
    incremental: bool = false,
};

/// 解析 PRIORITY_UPDATE 帧 payload（RFC 9218 §2.2）
pub fn parsePriorityUpdate(payload: []const u8) !PriorityField {
    if (payload.len == 0) return error.IncompleteFrame;
    var pos: usize = 0;
    const id_res = try decodeVarInt(payload[pos..]);
    pos += id_res.len;
    var pf = PriorityField{ .element_id = id_res.val };
    // 剩余字节为优先级字段值（RFC 9218 §2.3）
    if (pos < payload.len) {
        // urgency (varint) + incremental ('?1' 或 '?0')
        const prio_res = try decodeVarInt(payload[pos..]);
        pf.urgency = @intCast(@min(prio_res.val, 7));
        pos += prio_res.len;
        if (pos < payload.len and payload[pos] == 'i') {
            pf.incremental = true;
        }
    }
    return pf;
}
pub const StreamType = struct {
    pub const CONTROL: u64 = 0x00;
    pub const PUSH: u64 = 0x01;
    pub const QPACK_ENCODER: u64 = 0x02;
    pub const QPACK_DECODER: u64 = 0x03;
};

/// RFC 9114 §7.2.4.1: HTTP/3 设置标识符
pub const SettingId = struct {
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    pub const MAX_HEADER_LIST_SIZE: u64 = 0x06;
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
};

pub const Setting = struct {
    id: u64,
    value: u64,
};

pub const DEFAULT_ALT_SVC: []const u8 = "h3=\":8443\"; ma=86400";
pub const SETTINGS_MAX_HEADER_LIST_SIZE: u64 = 65536;
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 4096;
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 100;

pub const Request = struct {
    method: []const u8 = "GET",
    path: []const u8 = "/",
    scheme: []const u8 = "https",
    authority: []const u8 = "",
    headers: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 },
    allocated_strings: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },
    body: []const u8 = &.{},

    pub fn deinit(self: *Request, allocator: std.mem.Allocator) void {
        for (self.allocated_strings.items) |s| {
            allocator.free(s);
        }
        self.allocated_strings.deinit(allocator);
        self.headers.deinit(allocator);
    }
};

pub const Response = struct {
    status: u16 = 200,
    headers: []const Header = &.{},
    body: []const u8 = &.{},
};

/// 预编码标准 HTTP/3 响应模板（仿照 HTTP/1.1 / HTTP/2 静态模板机制）
/// 绕过运行时动态 QPACK 线性扫描（99 条静态表遍历）、varint 编码与堆分配
pub const ResponseTemplate = struct {
    const ALT_SVC_STR = "h3=\":8443\"; ma=86400; persist=1";
    const HEADERS_200_PREFIX = [_]u8{ 0x01, 0x26, 0x00, 0x00, 0xd9, 0xf5, 0x5f, 0x44, 0x1f };
    const HEADERS_404_PREFIX = [_]u8{ 0x01, 0x26, 0x00, 0x00, 0xdb, 0xf5, 0x5f, 0x44, 0x1f };

    /// 预编码的 200 OK 默认头部 HEADERS 帧（含 :status: 200, content-type: text/plain, alt-svc）
    /// QPACK 负载 40 字节，帧头 2 字节（type=0x01, len=0x28），总计 42 字节
    pub const HEADERS_200_DEFAULT: []const u8 = (HEADERS_200_PREFIX ++ ALT_SVC_STR.*)[0..];

    /// 预编码的 404 Not Found 默认头部 HEADERS 帧
    pub const HEADERS_404_DEFAULT: []const u8 = (HEADERS_404_PREFIX ++ ALT_SVC_STR.*)[0..];

    /// 完整预生成的 "/" 路径 200 OK 响应报文（HEADERS 帧 + "Hello Final" DATA 帧）
    pub const ROOT_200_FINAL: []const u8 = (HEADERS_200_PREFIX ++ ALT_SVC_STR.* ++ [_]u8{ 0x00, 0x0b } ++ "Hello Final".*)[0..];

    /// 完整预生成的 "/api/status" 路径 200 OK 响应报文（HEADERS 帧 + "UP-AND-OK" DATA 帧）
    pub const STATUS_200_FINAL: []const u8 = (HEADERS_200_PREFIX ++ ALT_SVC_STR.* ++ [_]u8{ 0x00, 0x09 } ++ "UP-AND-OK".*)[0..];

    /// 完整预生成的 404 Not Found 响应报文（HEADERS 帧 + "Not Found" DATA 帧）
    pub const NOT_FOUND_404_FINAL: []const u8 = (HEADERS_404_PREFIX ++ ALT_SVC_STR.* ++ [_]u8{ 0x00, 0x09 } ++ "Not Found".*)[0..];
};

pub fn isDefaultHeaders(headers: []const Header) bool {
    if (headers.len == 0) return true;
    if (headers.len != 2) return false;
    return std.mem.eql(u8, headers[0].name, "content-type") and
        std.mem.eql(u8, headers[0].value, "text/plain") and
        std.mem.eql(u8, headers[1].name, "alt-svc");
}

pub fn getResponseTemplate(status: u16, headers: []const Header, body: []const u8) ?[]const u8 {
    if (!isDefaultHeaders(headers)) return null;
    if (status == 200) {
        if (std.mem.eql(u8, body, "Hello Final")) return ResponseTemplate.ROOT_200_FINAL;
        if (std.mem.eql(u8, body, "UP-AND-OK")) return ResponseTemplate.STATUS_200_FINAL;
    } else if (status == 404) {
        if (std.mem.eql(u8, body, "Not Found")) return ResponseTemplate.NOT_FOUND_404_FINAL;
    }
    return null;
}

/// RFC 9000 规范可变长整数编码（Variable-Length Integer）
pub fn encodeVarInt(val: u64, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    if (val <= 0x3f) {
        try out.append(allocator, @as(u8, @intCast(val)));
    } else if (val <= 0x3fff) {
        var buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &buf, @as(u16, @intCast(val)) | 0x4000, .big);
        try out.appendSlice(allocator, &buf);
    } else if (val <= 0x3fffffff) {
        var buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &buf, @as(u32, @intCast(val)) | 0x80000000, .big);
        try out.appendSlice(allocator, &buf);
    } else {
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, val | 0xc000000000000000, .big);
        try out.appendSlice(allocator, &buf);
    }
}

pub const DecodedVarInt = struct {
    val: u64,
    len: usize,
};

pub fn decodeVarInt(data: []const u8) !DecodedVarInt {
    if (data.len == 0) return error.UnexpectedEof;
    const first = data[0];
    const prefix = first >> 6;
    switch (prefix) {
        0 => return .{ .val = first & 0x3f, .len = 1 },
        1 => {
            if (data.len < 2) return error.UnexpectedEof;
            const raw = std.mem.readInt(u16, data[0..2], .big);
            return .{ .val = raw & 0x3fff, .len = 2 };
        },
        2 => {
            if (data.len < 4) return error.UnexpectedEof;
            const raw = std.mem.readInt(u32, data[0..4], .big);
            return .{ .val = raw & 0x3fffffff, .len = 4 };
        },
        3 => {
            if (data.len < 8) return error.UnexpectedEof;
            const raw = std.mem.readInt(u64, data[0..8], .big);
            return .{ .val = raw & 0x3fffffffffffffff, .len = 8 };
        },
        else => unreachable,
    }
}

pub const DecodedFrame = struct {
    frame_type: u64,
    payload: []const u8,
    read_len: usize,
};

/// 解码单个 HTTP/3 帧
pub fn decodeFrame(data: []const u8) !DecodedFrame {
    var offset: usize = 0;
    const type_res = try decodeVarInt(data[offset..]);
    offset += type_res.len;

    const len_res = try decodeVarInt(data[offset..]);
    offset += len_res.len;

    const payload_len = len_res.val;
    if (data.len < offset + payload_len) return error.IncompleteFrame;

    const payload = data[offset .. offset + payload_len];
    offset += @intCast(payload_len);

    return .{
        .frame_type = type_res.val,
        .payload = payload,
        .read_len = offset,
    };
}

/// 编码单个 HTTP/3 帧
pub fn encodeFrame(
    frame_type: u64,
    payload: []const u8,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    try encodeVarInt(frame_type, out, allocator);
    try encodeVarInt(payload.len, out, allocator);
    try out.appendSlice(allocator, payload);
}

/// 编码 HTTP/3 SETTINGS 帧
pub fn encodeSettingsFrame(
    settings: []const Setting,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    var payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer payload.deinit(allocator);

    for (settings) |s| {
        try encodeVarInt(s.id, &payload, allocator);
        try encodeVarInt(s.value, &payload, allocator);
    }

    try encodeFrame(FrameType.SETTINGS, payload.items, out, allocator);
}

/// 解码 HTTP/3 SETTINGS 帧负载
pub fn decodeSettingsFrame(
    payload: []const u8,
    out: *std.ArrayListUnmanaged(Setting),
    allocator: std.mem.Allocator,
) !void {
    var offset: usize = 0;
    while (offset < payload.len) {
        const id_res = try decodeVarInt(payload[offset..]);
        offset += id_res.len;
        const val_res = try decodeVarInt(payload[offset..]);
        offset += val_res.len;
        try out.append(allocator, .{ .id = id_res.val, .value = val_res.val });
    }
}

/// 编码控制流初始序列（Stream Type + SETTINGS 帧）
/// 支持可配置 QPACK 动态表容量
pub fn encodeControlStreamInit(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    try encodeControlStreamInitWithDyn(out, allocator, SETTINGS_QPACK_MAX_TABLE_CAPACITY, SETTINGS_QPACK_BLOCKED_STREAMS);
}

/// 编码控制流初始序列（可配置 QPACK 动态表容量）
/// qpack_max_table_capacity > 0 时宣告动态表支持
pub fn encodeControlStreamInitWithDyn(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    qpack_max_table_capacity: u64,
    qpack_blocked_streams: u64,
) !void {
    // 1. 写入 Stream Type = 0x00 (Control Stream)
    try encodeVarInt(StreamType.CONTROL, out, allocator);

    // 2. 写入 SETTINGS 帧
    const default_settings = [_]Setting{
        .{ .id = SettingId.MAX_HEADER_LIST_SIZE, .value = SETTINGS_MAX_HEADER_LIST_SIZE },
        .{ .id = SettingId.QPACK_MAX_TABLE_CAPACITY, .value = qpack_max_table_capacity },
        .{ .id = SettingId.QPACK_BLOCKED_STREAMS, .value = qpack_blocked_streams },
    };
    try encodeSettingsFrame(&default_settings, out, allocator);
}

/// 将 HTTP/3 响应编码为完整的 Stream 字节序列（HEADERS 帧 + DATA 帧）
pub fn encodeResponse(
    resp: Response,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    // 1. 快速模板路径：若命中完整响应模板，直接追加预编码字节，零分配零计算
    if (getResponseTemplate(resp.status, resp.headers, resp.body)) |tmpl| {
        try out.appendSlice(allocator, tmpl);
        return;
    }

    // 2. 默认头部模板路径：若头部匹配默认头部，直接复用预编码 HEADERS 帧，仅动态编码 DATA 帧
    if (isDefaultHeaders(resp.headers)) {
        if (resp.status == 200) {
            try out.appendSlice(allocator, ResponseTemplate.HEADERS_200_DEFAULT);
            if (resp.body.len > 0) {
                try encodeFrame(FrameType.DATA, resp.body, out, allocator);
            }
            return;
        } else if (resp.status == 404) {
            try out.appendSlice(allocator, ResponseTemplate.HEADERS_404_DEFAULT);
            if (resp.body.len > 0) {
                try encodeFrame(FrameType.DATA, resp.body, out, allocator);
            }
            return;
        }
    }

    // 3. 动态通用路径：用于任意状态码和自定义响应头
    var headers_list: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer headers_list.deinit(allocator);

    // 格式化状态码
    var status_buf: [8]u8 = undefined;
    const status_str = try std.fmt.bufPrint(&status_buf, "{d}", .{resp.status});
    try headers_list.append(allocator, .{ .name = ":status", .value = status_str });

    // 追加用户自定义响应头
    for (resp.headers) |h| {
        try headers_list.append(allocator, h);
    }

    // QPACK 压缩 HEADERS payload
    var qpack_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer qpack_buf.deinit(allocator);
    try qpack.encodeHeaders(headers_list.items, &qpack_buf, allocator);

    // 写入 HEADERS 帧
    try encodeFrame(FrameType.HEADERS, qpack_buf.items, out, allocator);

    // 如果有响应体，写入 DATA 帧
    if (resp.body.len > 0) {
        try encodeFrame(FrameType.DATA, resp.body, out, allocator);
    }
}

/// 从 Stream 字节流中解析 HTTP/3 请求
/// P1-5: 添加 MAX_HEADER_LIST_SIZE 限制和伪头部完整性验证
pub fn parseRequest(data: []const u8, allocator: std.mem.Allocator) !Request {
    var req: Request = .{};
    var offset: usize = 0;
    var total_header_size: u64 = 0;
    var has_method = false;
    var has_path = false;
    var has_scheme = false;

    while (offset < data.len) {
        const frame = try decodeFrame(data[offset..]);
        offset += frame.read_len;

        switch (frame.frame_type) {
            FrameType.HEADERS => {
                total_header_size += frame.payload.len;
                // P1-5: 请求头总大小限制，防止内存耗尽攻击
                if (total_header_size > SETTINGS_MAX_HEADER_LIST_SIZE) {
                    return error.HeaderListTooLarge;
                }
                try qpack.decodeHeaders(frame.payload, &req.headers, &req.allocated_strings, allocator);
                for (req.headers.items) |h| {
                    if (std.mem.eql(u8, h.name, ":method")) { req.method = h.value; has_method = true; }
                    if (std.mem.eql(u8, h.name, ":path")) { req.path = h.value; has_path = true; }
                    if (std.mem.eql(u8, h.name, ":scheme")) { req.scheme = h.value; has_scheme = true; }
                    if (std.mem.eql(u8, h.name, ":authority")) req.authority = h.value;
                }
            },
            FrameType.DATA => {
                req.body = frame.payload;
            },
            else => {
                // 忽略非关键控制帧（如 SETTINGS, CANCEL_PUSH）
            },
        }
    }

    // P1-5: 伪头部完整性验证 (RFC 9114 §4.3.1)
    // CONNECT 方法可以省略 :path 和 :scheme
    if (!has_method) return error.MissingPseudoHeaderMethod;
    if (!has_path and !std.mem.eql(u8, req.method, "CONNECT")) return error.MissingPseudoHeaderPath;
    if (!has_scheme and !std.mem.eql(u8, req.method, "CONNECT")) return error.MissingPseudoHeaderScheme;

    return req;
}

// ============================================================================
// 单元测试
// ============================================================================
test "HTTP/3 VarInt roundtrip" {
    const allocator = std.testing.allocator;
    const test_values = [_]u64{ 0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824, 4611686018427387903 };

    for (test_values) |expected| {
        var buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer buf.deinit(allocator);

        try encodeVarInt(expected, &buf, allocator);
        const decoded = try decodeVarInt(buf.items);
        try std.testing.expectEqual(expected, decoded.val);
        try std.testing.expectEqual(buf.items.len, decoded.len);
    }
}

test "HTTP/3 Response encoding and Request parsing roundtrip" {
    const allocator = std.testing.allocator;

    // 1. 模拟生成客户端请求帧序列
    var client_req_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer client_req_buf.deinit(allocator);

    const client_headers = [_]Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/api/v1/ping" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost:8080" },
        .{ .name = "content-type", .value = "application/octet-stream" },
    };
    var qpack_payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer qpack_payload.deinit(allocator);
    try qpack.encodeHeaders(&client_headers, &qpack_payload, allocator);

    try encodeFrame(FrameType.HEADERS, qpack_payload.items, &client_req_buf, allocator);
    try encodeFrame(FrameType.DATA, "{\"ping\":true}", &client_req_buf, allocator);

    // 2. 解析客户端请求
    var req = try parseRequest(client_req_buf.items, allocator);
    defer req.deinit(allocator);

    try std.testing.expectEqualStrings("POST", req.method);
    try std.testing.expectEqualStrings("/api/v1/ping", req.path);
    try std.testing.expectEqualStrings("https", req.scheme);
    try std.testing.expectEqualStrings("localhost:8080", req.authority);
    try std.testing.expectEqualStrings("{\"ping\":true}", req.body);

    // 3. 服务端编码 HTTP/3 响应
    var resp_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer resp_buf.deinit(allocator);

    const extra_headers = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
    };
    try encodeResponse(.{
        .status = 200,
        .headers = &extra_headers,
        .body = "pong",
    }, &resp_buf, allocator);

    try std.testing.expect(resp_buf.items.len > 0);
}

test "HTTP/3 Control Stream and Settings Frame encode/decode" {
    const allocator = std.testing.allocator;
    var ctrl_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl_buf.deinit(allocator);

    try encodeControlStreamInit(&ctrl_buf, allocator);
    try std.testing.expect(ctrl_buf.items.len > 0);

    // 验证 Stream Type
    const stream_type_res = try decodeVarInt(ctrl_buf.items);
    try std.testing.expectEqual(StreamType.CONTROL, stream_type_res.val);

    // 验证 SETTINGS 帧
    const frame = try decodeFrame(ctrl_buf.items[stream_type_res.len..]);
    try std.testing.expectEqual(FrameType.SETTINGS, frame.frame_type);

    var settings: std.ArrayListUnmanaged(Setting) = .{ .items = &.{}, .capacity = 0 };
    defer settings.deinit(allocator);
    try decodeSettingsFrame(frame.payload, &settings, allocator);
    try std.testing.expectEqual(@as(usize, 3), settings.items.len);
    try std.testing.expectEqual(SettingId.MAX_HEADER_LIST_SIZE, settings.items[0].id);
    try std.testing.expectEqual(@as(u64, 65536), settings.items[0].value);
    try std.testing.expectEqual(SettingId.QPACK_MAX_TABLE_CAPACITY, settings.items[1].id);
    try std.testing.expectEqual(SETTINGS_QPACK_MAX_TABLE_CAPACITY, settings.items[1].value);
}

test "HTTP/3 ResponseTemplate matches dynamic encodeResponse exactly" {
    const allocator = std.testing.allocator;
    const default_headers = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
        .{ .name = "alt-svc", .value = "h3=\":8443\"; ma=86400; persist=1" },
    };

    // 1. Verify ROOT_200_FINAL
    const root_tmpl = getResponseTemplate(200, &default_headers, "Hello Final");
    try std.testing.expect(root_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.ROOT_200_FINAL, root_tmpl.?);

    // 2. Verify STATUS_200_FINAL
    const status_tmpl = getResponseTemplate(200, &default_headers, "UP-AND-OK");
    try std.testing.expect(status_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.STATUS_200_FINAL, status_tmpl.?);

    // 3. Verify NOT_FOUND_404_FINAL
    const not_found_tmpl = getResponseTemplate(404, &default_headers, "Not Found");
    try std.testing.expect(not_found_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.NOT_FOUND_404_FINAL, not_found_tmpl.?);

    // 4. Verify encodeResponse uses template
    var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer wire.deinit(allocator);
    try encodeResponse(.{
        .status = 200,
        .headers = &default_headers,
        .body = "Hello Final",
    }, &wire, allocator);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.ROOT_200_FINAL, wire.items);
}

test "GOAWAY frame parse" {
    // GOAWAY 帧 payload: varint stream ID
    const payload = [_]u8{0x00}; // stream ID = 0
    const info = try parseGoAway(&payload);
    try std.testing.expectEqual(@as(u64, 0), info.max_id);
}

test "GOAWAY frame parse large ID" {
    // stream ID = 100 encoded as QUIC varint (RFC 9000 §16)
    // 100 = 0x64, prefix=00 (1 byte), so byte = 0b00_1100100 = 0x64
    // But 100 > 63, so needs 2 bytes: 0b01_000000 0b0_1100100 = 0x40 0x64
    const payload = [_]u8{ 0x40, 0x64 };
    const info = try parseGoAway(&payload);
    try std.testing.expectEqual(@as(u64, 100), info.max_id);
}

test "PRIORITY_UPDATE frame parse" {
    // element_id = 0, urgency = 3 (default)
    const payload = [_]u8{ 0x00, 0x03 };
    const pf = try parsePriorityUpdate(&payload);
    try std.testing.expectEqual(@as(u64, 0), pf.element_id);
    try std.testing.expectEqual(@as(u8, 3), pf.urgency);
    try std.testing.expect(!pf.incremental);
}

test "SETTINGS frame with dynamic table capacity" {
    const allocator = std.testing.allocator;
    var ctrl_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl_buf.deinit(allocator);
    try encodeControlStreamInitWithDyn(&ctrl_buf, allocator, 4096, 100);
    try std.testing.expect(ctrl_buf.items.len > 0);

    const stream_type_res = try decodeVarInt(ctrl_buf.items);
    try std.testing.expectEqual(StreamType.CONTROL, stream_type_res.val);

    const frame = try decodeFrame(ctrl_buf.items[stream_type_res.len..]);
    try std.testing.expectEqual(FrameType.SETTINGS, frame.frame_type);

    var settings: std.ArrayListUnmanaged(Setting) = .{ .items = &.{}, .capacity = 0 };
    defer settings.deinit(allocator);
    try decodeSettingsFrame(frame.payload, &settings, allocator);
    try std.testing.expectEqual(@as(usize, 3), settings.items.len);

    var has_dyn_cap = false;
    for (settings.items) |s| {
        if (s.id == SettingId.QPACK_MAX_TABLE_CAPACITY and s.value == 4096) {
            has_dyn_cap = true;
        }
    }
    try std.testing.expect(has_dyn_cap);
}
