//! HTTP/3 客户端实现。
// HTTP/3 客户端实现
//
// 职责：
//   - 构造 HTTP/3 请求帧序列（HEADERS + DATA）
//   - 解析 HTTP/3 响应帧序列
//   - 管理客户端控制流与 QPACK 流初始化
//   - 复用 server.zig 的帧编解码与 QPACK 引擎，不重复实现协议逻辑

const std = @import("std");
const server = @import("server.zig");
const qpack = @import("qpack.zig");
pub const Header = qpack.Header;

/// HTTP/3 客户端请求描述
pub const ClientRequest = struct {
    method: []const u8 = "GET",
    path: []const u8 = "/",
    scheme: []const u8 = "https",
    authority: []const u8 = "",
    /// RFC 9220 扩展 CONNECT 的 `:protocol` 值；空串表示普通请求。
    protocol: []const u8 = "",
    headers: []const Header = &.{},
    body: []const u8 = &.{},
};

/// HTTP/3 客户端响应解析结果
pub const ClientResponse = struct {
    status: u16 = 0,
    headers: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 },
    trailers: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 },
    allocated_strings: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },
    body: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    /// GOAWAY 帧信息（若收到）
    goaway: ?server.GoAwayInfo = null,
    /// 优先级更新（若收到）
    priority: ?server.PriorityField = null,

    pub fn deinit(self: *ClientResponse, allocator: std.mem.Allocator) void {
        for (self.allocated_strings.items) |s| {
            allocator.free(s);
        }
        self.allocated_strings.deinit(allocator);
        self.headers.deinit(allocator);
        self.trailers.deinit(allocator);
        self.body.deinit(allocator);
    }
};

/// HTTP/3 客户端控制块
pub const HttpClient3 = struct {
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) HttpClient3 {
        return .{ .allocator = allocator };
    }

    /// 编码 HTTP/3 请求为完整 Stream 字节序列（HEADERS 帧 + DATA 帧）
    pub fn encodeRequest(self: *HttpClient3, req: ClientRequest, out: *std.ArrayListUnmanaged(u8)) !void {
        // 1. 构造请求头列表（伪头部 + 自定义头部）
        var headers_list: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer headers_list.deinit(self.allocator);

        try headers_list.append(self.allocator, .{ .name = ":method", .value = req.method });
        if (req.protocol.len > 0) {
            try headers_list.append(self.allocator, .{ .name = ":protocol", .value = req.protocol });
        }
        try headers_list.append(self.allocator, .{ .name = ":path", .value = req.path });
        try headers_list.append(self.allocator, .{ .name = ":scheme", .value = req.scheme });
        if (req.authority.len > 0) {
            try headers_list.append(self.allocator, .{ .name = ":authority", .value = req.authority });
        }
        for (req.headers) |h| {
            try headers_list.append(self.allocator, h);
        }

        // 2. QPACK 压缩头部
        var qpack_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer qpack_buf.deinit(self.allocator);
        try qpack.encodeHeaders(headers_list.items, &qpack_buf, self.allocator);

        // 3. 写入 HEADERS 帧
        try server.encodeFrame(server.FrameType.HEADERS, qpack_buf.items, out, self.allocator);

        // 4. 如果有请求体，写入 DATA 帧
        if (req.body.len > 0) {
            try server.encodeFrame(server.FrameType.DATA, req.body, out, self.allocator);
        }
    }

    /// 编码客户端控制流初始化序列（Stream Type + SETTINGS 帧）
    pub fn encodeControlStreamInit(self: *HttpClient3, out: *std.ArrayListUnmanaged(u8)) !void {
        try server.encodeControlStreamInit(out, self.allocator);
    }

    /// 编码 QPACK Encoder/Decoder 流初始化
    /// QPACK Encoder 流类型 = 0x02, QPACK Decoder 流类型 = 0x03
    pub fn encodeQpackStreamInit(self: *HttpClient3, stream_type: u64, out: *std.ArrayListUnmanaged(u8)) !void {
        try server.encodeVarInt(stream_type, out, self.allocator);
    }

    /// 解析 HTTP/3 响应帧序列
    pub fn decodeResponse(self: *HttpClient3, data: []const u8) !ClientResponse {
        var resp: ClientResponse = .{};
        errdefer resp.deinit(self.allocator);

        var headers_seen = false;
        var trailers_seen = false;
        var offset: usize = 0;
        while (offset < data.len) {
            const frame = try server.decodeFrame(data[offset..]);
            offset += frame.read_len;

            switch (frame.frame_type) {
                server.FrameType.HEADERS => {
                    if (trailers_seen) return error.TooManyHeadersFrames;
                    const dst = if (headers_seen) &resp.trailers else &resp.headers;
                    try qpack.decodeHeaders(
                        frame.payload,
                        dst,
                        &resp.allocated_strings,
                        self.allocator,
                    );
                    if (headers_seen) {
                        trailers_seen = true;
                    } else {
                        for (resp.headers.items) |h| {
                            if (std.mem.eql(u8, h.name, ":status")) {
                                resp.status = std.fmt.parseInt(u16, h.value, 10) catch 0;
                            }
                        }
                        headers_seen = true;
                    }
                },
                server.FrameType.DATA => {
                    try resp.body.appendSlice(self.allocator, frame.payload);
                },
                server.FrameType.GOAWAY => {
                    resp.goaway = server.parseGoAway(frame.payload) catch null;
                },
                server.FrameType.PRIORITY_UPDATE_REQUEST, server.FrameType.PRIORITY_UPDATE_PUSH => {
                    resp.priority = server.parsePriorityUpdate(frame.payload) catch null;
                },
                else => {
                    // 忽略非关键控制帧
                },
            }
        }

        return resp;
    }
};

// ============================================================================
// 单元测试
// ============================================================================
test "client: HttpClient3 request encode and response decode roundtrip" {
    const allocator = std.testing.allocator;

    var client = HttpClient3.init(allocator);

    // 1. 编码请求
    var req_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer req_buf.deinit(allocator);

    try client.encodeRequest(.{
        .method = "GET",
        .path = "/api/status",
        .scheme = "https",
        .authority = "localhost:8443",
    }, &req_buf);
    try std.testing.expect(req_buf.items.len > 0);

    // 2. 服务端解析请求
    var req = try server.parseRequest(req_buf.items, allocator);
    defer req.deinit(allocator);
    try std.testing.expectEqualStrings("GET", req.method);
    try std.testing.expectEqualStrings("/api/status", req.path);

    // 3. 服务端编码响应（使用模板快路径）
    var resp_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer resp_buf.deinit(allocator);

    const default_headers = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
        .{ .name = "alt-svc", .value = "h3=\":8443\"; ma=86400; persist=1" },
    };
    try server.encodeResponse(.{
        .status = 200,
        .headers = &default_headers,
        .body = "OK",
    }, &resp_buf, allocator);

    // 4. 客户端解析响应
    var resp = try client.decodeResponse(resp_buf.items);
    defer resp.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
}

test "client: HttpClient3 encodes RFC 9220 extended CONNECT with :protocol" {
    const allocator = std.testing.allocator;
    var client = HttpClient3.init(allocator);
    var req_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer req_buf.deinit(allocator);
    const extra = [_]Header{
        .{ .name = "sec-websocket-version", .value = "13" },
        .{ .name = "sec-websocket-protocol", .value = "chat" },
    };
    try client.encodeRequest(.{
        .method = "CONNECT",
        .protocol = "websocket",
        .path = "/chat?room=1",
        .scheme = "https",
        .authority = "echo.test",
        .headers = &extra,
    }, &req_buf);
    var req = try server.parseRequest(req_buf.items, allocator);
    defer req.deinit(allocator);
    try std.testing.expectEqualStrings("CONNECT", req.method);
    try std.testing.expectEqualStrings("websocket", req.protocol);
    try std.testing.expectEqualStrings("/chat?room=1", req.path);
    try std.testing.expectEqualStrings("echo.test", req.authority);
}

test "client: HttpClient3 control stream and QPACK stream init" {
    const allocator = std.testing.allocator;
    var client = HttpClient3.init(allocator);

    // 控制流初始化
    var ctrl_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl_buf.deinit(allocator);
    try client.encodeControlStreamInit(&ctrl_buf);
    try std.testing.expect(ctrl_buf.items.len > 0);

    // QPACK Encoder 流
    var enc_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer enc_buf.deinit(allocator);
    try client.encodeQpackStreamInit(server.StreamType.QPACK_ENCODER, &enc_buf);
    try std.testing.expectEqual(@as(usize, 1), enc_buf.items.len);
    try std.testing.expectEqual(@as(u8, 0x02), enc_buf.items[0]);

    // QPACK Decoder 流
    var dec_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer dec_buf.deinit(allocator);
    try client.encodeQpackStreamInit(server.StreamType.QPACK_DECODER, &dec_buf);
    try std.testing.expectEqual(@as(usize, 1), dec_buf.items.len);
    try std.testing.expectEqual(@as(u8, 0x03), dec_buf.items[0]);
}

test "client: HttpClient3 decodeResponse with DATA and trailers" {
    const allocator = std.testing.allocator;
    var client = HttpClient3.init(allocator);

    var resp_wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer resp_wire.deinit(allocator);

    // 1. 初始 HEADERS 帧，:status: 200
    var hdrs: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer hdrs.deinit(allocator);
    try hdrs.append(allocator, .{ .name = ":status", .value = "200" });
    try hdrs.append(allocator, .{ .name = "content-type", .value = "application/grpc" });
    var h_blk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer h_blk.deinit(allocator);
    try qpack.encodeHeaders(hdrs.items, &h_blk, allocator);
    try server.encodeFrame(server.FrameType.HEADERS, h_blk.items, &resp_wire, allocator);

    // 2. DATA 帧
    try server.encodeFrame(server.FrameType.DATA, "grpc-payload-bytes", &resp_wire, allocator);

    // 3. Trailers HEADERS 帧
    var tlrs: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer tlrs.deinit(allocator);
    try tlrs.append(allocator, .{ .name = "grpc-status", .value = "0" });
    var t_blk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer t_blk.deinit(allocator);
    try qpack.encodeHeaders(tlrs.items, &t_blk, allocator);
    try server.encodeFrame(server.FrameType.HEADERS, t_blk.items, &resp_wire, allocator);

    var resp = try client.decodeResponse(resp_wire.items);
    defer resp.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("grpc-payload-bytes", resp.body.items);
    try std.testing.expectEqual(@as(usize, 2), resp.headers.items.len);
    try std.testing.expectEqual(@as(usize, 1), resp.trailers.items.len);
    try std.testing.expectEqualStrings("grpc-status", resp.trailers.items[0].name);
    try std.testing.expectEqualStrings("0", resp.trailers.items[0].value);
}
