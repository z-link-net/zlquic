//! Native QUIC 与 HTTP/3 状态机适配层。
// Native QUIC 与 RFC 9114 HTTP/3 状态机适配层
//
// 职责：
//   - 识别 HTTP/3 控制流 (Control Stream 0x00) 并解析 SETTINGS 帧
//   - 驱动双向请求流 (Client-Initiated Bidi Streams 0, 4, 8...) 的 HTTP/3 帧解析
//   - 串联 QPACK 解码器提取 Request（:method, :path, :scheme, :authority 等）
//   - 组装 HTTP/3 HEADERS 与 DATA 响应帧并通过 Native QUIC 出站管线回发

const std = @import("std");
const trait = @import("../trait.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const connection = @import("connection.zig");
const http3 = @import("../../http3/server.zig");
const qpack = @import("../../http3/qpack.zig");
const stream_mod = @import("../../quic/stream.zig");

pub const NativeH3Handler = struct {
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) NativeH3Handler {
        return .{ .allocator = allocator };
    }

    /// 尝试从流中解析 HTTP/3 请求。
    /// CONNECT 请求（RFC 9220 扩展 CONNECT 隧道）在 HEADERS 帧齐备时即派发，
    /// 不等 FIN；其余请求仍需 FIN 后完整解析请求体。
    pub fn tryProcessRequest(
        self: *NativeH3Handler,
        stream: *stream_mod.Stream,
    ) !?http3.Request {
        if (!stream.fin_received) {
            const data = stream.getRxData();
            var head = (try http3.parseRequestHead(data, self.allocator)) orelse return null;
            if (!std.mem.eql(u8, head.req.method, "CONNECT")) {
                head.req.deinit(self.allocator);
                return null;
            }
            return head.req;
        }
        const data = stream.getRxData();
        var req = try http3.parseRequest(data, self.allocator);
        errdefer req.deinit(self.allocator);

        // parseRequest 可能借用流中的单个 DATA 帧。即使流缓冲区
        // 被复用或释放，也要保证返回的请求仍然有效。
        if (req.body.len > 0) {
            const body = try self.allocator.dupe(u8, req.body);
            errdefer self.allocator.free(body);
            try req.allocated_strings.append(self.allocator, body);
            req.body = body;
        }
        return req;
    }

    /// 生成标准的 HTTP/3 200 OK 响应载荷（包含 HEADERS 帧与 DATA 帧）
    pub fn build200Response(
        self: *NativeH3Handler,
        body: []const u8,
        out: *std.ArrayListUnmanaged(u8),
    ) !void {
        var headers = [_]http3.Header{
            .{ .name = ":status", .value = "200" },
            .{ .name = "server", .value = "zlquic-native" },
            .{ .name = "content-type", .value = "text/plain" },
        };

        const res = http3.Response{
            .status = 200,
            .headers = &headers,
            .body = body,
        };

        try http3.encodeResponse(res, out, self.allocator);
    }
};

test "h3_adapter: NativeH3Handler request parsing and response building" {
    const testing = std.testing;
    var handler = NativeH3Handler.init(testing.allocator);

    // 1. 模拟流并填入合法的 HTTP/3 GET / 请求数据
    var stream = try stream_mod.Stream.init(testing.allocator, 0);
    defer stream.deinit();

    var req_headers = [_]http3.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":scheme", .value = "https" },
    };

    var qpack_arr: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer qpack_arr.deinit(testing.allocator);
    try qpack.encodeHeaders(&req_headers, &qpack_arr, testing.allocator);
    const qpack_slice = qpack_arr.items;

    var h3_frame: [256]u8 = undefined;
    h3_frame[0] = @intCast(http3.FrameType.HEADERS);
    const len_varint_len = try packet.VarInt.encode(qpack_slice.len, h3_frame[1..]);
    @memcpy(h3_frame[1 + len_varint_len .. 1 + len_varint_len + qpack_slice.len], qpack_slice);
    const total_frame_len = 1 + len_varint_len + qpack_slice.len;

    _ = try stream.ingestRxDataAtOffset(0, h3_frame[0..total_frame_len], true);

    // 2. 解析请求
    var req_opt = try handler.tryProcessRequest(stream);
    try testing.expect(req_opt != null);
    defer req_opt.?.deinit(testing.allocator);

    const req = req_opt.?;
    try testing.expectEqualStrings("GET", req.method);
    try testing.expectEqualStrings("/", req.path);

    // 3. 构建 200 OK 响应载荷
    var resp_arr: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer resp_arr.deinit(testing.allocator);
    try handler.build200Response("Hello Native QUIC HTTP/3!", &resp_arr);
    try testing.expect(resp_arr.items.len > 0);
    // 验证响应首字节为 HEADERS 帧类型 (0x01)
    try testing.expectEqual(@as(u8, @intCast(http3.FrameType.HEADERS)), resp_arr.items[0]);
}

test "h3_adapter: NativeH3Handler waits for complete FIN and owns request body" {
    const testing = std.testing;
    var handler = NativeH3Handler.init(testing.allocator);
    const stream = try stream_mod.Stream.init(testing.allocator, 0);
    var headers = [_]http3.Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = "content-length", .value = "5" },
    };
    var encoded: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer encoded.deinit(testing.allocator);
    try qpack.encodeHeaders(&headers, &encoded, testing.allocator);
    var bytes: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer bytes.deinit(testing.allocator);
    try bytes.append(testing.allocator, 1);
    var length: [8]u8 = undefined;
    const n = try packet.VarInt.encode(encoded.items.len, &length);
    try bytes.appendSlice(testing.allocator, length[0..n]);
    try bytes.appendSlice(testing.allocator, encoded.items);
    const header_end = bytes.items.len;
    try bytes.appendSlice(testing.allocator, &.{ 0, 5 });
    try bytes.appendSlice(testing.allocator, "hello");

    try stream.ingestRxDataAtOffset(0, bytes.items[0..header_end], false);
    try testing.expect((try handler.tryProcessRequest(stream)) == null);
    // FIN 可能先于其前面的空洞到达；两者都还不能分派。
    try stream.ingestRxDataAtOffset(header_end + 3, bytes.items[header_end + 3 ..], true);
    try testing.expect((try handler.tryProcessRequest(stream)) == null);
    try stream.ingestRxDataAtOffset(header_end, bytes.items[header_end .. header_end + 3], false);
    var req = (try handler.tryProcessRequest(stream)).?;
    defer req.deinit(testing.allocator);
    stream.deinit();
    try testing.expectEqualStrings("hello", req.body);
    try testing.expectEqualStrings("POST", req.method);
}

test "h3_adapter: NativeH3Handler rejects incomplete frame at FIN" {
    const testing = std.testing;
    var handler = NativeH3Handler.init(testing.allocator);
    const stream = try stream_mod.Stream.init(testing.allocator, 0);
    defer stream.deinit();
    try stream.ingestRxDataAtOffset(0, &.{ 1, 5, 0 }, true);
    try testing.expectError(error.IncompleteFrame, handler.tryProcessRequest(stream));
}
