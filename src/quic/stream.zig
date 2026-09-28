// quic/stream.zig
// QUIC 流抽象（RFC 9000 第 2 章）
//
// 职责：
//   - 管理单条流的生命周期、方向性（单向/双向、客户端/服务端发起）
//   - 维护流的读写缓冲区，支持流式读写与数据提交
//   - 维护流状态机（open, half_closed_remote, half_closed_local, closed, reset）
const std = @import("std");

pub const StreamType = enum {
    client_bidi,
    server_bidi,
    client_uni,
    server_uni,

    pub fn fromId(id: i64) StreamType {
        const masked: u2 = @truncate(@as(u64, @bitCast(id)) & 0x03);
        return switch (masked) {
            0 => .client_bidi,
            1 => .server_bidi,
            2 => .client_uni,
            3 => .server_uni,
        };
    }
};

pub const StreamState = enum {
    open,
    half_closed_remote, // 对端已发 FIN
    half_closed_local,  // 本端已发 FIN
    closed,             // 双方均已关闭
    reset,              // 已重置
};

pub const Stream = struct {
    allocator: std.mem.Allocator,
    id: i64,
    stream_type: StreamType,
    state: StreamState = .open,

    // 接收缓冲区（对端写入，应用层读取）
    rx_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    rx_read_offset: usize = 0,

    // 发送缓冲区（应用层写入，传输层发包）
    tx_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    tx_sent_offset: usize = 0,

    // FIN 状态
    fin_received: bool = false,
    fin_sent: bool = false,

    // 用户上下文指针
    user_data: ?*anyopaque = null,

    pub fn init(allocator: std.mem.Allocator, id: i64) !*Stream {
        const stream = try allocator.create(Stream);
        stream.* = .{
            .allocator = allocator,
            .id = id,
            .stream_type = StreamType.fromId(id),
        };
        return stream;
    }

    pub fn deinit(self: *Stream) void {
        self.rx_buf.deinit(self.allocator);
        self.tx_buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub inline fn isBidirectional(self: *const Stream) bool {
        return self.stream_type == .client_bidi or self.stream_type == .server_bidi;
    }

    pub inline fn isClientInitiated(self: *const Stream) bool {
        return self.stream_type == .client_bidi or self.stream_type == .client_uni;
    }

    /// 对端送达流数据（由 QUIC 引擎在接收到 STREAM 帧时调用）
    pub fn ingestRxData(self: *Stream, data: []const u8, fin: bool) !void {
        if (self.state == .closed or self.state == .reset) return;

        if (data.len > 0) {
            try self.rx_buf.appendSlice(self.allocator, data);
        }

        if (fin) {
            self.fin_received = true;
            if (self.state == .half_closed_local) {
                self.state = .closed;
            } else {
                self.state = .half_closed_remote;
            }
        }
    }

    /// 应用层读取流数据
    pub fn read(self: *Stream, out: []u8) usize {
        const available = self.rx_buf.items.len - self.rx_read_offset;
        if (available == 0) return 0;

        const to_read = @min(out.len, available);
        @memcpy(out[0..to_read], self.rx_buf.items[self.rx_read_offset .. self.rx_read_offset + to_read]);
        self.rx_read_offset += to_read;

        // 紧缩缓冲区（当已读偏移过半且超过 4KB 时清理）
        if (self.rx_read_offset > 4096 and self.rx_read_offset >= self.rx_buf.items.len / 2) {
            const remaining = self.rx_buf.items.len - self.rx_read_offset;
            if (remaining > 0) {
                std.mem.copyForwards(u8, self.rx_buf.items[0..remaining], self.rx_buf.items[self.rx_read_offset..]);
            }
            self.rx_buf.items.len = remaining;
            self.rx_read_offset = 0;
        }

        return to_read;
    }

    /// 应用层写入流数据（等待传输层发包）
    pub fn write(self: *Stream, data: []const u8) !usize {
        if (self.state == .half_closed_local or self.state == .closed or self.state == .reset) {
            return error.StreamClosed;
        }
        try self.tx_buf.appendSlice(self.allocator, data);
        return data.len;
    }

    /// 获取待发出的流数据切片
    pub fn getPendingTxData(self: *const Stream) []const u8 {
        if (self.tx_sent_offset >= self.tx_buf.items.len) return &.{};
        return self.tx_buf.items[self.tx_sent_offset..];
    }

    /// 标记已成功发出的字节数
    pub fn consumePendingTx(self: *Stream, bytes: usize) void {
        self.tx_sent_offset += @min(bytes, self.tx_buf.items.len - self.tx_sent_offset);
        if (self.tx_sent_offset > 4096 and self.tx_sent_offset >= self.tx_buf.items.len / 2) {
            const remaining = self.tx_buf.items.len - self.tx_sent_offset;
            if (remaining > 0) {
                std.mem.copyForwards(u8, self.tx_buf.items[0..remaining], self.tx_buf.items[self.tx_sent_offset..]);
            }
            self.tx_buf.items.len = remaining;
            self.tx_sent_offset = 0;
        }
    }

    /// 本端发送 FIN
    pub fn close(self: *Stream) void {
        self.fin_sent = true;
        if (self.state == .half_closed_remote) {
            self.state = .closed;
        } else {
            self.state = .half_closed_local;
        }
    }

    /// 重置流
    pub fn reset(self: *Stream) void {
        self.state = .reset;
        self.rx_buf.clearRetainingCapacity();
        self.tx_buf.clearRetainingCapacity();
    }
};

// ============================================================================
// 单元测试
// ============================================================================
test "StreamType parsing from ID" {
    try std.testing.expectEqual(StreamType.client_bidi, StreamType.fromId(0));
    try std.testing.expectEqual(StreamType.server_bidi, StreamType.fromId(1));
    try std.testing.expectEqual(StreamType.client_uni, StreamType.fromId(2));
    try std.testing.expectEqual(StreamType.server_uni, StreamType.fromId(3));
    try std.testing.expectEqual(StreamType.client_bidi, StreamType.fromId(4));
    try std.testing.expectEqual(StreamType.server_bidi, StreamType.fromId(5));
}

test "Stream read write and FIN lifecycle" {
    const allocator = std.testing.allocator;
    const stream = try Stream.init(allocator, 0);
    defer stream.deinit();

    try std.testing.expect(stream.isBidirectional());
    try std.testing.expect(stream.isClientInitiated());
    try std.testing.expectEqual(StreamState.open, stream.state);

    // 写入与待发
    _ = try stream.write("hello quic");
    try std.testing.expectEqualStrings("hello quic", stream.getPendingTxData());
    stream.consumePendingTx(6);
    try std.testing.expectEqualStrings("quic", stream.getPendingTxData());
    stream.consumePendingTx(4);
    try std.testing.expectEqualStrings("", stream.getPendingTxData());

    // 接收与读取
    try stream.ingestRxData("stream response", false);
    var buf: [32]u8 = undefined;
    const n = stream.read(&buf);
    try std.testing.expectEqualStrings("stream response", buf[0..n]);

    // FIN 测试
    try stream.ingestRxData("", true);
    try std.testing.expectEqual(StreamState.half_closed_remote, stream.state);
    stream.close();
    try std.testing.expectEqual(StreamState.closed, stream.state);
}
