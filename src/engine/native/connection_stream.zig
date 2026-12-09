//! Native QUIC 流的分配与打开。
//!
//! 从 connection.zig 下沉以便流生命周期内聚。函数以 `self: anytype` 接收连接，
//! 只访问字段与公开方法，避免 import 环。

const Stream = @import("../../quic/stream.zig").Stream;

/// Allocate the next client-initiated bidirectional stream ID (0, 4, 8, ...).
pub fn openBidiStream(self: anytype) !i64 {
    if (self.is_server) return error.StreamDirectionViolation;
    if (self.gate.state != .established) return error.KeyNotAvailable;
    const idx: u64 = @intCast(@divTrunc(self.next_client_bidi_id, 4));
    if (idx >= self.max_streams_remote_bidi) return error.StreamLimitReached;
    const id = self.next_client_bidi_id;
    self.next_client_bidi_id += 4;
    return id;
}

/// Allocate the next client-initiated unidirectional stream ID (2, 6, 10, ...).
pub fn openUniStream(self: anytype) !i64 {
    if (self.is_server) return error.StreamDirectionViolation;
    if (self.gate.state != .established) return error.KeyNotAvailable;
    const idx: u64 = @intCast(@divTrunc(self.next_client_uni_id, 4));
    if (idx >= self.max_streams_remote_uni) return error.StreamLimitReached;
    const id = self.next_client_uni_id;
    self.next_client_uni_id += 4;
    return id;
}

/// 从池中取一个可复用 Stream，否则新建。
pub fn acquireStream(self: anytype, stream_id: i64) !*Stream {
    if (self.stream_pool.popOrNull()) |pooled| {
        pooled.resetForReuse(stream_id);
        return pooled;
    }
    return try Stream.init(self.allocator, stream_id);
}

/// 归还 Stream 到池中（池满则销毁）。
pub fn releaseStream(self: anytype, stream: *Stream) void {
    if (self.stream_pool.append(stream)) {
        stream.resetForReuse(0);
    } else {
        stream.deinit();
    }
}
