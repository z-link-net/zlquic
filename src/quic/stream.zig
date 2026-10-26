// quic/stream.zig
// QUIC 流抽象（RFC 9000 第 2 章、第 4 章 流控）
//
// 职责：
//   - 管理单条流的生命周期、方向性（单向/双向、客户端/服务端发起）
//   - 维护流状态机（open, half_closed_remote, half_closed_local, closed, reset）
//   - 乱序重组环（Reassembly Buffer）：支持带 offset 的 STREAM 帧乱序交付与连续区间滑动
//   - 流级双向流量控制（Stream-level Flow Control）：追踪消费与发送限额，支持 MAX_STREAM_DATA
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

/// 乱序接收分段块缓存
pub const ReassemblyChunk = struct {
    offset: u64,
    data: []u8,
    fin: bool,
};

pub const Stream = struct {
    allocator: std.mem.Allocator,
    id: i64,
    stream_type: StreamType,
    state: StreamState = .open,

    // 连续已按序重组的接收缓冲区（应用层读取）
    // 小包快路径：<= 256 字节直接暂存在 inline_rx，零堆分配
    inline_rx: [256]u8 = undefined,
    inline_rx_len: u16 = 0,
    rx_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    rx_read_offset: usize = 0,
    rx_contiguous_offset: u64 = 0, // 当前已连续交付的最大数据偏移

    // 乱序数据暂存区（有空洞 Hole 时缓存）
    buffered_chunks: std.ArrayListUnmanaged(ReassemblyChunk) = .{ .items = &.{}, .capacity = 0 },
    buffered_bytes: usize = 0,
    max_buffered_bytes: usize = 4 * 1024 * 1024, // 默认最大 4MB 乱序缓存

    // 发送缓冲区（应用层写入，传输层发包）
    // 小包快路径：<= 256 字节直接暂存在 inline_tx，零堆分配
    inline_tx: [256]u8 = undefined,
    inline_tx_len: u16 = 0,
    tx_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    tx_sent_offset: usize = 0,

    // RFC 9000 §4.1 流级流量控制参数
    max_rx_data: u64 = 256 * 1024,              // 对端可向本流发送的最大累计偏移
    rx_window_size: u64 = 256 * 1024,           // 接收滑动窗口大小
    rx_bytes_consumed: u64 = 0,                 // 应用层累计已 read 消费的字节数
    last_advertised_rx_offset: u64 = 256 * 1024,// 最近一次向对端通告的 MAX_STREAM_DATA
    max_tx_data: u64 = 256 * 1024,              // 对端允许本端发送的最大累计偏移
    tx_bytes_written: u64 = 0,                  // 应用层累计已 write 写入的总偏移

    // FIN 状态
    fin_received: bool = false,
    fin_sent: bool = false,
    fin_submitted: bool = false,
    /// HTTP/3 引擎侧哨兵：本流是否已生成并写出响应，防止重复响应。
    /// 取代此前 `user_data = @ptrFromInt(1)` 的类型不安全 hack。
    response_sent: bool = false,

    // 活跃队列去重标志位（O(1) 判定，消除集合分配与线性扫描）
    is_tx_pending: bool = false,
    is_h3_pending: bool = false,
    is_closed_queued: bool = false,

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
        for (self.buffered_chunks.items) |chunk| {
            self.allocator.free(chunk.data);
        }
        self.buffered_chunks.deinit(self.allocator);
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

    fn markFinReceived(self: *Stream) void {
        self.fin_received = true;
        if (self.state == .half_closed_local) {
            self.state = .closed;
        } else if (self.state == .open) {
            self.state = .half_closed_remote;
        }
    }

    fn appendRxSlice(self: *Stream, data: []const u8) !void {
        if (data.len == 0) return;
        if (self.rx_buf.items.len == 0 and (self.inline_rx_len + data.len) <= self.inline_rx.len) {
            @memcpy(self.inline_rx[self.inline_rx_len .. self.inline_rx_len + data.len], data);
            self.inline_rx_len += @intCast(data.len);
        } else {
            if (self.inline_rx_len > 0) {
                try self.rx_buf.appendSlice(self.allocator, self.inline_rx[0..self.inline_rx_len]);
                self.inline_rx_len = 0;
            }
            try self.rx_buf.appendSlice(self.allocator, data);
        }
    }

    /// 尝试将暂存的乱序分段拼接入连续缓冲区
    /// 使用二分查找插入新分段保持有序，避免每次全量排序
    /// 单次扫描 O(N) 消费连续分段，插入为 O(log N) 查找 + O(N) 前移
    fn drainContiguousBufferedChunks(self: *Stream) !void {
        if (self.buffered_chunks.items.len == 0) return;

        // 按 offset 升序排序（仅在需要时；插入排序已维护基本有序）
        // 使用稳定的插入排序：对于基本有序的数据为 O(N)
        var i: usize = 1;
        while (i < self.buffered_chunks.items.len) : (i += 1) {
            const key = self.buffered_chunks.items[i];
            var j: usize = i;
            while (j > 0 and self.buffered_chunks.items[j - 1].offset > key.offset) {
                self.buffered_chunks.items[j] = self.buffered_chunks.items[j - 1];
                j -= 1;
            }
            self.buffered_chunks.items[j] = key;
        }

        // 单次扫描：消费所有 <= rx_contiguous_offset 的分段，前移保留其余分段
        var write_idx: usize = 0;
        for (self.buffered_chunks.items, 0..) |*chunk, idx| {
            if (chunk.offset <= self.rx_contiguous_offset) {
                // 可消费
                if (chunk.offset + chunk.data.len > self.rx_contiguous_offset) {
                    const delta: usize = @intCast(self.rx_contiguous_offset - chunk.offset);
                    const slice = chunk.data[delta..];
                    try self.appendRxSlice(slice);
                    self.rx_contiguous_offset += slice.len;
                    if (chunk.fin) {
                        self.markFinReceived();
                    }
                } else if (chunk.fin) {
                    self.markFinReceived();
                }
                self.buffered_bytes -= chunk.data.len;
                self.allocator.free(chunk.data);
            } else {
                // 保留：前移到 write_idx 位置
                if (write_idx != idx) {
                    self.buffered_chunks.items[write_idx] = chunk.*;
                }
                write_idx += 1;
            }
        }
        self.buffered_chunks.items.len = write_idx;
    }

    /// 默认顺序接入（兼容历史调用）
    pub fn ingestRxData(self: *Stream, data: []const u8, fin: bool) !void {
        return self.ingestRxDataAtOffset(self.rx_contiguous_offset, data, fin);
    }

    /// 按照指定 offset 接收流数据（支持乱序到达与重组）
    pub fn ingestRxDataAtOffset(self: *Stream, offset: u64, data: []const u8, fin: bool) !void {
        if (self.state == .closed or self.state == .reset) return;

        // 流控校验：超出当前允许上限时拒绝
        if (offset + data.len > self.max_rx_data) {
            return error.FlowControlViolation;
        }

        if (offset == self.rx_contiguous_offset) {
            // 恰好连续到达
            if (data.len > 0) {
                try self.appendRxSlice(data);
                self.rx_contiguous_offset += data.len;
            }
            if (fin) {
                self.markFinReceived();
            }
            // 检查是否有此前已缓存的后序分段可供拼接
            try self.drainContiguousBufferedChunks();
        } else if (offset > self.rx_contiguous_offset) {
            // 存在空洞，进入暂存队列
            // P1-5: 去重检查 — 裁剪与现有分段的重叠部分，避免部分重叠导致重复数据
            var trim_offset: u64 = offset;
            var trim_data = data;
            var is_dup = false;
            for (self.buffered_chunks.items) |existing| {
                const ex_end = existing.offset + existing.data.len;
                const new_end = trim_offset + trim_data.len;
                if (trim_offset >= existing.offset and new_end <= ex_end) {
                    // 完全被覆盖 — 纯重复，跳过
                    is_dup = true;
                    break;
                }
                if (trim_offset >= existing.offset and trim_offset < ex_end) {
                    // 前缀与现有分段重叠 — 裁剪前缀
                    const delta: usize = @intCast(ex_end - trim_offset);
                    trim_offset += delta;
                    trim_data = trim_data[delta..];
                } else if (trim_offset < existing.offset and new_end > existing.offset) {
                    // 新分段尾部与现有分段头部重叠 — 裁剪尾部
                    const delta: usize = @intCast(new_end - existing.offset);
                    trim_data = trim_data[0 .. trim_data.len - delta];
                }
            }
            if (is_dup or trim_data.len == 0) {
                if (fin) self.markFinReceived();
                return;
            }
            if (self.buffered_bytes + trim_data.len > self.max_buffered_bytes) {
                return error.ReassemblyBufferFull;
            }
            const dup = try self.allocator.dupe(u8, trim_data);
            errdefer self.allocator.free(dup);
            try self.buffered_chunks.append(self.allocator, .{
                .offset = trim_offset,
                .data = dup,
                .fin = fin,
            });
            self.buffered_bytes += trim_data.len;
        } else {
            // offset < self.rx_contiguous_offset: 重复或部分重叠包
            if (offset + data.len > self.rx_contiguous_offset) {
                const delta: usize = @intCast(self.rx_contiguous_offset - offset);
                const slice = data[delta..];
                try self.appendRxSlice(slice);
                self.rx_contiguous_offset += slice.len;
                if (fin) {
                    self.markFinReceived();
                }
                try self.drainContiguousBufferedChunks();
            } else if (fin) {
                self.markFinReceived();
            }
        }
    }

    /// 获取当前已接收且重组完毕的连续数据切片
    pub fn getRxData(self: *const Stream) []const u8 {
        if (self.rx_buf.items.len == 0) {
            if (self.rx_read_offset >= self.inline_rx_len) return &.{};
            return self.inline_rx[self.rx_read_offset..self.inline_rx_len];
        } else {
            if (self.rx_read_offset >= self.rx_buf.items.len) return &.{};
            return self.rx_buf.items[self.rx_read_offset..];
        }
    }

    /// 应用层读取流数据并递增消费计数
    pub fn read(self: *Stream, out: []u8) usize {
        if (self.rx_buf.items.len == 0) {
            const available = self.inline_rx_len - @min(self.rx_read_offset, self.inline_rx_len);
            if (available == 0) return 0;

            const to_read = @min(out.len, available);
            @memcpy(out[0..to_read], self.inline_rx[self.rx_read_offset .. self.rx_read_offset + to_read]);
            self.rx_read_offset += to_read;
            self.rx_bytes_consumed += to_read;

            if (self.rx_read_offset >= self.inline_rx_len) {
                self.rx_read_offset = 0;
                self.inline_rx_len = 0;
            }

            return to_read;
        } else {
            const available = self.rx_buf.items.len - self.rx_read_offset;
            if (available == 0) return 0;

            const to_read = @min(out.len, available);
            @memcpy(out[0..to_read], self.rx_buf.items[self.rx_read_offset .. self.rx_read_offset + to_read]);
            self.rx_read_offset += to_read;
            self.rx_bytes_consumed += to_read;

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
    }

    /// 判定是否需要通告更新 MAX_STREAM_DATA（当已消费超窗口 50% 时）
    pub fn shouldSendMaxStreamData(self: *Stream) ?u64 {
        if (self.rx_bytes_consumed + (self.rx_window_size / 2) >= self.last_advertised_rx_offset) {
            const new_limit = self.rx_bytes_consumed + self.rx_window_size;
            self.max_rx_data = new_limit;
            self.last_advertised_rx_offset = new_limit;
            return new_limit;
        }
        return null;
    }

    /// 对端通过 MAX_STREAM_DATA 更新了本端的发送配额
    pub fn updateMaxTxData(self: *Stream, new_max: u64) void {
        if (new_max > self.max_tx_data) {
            self.max_tx_data = new_max;
        }
    }

    /// 应用层写入流数据（受对端 max_tx_data 流控约束）
    pub fn write(self: *Stream, data: []const u8) !usize {
        if (self.state == .half_closed_local or self.state == .closed or self.state == .reset) {
            return error.StreamClosed;
        }

        const allowed = if (self.max_tx_data > self.tx_bytes_written) self.max_tx_data - self.tx_bytes_written else 0;
        if (allowed == 0) {
            return error.StreamBlocked;
        }

        const to_write = @min(data.len, allowed);
        if (self.tx_buf.items.len == 0 and (self.inline_tx_len + to_write) <= self.inline_tx.len) {
            @memcpy(self.inline_tx[self.inline_tx_len .. self.inline_tx_len + to_write], data[0..to_write]);
            self.inline_tx_len += @intCast(to_write);
        } else {
            if (self.inline_tx_len > 0) {
                try self.tx_buf.appendSlice(self.allocator, self.inline_tx[0..self.inline_tx_len]);
                self.inline_tx_len = 0;
            }
            try self.tx_buf.appendSlice(self.allocator, data[0..to_write]);
        }
        self.tx_bytes_written += to_write;
        return to_write;
    }

    /// 获取待发出的流数据切片
    pub fn getPendingTxData(self: *const Stream) []const u8 {
        if (self.tx_buf.items.len == 0) {
            if (self.tx_sent_offset >= self.inline_tx_len) return &.{};
            return self.inline_tx[self.tx_sent_offset..self.inline_tx_len];
        } else {
            if (self.tx_sent_offset >= self.tx_buf.items.len) return &.{};
            return self.tx_buf.items[self.tx_sent_offset..];
        }
    }

    /// 标记已成功发出的字节数
    pub fn consumePendingTx(self: *Stream, bytes: usize) void {
        if (self.tx_buf.items.len == 0) {
            const avail = self.inline_tx_len - @min(self.tx_sent_offset, self.inline_tx_len);
            self.tx_sent_offset += @min(bytes, avail);
            if (self.tx_sent_offset >= self.inline_tx_len) {
                self.tx_sent_offset = 0;
                self.inline_tx_len = 0;
            }
        } else {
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
        for (self.buffered_chunks.items) |chunk| {
            self.allocator.free(chunk.data);
        }
        self.buffered_chunks.clearRetainingCapacity();
        self.buffered_bytes = 0;
        self.rx_buf.clearRetainingCapacity();
        self.inline_rx_len = 0;
        self.rx_read_offset = 0;
        self.tx_buf.clearRetainingCapacity();
        self.inline_tx_len = 0;
        self.tx_sent_offset = 0;
        self.fin_sent = false;
        self.fin_submitted = false;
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

test "Stream out of order reassembly buffer" {
    const allocator = std.testing.allocator;
    const stream = try Stream.init(allocator, 4);
    defer stream.deinit();

    // 先到达 [6..12]（存在 0..6 的空洞）
    try stream.ingestRxDataAtOffset(6, "world!", false);
    try std.testing.expectEqual(@as(u64, 0), stream.rx_contiguous_offset);
    try std.testing.expectEqual(@as(usize, 1), stream.buffered_chunks.items.len);

    // 此时应用层 read 应读不出数据
    var buf: [32]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), stream.read(&buf));

    // 后到达 [0..10] "hello "，填补空洞并自动拼接
    try stream.ingestRxDataAtOffset(0, "hello ", false);
    try std.testing.expectEqual(@as(u64, 12), stream.rx_contiguous_offset);
    try std.testing.expectEqual(@as(usize, 0), stream.buffered_chunks.items.len);

    const n = stream.read(&buf);
    try std.testing.expectEqualStrings("hello world!", buf[0..n]);
}

test "Stream flow control MAX_STREAM_DATA triggering" {
    const allocator = std.testing.allocator;
    const stream = try Stream.init(allocator, 0);
    defer stream.deinit();

    stream.rx_window_size = 1000;
    stream.max_rx_data = 1000;
    stream.last_advertised_rx_offset = 1000;

    // 接收 600 字节
    const chunk = [_]u8{'A'} ** 600;
    try stream.ingestRxDataAtOffset(0, &chunk, false);

    // 尚未读取消费，不触发通告
    try std.testing.expect(stream.shouldSendMaxStreamData() == null);

    // 消费 550 字节（> 50% 窗口）
    var buf: [600]u8 = undefined;
    _ = stream.read(buf[0..550]);

    // 触发更新 MAX_STREAM_DATA = 550 + 1000 = 1550
    const new_limit = stream.shouldSendMaxStreamData();
    try std.testing.expect(new_limit != null);
    try std.testing.expectEqual(@as(u64, 1550), new_limit.?);
    try std.testing.expectEqual(@as(u64, 1550), stream.max_rx_data);

    // 再次检查已无更新
    try std.testing.expect(stream.shouldSendMaxStreamData() == null);
}

test "Stream TX flow control and StreamBlocked" {
    const allocator = std.testing.allocator;
    const stream = try Stream.init(allocator, 0);
    defer stream.deinit();

    stream.max_tx_data = 10;
    const written = try stream.write("1234567890");
    try std.testing.expectEqual(@as(usize, 10), written);

    // 超出限额，返回 StreamBlocked
    try std.testing.expectError(error.StreamBlocked, stream.write("extra"));

    // 对端更新窗口到 20
    stream.updateMaxTxData(20);
    const written2 = try stream.write("extra");
    try std.testing.expectEqual(@as(usize, 5), written2);
}

test "Stream hybrid inline buffer <= 256 bytes and > 256 bytes spillover" {
    const allocator = std.testing.allocator;
    const stream = try Stream.init(allocator, 0);
    defer stream.deinit();

    // 1. 小包写入 (<= 256 字节)：完全处于 inline_tx，rx_buf / tx_buf 无堆分配
    const msg50 = [_]u8{'X'} ** 50;
    _ = try stream.write(&msg50);
    try std.testing.expectEqual(@as(usize, 0), stream.tx_buf.items.len);
    try std.testing.expectEqual(@as(u16, 50), stream.inline_tx_len);
    try std.testing.expectEqualStrings(&msg50, stream.getPendingTxData());

    stream.consumePendingTx(50);
    try std.testing.expectEqual(@as(usize, 0), stream.getPendingTxData().len);
    try std.testing.expectEqual(@as(u16, 0), stream.inline_tx_len);

    // 2. 小包接收 (<= 256 字节)：完全处于 inline_rx
    const rx60 = [_]u8{'Y'} ** 60;
    try stream.ingestRxData(&rx60, false);
    try std.testing.expectEqual(@as(usize, 0), stream.rx_buf.items.len);
    try std.testing.expectEqual(@as(u16, 60), stream.inline_rx_len);
    try std.testing.expectEqualStrings(&rx60, stream.getRxData());

    var rx_out: [100]u8 = undefined;
    const n_read = stream.read(&rx_out);
    try std.testing.expectEqual(@as(usize, 60), n_read);
    try std.testing.expectEqualStrings(&rx60, rx_out[0..60]);
    try std.testing.expectEqual(@as(u16, 0), stream.inline_rx_len);

    // 3. 大包写入 (> 256 字节)：自动平滑溢出到 tx_buf
    const big_tx = [_]u8{'Z'} ** 300;
    _ = try stream.write(&big_tx);
    try std.testing.expectEqual(@as(usize, 300), stream.tx_buf.items.len);
    try std.testing.expectEqualStrings(&big_tx, stream.getPendingTxData());
    stream.consumePendingTx(300);
    try std.testing.expectEqual(@as(usize, 0), stream.getPendingTxData().len);

    // 4. 大包接收 (> 256 字节)：自动平滑溢出到 rx_buf
    const big_rx = [_]u8{'W'} ** 300;
    try stream.ingestRxDataAtOffset(60, &big_rx, false);
    try std.testing.expectEqual(@as(usize, 300), stream.rx_buf.items.len);
    try std.testing.expectEqualStrings(&big_rx, stream.getRxData());
    const n_read_big = stream.read(&rx_out);
    try std.testing.expectEqual(@as(usize, 100), n_read_big);
    try std.testing.expectEqualStrings(big_rx[0..100], rx_out[0..100]);
}

