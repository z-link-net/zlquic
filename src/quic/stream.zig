//! QUIC 流抽象与流控。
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
    half_closed_local, // 本端已发 FIN
    closed, // 双方均已关闭
    reset, // 已重置
};

/// HTTP/3 隧道流 DATA 帧的增量解析状态。
pub const H3TunnelState = enum(u8) {
    frame_type,
    frame_len,
    data,
    skip,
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
    rx_highest_offset: u64 = 0, // RFC 9000 §4.1: 已接收帧的最高结束偏移（含空洞）
    rx_final_size: ?u64 = null,
    /// 零拷贝直接引用的接收切片（同轮未分段连续到达时直通应用层解析，避免首层 memcpy）
    direct_rx_slice: ?[]const u8 = null,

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
    /// 零拷贝直接引用的发送切片（应用层静态模板或已持久化缓冲，避免 memcpy 入 tx_buf）
    direct_tx_slice: ?[]const u8 = null,

    // RFC 9000 §4.1 流级流量控制参数
    max_rx_data: u64 = 256 * 1024, // 对端可向本流发送的最大累计偏移
    rx_window_size: u64 = 256 * 1024, // 接收滑动窗口大小
    rx_bytes_consumed: u64 = 0, // 应用层累计已 read 消费的字节数
    last_advertised_rx_offset: u64 = 256 * 1024, // 最近一次向对端通告的 MAX_STREAM_DATA

    // FIN 状态
    fin_received: bool = false,
    reset_received: bool = false,
    fin_sent: bool = false,
    fin_submitted: bool = false,
    /// HTTP/3 引擎侧哨兵：本流是否已生成并写出响应，防止重复响应。
    /// 取代此前 `user_data = @ptrFromInt(1)` 的类型不安全 hack。
    response_sent: bool = false,

    /// HTTP/3 单向流类型首字节（RFC 9114 §7.2.7）：0xFF = 尚未看到 offset 0。
    /// 引擎据此裁决载荷去向：除对端控制流（0x00，需读到 SETTINGS）以外，
    /// push/QPACK 编码器/解码器/未知类型的载荷都不属于应用层，不进重组缓冲。
    h3_uni_type: u8 = 0xFF,
    /// 本流后续接收数据直接丢弃（控制流 SETTINGS 已解析 / 非应用层单向流）
    h3_drop_rx: bool = false,

    /// RFC 9220 扩展 CONNECT 隧道流：HEADERS 之后按 HTTP/3 DATA 帧增量剥离载荷。
    h3_tunnel: bool = false,
    h3_tun_ended: bool = false,
    h3_tun_state: H3TunnelState = .frame_type,
    h3_tun_varint: [8]u8 = undefined,
    h3_tun_varint_len: u8 = 0,
    h3_tun_frame_type: u64 = 0,
    h3_tun_remaining: u64 = 0,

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
        self.direct_rx_slice = null;
        self.direct_tx_slice = null;
        for (self.buffered_chunks.items) |chunk| {
            self.allocator.free(chunk.data);
        }
        self.buffered_chunks.deinit(self.allocator);
        self.rx_buf.deinit(self.allocator);
        self.tx_buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    /// 重置流状态以供对象池复用，保留已有缓冲区容量以避免重复分配
    pub fn resetForReuse(self: *Stream, id: i64) void {
        self.id = id;
        self.stream_type = StreamType.fromId(id);
        self.state = .open;

        self.inline_rx_len = 0;
        self.rx_buf.clearRetainingCapacity();
        self.rx_read_offset = 0;
        self.rx_contiguous_offset = 0;
        self.rx_highest_offset = 0;
        self.rx_final_size = null;
        self.direct_rx_slice = null;

        for (self.buffered_chunks.items) |chunk| {
            self.allocator.free(chunk.data);
        }
        self.buffered_chunks.clearRetainingCapacity();
        self.buffered_bytes = 0;
        self.max_buffered_bytes = 4 * 1024 * 1024;

        self.inline_tx_len = 0;
        self.tx_buf.clearRetainingCapacity();
        self.tx_sent_offset = 0;
        self.direct_tx_slice = null;

        self.max_rx_data = 256 * 1024;
        self.rx_window_size = 256 * 1024;
        self.rx_bytes_consumed = 0;
        self.last_advertised_rx_offset = 256 * 1024;

        self.fin_received = false;
        self.reset_received = false;
        self.fin_sent = false;
        self.fin_submitted = false;
        self.response_sent = false;

        self.h3_uni_type = 0xFF;
        self.h3_drop_rx = false;
        self.h3_tunnel = false;
        self.h3_tun_ended = false;
        self.h3_tun_state = .frame_type;
        self.h3_tun_varint_len = 0;
        self.h3_tun_frame_type = 0;
        self.h3_tun_remaining = 0;

        self.is_tx_pending = false;
        self.is_h3_pending = false;
        self.is_closed_queued = false;

        self.user_data = null;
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

    fn markFinIfComplete(self: *Stream) void {
        if (self.rx_final_size) |final_size| {
            if (self.rx_contiguous_offset == final_size) self.markFinReceived();
        }
    }

    /// 在连接级额度检查前调用；重复及重叠数据不重复计费。
    /// 返回本帧成功接收后该流最高偏移的增量。调用者仅在 ingest 成功后累计。
    pub fn previewRxFlowControlDelta(self: *const Stream, offset: u64, len: usize, fin: bool) !u64 {
        const max_offset: u64 = (1 << 62) - 1;
        if (offset > max_offset or len > max_offset - offset) return error.FlowControlViolation;
        const end = offset + len;
        if (end > self.max_rx_data) return error.FlowControlViolation;
        if (self.rx_final_size) |final_size| {
            if (end > final_size or (fin and end != final_size)) return error.FinalSizeViolation;
        } else if (fin and end < self.rx_highest_offset) {
            return error.FinalSizeViolation;
        }
        return end -| self.rx_highest_offset;
    }

    /// 新建流时按本端已通告的 transport parameters 设定接收额度。
    pub fn configureRxFlowControl(self: *Stream, initial_limit: u64, window: u64) !void {
        if (initial_limit > (1 << 62) - 1 or window > (1 << 62) - 1 or self.rx_highest_offset != 0 or self.rx_final_size != null)
            return error.InvalidFlowControlLimit;
        self.max_rx_data = initial_limit;
        self.last_advertised_rx_offset = initial_limit;
        self.rx_window_size = window;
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

    /// 尝试把暂存的乱序分段拼接入连续缓冲区。
    ///
    /// 不变式：buffered_chunks 始终按 offset 升序（ingest 时二分定位插入）。因此
    /// "起点已落进连续区"的分段必为一个前缀 —— 只扫这个前缀，最后一次性压缩收尾。
    /// 旧实现每次调用都对整表跑一遍插入排序（而表其实无序，因为 ingest 用 append），
    /// 长流上每次有序到达都要重排整表 → O(n^2)。
    fn drainContiguousBufferedChunks(self: *Stream) !void {
        const items = self.buffered_chunks.items;
        if (items.len == 0) return;

        var prefix: usize = 0;
        while (prefix < items.len and items[prefix].offset <= self.rx_contiguous_offset) : (prefix += 1) {
            const chunk = items[prefix];
            if (chunk.offset + chunk.data.len > self.rx_contiguous_offset) {
                const delta: usize = @intCast(self.rx_contiguous_offset - chunk.offset);
                // 只写不删：appendRxSlice 失败（OOM）时分段原样留在表里，下次 drain
                // 重新裁决。该循环幂等 —— 已接入的部分不会再被追加一次。
                try self.appendRxSlice(chunk.data[delta..]);
                self.rx_contiguous_offset += chunk.data.len - delta;
            }
        }
        if (prefix == 0) return;

        for (items[0..prefix]) |chunk| {
            self.buffered_bytes -= chunk.data.len;
            self.allocator.free(chunk.data);
        }
        const remaining = items.len - prefix;
        if (remaining > 0) std.mem.copyForwards(ReassemblyChunk, items[0..remaining], items[prefix..]);
        self.buffered_chunks.items.len = remaining;
    }

    /// 默认顺序接入（兼容历史调用）
    pub fn ingestRxData(self: *Stream, data: []const u8, fin: bool) !void {
        return self.ingestRxDataAtOffset(self.rx_contiguous_offset, data, fin);
    }

    /// 按照指定 offset 接收流数据（支持乱序到达与重组）
    pub fn ingestRxDataAtOffset(self: *Stream, offset: u64, data: []const u8, fin: bool) !void {
        if (self.state == .closed or self.state == .reset) return;

        _ = try self.previewRxFlowControlDelta(offset, data.len, fin);
        const end = offset + data.len;

        if (self.direct_rx_slice) |drs| {
            try self.appendRxSlice(drs);
            self.direct_rx_slice = null;
        }

        if (offset == self.rx_contiguous_offset) {
            // 恰好连续到达
            if (data.len > 0) {
                try self.appendRxSlice(data);
                self.rx_contiguous_offset += data.len;
            }
            // 检查是否有此前已缓存的后序分段可供拼接
            try self.drainContiguousBufferedChunks();
        } else if (offset > self.rx_contiguous_offset) {
            // 存在空洞，进入暂存队列
            // P1-5: 去重检查 — 裁剪与现有分段的重叠部分，避免部分重叠导致重复数据
            var trim_offset: u64 = offset;
            var trim_data = data;
            // 表按 offset 升序，且入表前都已裁剪成互不重叠 → 各段 end 同样升序。
            // 于是可以二分定位到第一个 end > trim_offset 的段，再向后只走"可能与本段
            // 相交"的少数几段。旧实现每次入表都从头扫完整张表：n 个乱序分段累计 O(n^2)，
            // 而对端可以通过刻意乱序投递来定价这个开销。
            const stored = self.buffered_chunks.items;
            var blo: usize = 0;
            var bhi: usize = stored.len;
            while (blo < bhi) {
                const mid = blo + (bhi - blo) / 2;
                if (stored[mid].offset + stored[mid].data.len <= trim_offset) {
                    blo = mid + 1;
                } else {
                    bhi = mid;
                }
            }
            const span_end = offset + data.len; // 裁剪只会让它变小，用它做扫描上界
            var is_dup = false;
            var idx = blo;
            while (idx < stored.len and stored[idx].offset < span_end) : (idx += 1) {
                const existing = stored[idx];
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
                self.rx_highest_offset = @max(self.rx_highest_offset, end);
                if (fin) self.rx_final_size = end;
                self.markFinIfComplete();
                return;
            }
            if (self.buffered_bytes + trim_data.len > self.max_buffered_bytes) {
                return error.ReassemblyBufferFull;
            }
            const dup = try self.allocator.dupe(u8, trim_data);
            errdefer self.allocator.free(dup);
            // 二分定位后插入，维护"按 offset 升序"不变式：drain 因此只需扫前缀，
            // 不必每次重排整表。insert 的尾部前移是一次 memmove，比逐元素插入排序便宜。
            var lo: usize = 0;
            var hi: usize = self.buffered_chunks.items.len;
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                if (self.buffered_chunks.items[mid].offset < trim_offset) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            try self.buffered_chunks.insert(self.allocator, lo, .{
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
                try self.drainContiguousBufferedChunks();
            }
        }
        self.rx_highest_offset = @max(self.rx_highest_offset, end);
        if (fin) self.rx_final_size = end;
        self.markFinIfComplete();
    }

    /// 丢弃已缓存的接收字节（保留流控计数与连续偏移，只释放存储）。
    /// 用于 HTTP/3 控制流 SETTINGS 解析完成后回收，以及后序数据早于类型字节到达的场景。
    pub fn discardRx(self: *Stream) void {
        self.direct_rx_slice = null;
        for (self.buffered_chunks.items) |chunk| self.allocator.free(chunk.data);
        self.buffered_chunks.clearRetainingCapacity();
        self.buffered_bytes = 0;
        self.rx_buf.clearRetainingCapacity();
        self.inline_rx_len = 0;
        self.rx_read_offset = 0;
    }

    /// 消费当前暴露给应用的连续字节。
    /// 仅在所有借用视图释放后调用。乱序缓冲的
    /// 数据块会保留，直到缺失前缀到达。
    /// 释放接收存储，同时保留偏移与最终大小状态。
    pub fn discardRxBuffers(self: *Stream) void {
        for (self.buffered_chunks.items) |chunk| self.allocator.free(chunk.data);
        self.buffered_chunks.deinit(self.allocator);
        self.buffered_chunks = .{ .items = &.{}, .capacity = 0 };
        self.buffered_bytes = 0;
        self.rx_buf.deinit(self.allocator);
        self.rx_buf = .{ .items = &.{}, .capacity = 0 };
        self.direct_rx_slice = null;
        self.inline_rx_len = 0;
        self.rx_read_offset = 0;
    }

    pub fn consumeRx(self: *Stream, count: usize) !void {
        const available = self.getRxData().len;
        if (count > available) return error.InvalidConsume;
        if (count == 0) return;
        self.rx_bytes_consumed += count;
        self.rx_read_offset += count;
        if (self.rx_read_offset == (if (self.direct_rx_slice) |s| s.len else if (self.rx_buf.items.len != 0) self.rx_buf.items.len else self.inline_rx_len)) {
            self.direct_rx_slice = null;
            self.rx_buf.clearRetainingCapacity();
            self.inline_rx_len = 0;
            self.rx_read_offset = 0;
            if (self.fin_received) self.discardRxBuffers();
        }
    }

    /// 获取当前已接收且重组完毕的连续数据切片
    pub fn getRxData(self: *const Stream) []const u8 {
        if (self.direct_rx_slice) |drs| {
            if (self.rx_read_offset >= drs.len) return &.{};
            return drs[self.rx_read_offset..];
        }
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
        if (self.direct_rx_slice) |drs| {
            const available = drs.len - @min(self.rx_read_offset, drs.len);
            if (available == 0) return 0;

            const to_read = @min(out.len, available);
            @memcpy(out[0..to_read], drs[self.rx_read_offset .. self.rx_read_offset + to_read]);
            self.rx_read_offset += to_read;
            self.rx_bytes_consumed += to_read;

            if (self.rx_read_offset >= drs.len) {
                self.rx_read_offset = 0;
                self.direct_rx_slice = null;
            }

            return to_read;
        }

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
        if (self.rx_final_size != null) return null;
        if (self.rx_bytes_consumed +| (self.rx_window_size / 2) >= self.last_advertised_rx_offset) {
            const new_limit = @min(self.rx_bytes_consumed +| self.rx_window_size, (1 << 62) - 1);
            if (new_limit <= self.last_advertised_rx_offset) return null;
            self.max_rx_data = new_limit;
            self.last_advertised_rx_offset = new_limit;
            return new_limit;
        }
        return null;
    }

    /// 零拷贝写入：直接引用具有持久生命周期的切片（例如预生成的 HTTP/3 静态响应模板或共享只读切片），
    /// 彻底消除向 inline_tx / tx_buf 的 memcpy。
    pub fn writeDirect(self: *Stream, data: []const u8) !usize {
        if (self.state == .half_closed_local or self.state == .closed or self.state == .reset) {
            return error.StreamClosed;
        }
        if (self.tx_sent_offset != 0 or self.inline_tx_len != 0 or self.tx_buf.items.len != 0 or self.direct_tx_slice != null) {
            // 已有排队数据时退化到标准写以保序
            return self.write(data);
        }
        self.direct_tx_slice = data;
        return data.len;
    }

    /// 应用层写入流数据：整段暂存到本流发送缓冲，由引擎逐轮喂给 ngtcp2。
    ///
    /// 这里刻意不做流控门控：对端真实额度由 ngtcp2 依据 MAX_DATA/MAX_STREAM_DATA 在
    /// writev_stream 内部裁决，每轮用 pdatalen 告知实际吞掉多少，剩余字节留在 tx_buf
    /// 里下一轮继续发（见 engine.writePacket）。此前本层拿一个从未被更新过的 256KB
    /// 常量当配额，再叠加调用方丢弃返回值，等于把 >256KB 的响应静默截断后照常提交
    /// FIN —— 那是数据损坏，不是流控。
    pub fn write(self: *Stream, data: []const u8) !usize {
        if (self.state == .half_closed_local or self.state == .closed or self.state == .reset) {
            return error.StreamClosed;
        }

        // 若此前存在 direct_tx_slice，先将其剩余部分固化进 tx_buf
        if (self.direct_tx_slice) |dts| {
            const remaining = if (self.tx_sent_offset < dts.len) dts[self.tx_sent_offset..] else &.{};
            self.direct_tx_slice = null;
            self.tx_sent_offset = 0;
            if (remaining.len > 0) {
                try self.tx_buf.appendSlice(self.allocator, remaining);
            }
        }

        if (self.tx_buf.items.len == 0 and (self.inline_tx_len + data.len) <= self.inline_tx.len) {
            @memcpy(self.inline_tx[self.inline_tx_len .. self.inline_tx_len + data.len], data);
            self.inline_tx_len += @intCast(data.len);
        } else {
            if (self.inline_tx_len > 0) {
                try self.tx_buf.appendSlice(self.allocator, self.inline_tx[0..self.inline_tx_len]);
                self.inline_tx_len = 0;
            }
            try self.tx_buf.appendSlice(self.allocator, data);
        }
        return data.len;
    }

    /// 获取待发出的流数据切片
    pub fn getPendingTxData(self: *const Stream) []const u8 {
        if (self.direct_tx_slice) |dts| {
            if (self.tx_sent_offset >= dts.len) return &.{};
            return dts[self.tx_sent_offset..];
        }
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
        if (self.direct_tx_slice) |dts| {
            const avail = dts.len - @min(self.tx_sent_offset, dts.len);
            self.tx_sent_offset += @min(bytes, avail);
            if (self.tx_sent_offset >= dts.len) {
                self.tx_sent_offset = 0;
                self.direct_tx_slice = null;
            }
            return;
        }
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
        self.direct_rx_slice = null;
        self.direct_tx_slice = null;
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
test "stream: consumeRx releases only contiguous application-consumed bytes" {
    const testing = std.testing;
    const stream = try Stream.init(testing.allocator, 0);
    defer stream.deinit();
    try stream.ingestRxDataAtOffset(0, "abc", false);
    try stream.ingestRxDataAtOffset(5, "fg", true);
    try testing.expectError(error.InvalidConsume, stream.consumeRx(4));
    try stream.consumeRx(3);
    try testing.expectEqual(@as(u64, 3), stream.rx_bytes_consumed);
    try testing.expectEqual(@as(usize, 1), stream.buffered_chunks.items.len);
    try stream.ingestRxDataAtOffset(3, "de", false);
    try testing.expectEqualStrings("defg", stream.getRxData());
    try testing.expect(stream.fin_received);
    try stream.consumeRx(4);
    try testing.expectEqual(@as(u64, 7), stream.rx_bytes_consumed);
    try testing.expectEqual(@as(usize, 0), stream.getRxData().len);
}

test "stream: completed receive frees retained heap storage without losing final size" {
    const testing = std.testing;
    const stream = try Stream.init(testing.allocator, 0);
    defer stream.deinit();
    var bytes = [_]u8{42} ** 1024;
    try stream.ingestRxDataAtOffset(512, bytes[512..], true);
    try stream.ingestRxDataAtOffset(0, bytes[0..512], false);
    try testing.expect(stream.rx_buf.capacity > 0);
    try stream.consumeRx(1024);
    try testing.expectEqual(@as(usize, 0), stream.rx_buf.capacity);
    try testing.expectEqual(@as(?u64, 1024), stream.rx_final_size);
    try testing.expectError(error.FinalSizeViolation, stream.previewRxFlowControlDelta(1024, 1, false));
}

test "stream: StreamType parsing from ID" {
    try std.testing.expectEqual(StreamType.client_bidi, StreamType.fromId(0));
    try std.testing.expectEqual(StreamType.server_bidi, StreamType.fromId(1));
    try std.testing.expectEqual(StreamType.client_uni, StreamType.fromId(2));
    try std.testing.expectEqual(StreamType.server_uni, StreamType.fromId(3));
    try std.testing.expectEqual(StreamType.client_bidi, StreamType.fromId(4));
    try std.testing.expectEqual(StreamType.server_bidi, StreamType.fromId(5));
}

test "stream: Stream read write and FIN lifecycle" {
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

test "stream: Stream out of order reassembly buffer" {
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

test "stream: 乱序分段按 offset 升序入表，空洞一次补齐" {
    const allocator = std.testing.allocator;
    const stream = try Stream.init(allocator, 4);
    defer stream.deinit();

    // 乱序投递三段（留 0..4 的空洞），表必须始终升序 —— drain 的前缀扫描依赖这条不变式
    try stream.ingestRxDataAtOffset(8, "cccc", false);
    try stream.ingestRxDataAtOffset(12, "dddd", false);
    try stream.ingestRxDataAtOffset(4, "bbbb", false);

    const items = stream.buffered_chunks.items;
    try std.testing.expectEqual(@as(usize, 3), items.len);
    try std.testing.expectEqual(@as(u64, 4), items[0].offset);
    try std.testing.expectEqual(@as(u64, 8), items[1].offset);
    try std.testing.expectEqual(@as(u64, 12), items[2].offset);
    try std.testing.expectEqual(@as(usize, 12), stream.buffered_bytes);

    // 完全重复的分段被裁剪掉，不得再次入表（否则同一区间出现两个分段）
    try stream.ingestRxDataAtOffset(4, "bbbb", false);
    try std.testing.expectEqual(@as(usize, 3), stream.buffered_chunks.items.len);

    // 补上洞口：一次 drain 按升序连续消费全部三段
    try stream.ingestRxDataAtOffset(0, "aaaa", false);
    try std.testing.expectEqual(@as(u64, 16), stream.rx_contiguous_offset);
    try std.testing.expectEqual(@as(usize, 0), stream.buffered_chunks.items.len);
    try std.testing.expectEqual(@as(usize, 0), stream.buffered_bytes);

    var buf: [32]u8 = undefined;
    const n = stream.read(&buf);
    try std.testing.expectEqualStrings("aaaabbbbccccdddd", buf[0..n]);
}

test "stream: Stream flow control MAX_STREAM_DATA triggering" {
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

test "stream: receive flow control counts highest offset once and validates final size" {
    const stream = try Stream.init(std.testing.allocator, 0);
    defer stream.deinit();
    try stream.configureRxFlowControl(64, 64);

    try std.testing.expectEqual(@as(u64, 12), try stream.previewRxFlowControlDelta(8, 4, false));
    try stream.ingestRxDataAtOffset(8, "ijkl", false);
    try std.testing.expectEqual(@as(u64, 12), stream.rx_highest_offset);
    try std.testing.expectEqual(@as(u64, 0), try stream.previewRxFlowControlDelta(8, 4, false));
    try stream.ingestRxDataAtOffset(8, "ijkl", false);
    try std.testing.expectEqual(@as(u64, 2), try stream.previewRxFlowControlDelta(10, 4, false));
    try stream.ingestRxDataAtOffset(10, "klmn", false);
    try std.testing.expectEqual(@as(u64, 14), stream.rx_highest_offset);

    try std.testing.expectError(error.FinalSizeViolation, stream.previewRxFlowControlDelta(0, 13, true));
    try std.testing.expectEqual(@as(u64, 0), try stream.previewRxFlowControlDelta(14, 0, true));
    try stream.ingestRxDataAtOffset(14, "", true);
    try std.testing.expectEqual(@as(?u64, 14), stream.rx_final_size);
    try std.testing.expect(!stream.fin_received);
    try std.testing.expectError(error.FinalSizeViolation, stream.previewRxFlowControlDelta(14, 1, false));
    try std.testing.expectError(error.FinalSizeViolation, stream.previewRxFlowControlDelta(13, 0, true));
    try stream.ingestRxDataAtOffset(0, "abcdefgh", false);
    try std.testing.expect(stream.fin_received);
    try std.testing.expectEqual(@as(u64, 0), try stream.previewRxFlowControlDelta(0, 14, false));
    try std.testing.expectError(error.FlowControlViolation, stream.previewRxFlowControlDelta(64, 1, false));
    try std.testing.expectError(error.FlowControlViolation, stream.previewRxFlowControlDelta(std.math.maxInt(u64), 1, false));
}

test "stream: Stream write 不受伪造配额门控：整段缓冲，未发出的部分留在 tx_buf" {
    const allocator = std.testing.allocator;
    const stream = try Stream.init(allocator, 0);
    defer stream.deinit();

    // 300KB 大于旧的 256KB 常量门控：必须全量入缓冲，否则响应被静默截断
    const big = try allocator.alloc(u8, 300 * 1024);
    defer allocator.free(big);
    @memset(big, 0xAB);
    try std.testing.expectEqual(@as(usize, big.len), try stream.write(big));
    try std.testing.expectEqual(@as(usize, big.len), stream.getPendingTxData().len);

    // 单轮只吞掉一部分（模拟拥塞窗口/报文容量限制）时，剩余字节必须仍可续发
    stream.consumePendingTx(1024);
    try std.testing.expectEqual(@as(usize, big.len - 1024), stream.getPendingTxData().len);
}

test "stream: Stream hybrid inline buffer <= 256 bytes and > 256 bytes spillover" {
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

test "stream: Stream writeDirect zero-copy and fallback lifecycle" {
    const allocator = std.testing.allocator;
    const stream = try Stream.init(allocator, 0);
    defer stream.deinit();

    // 零拷贝直通写入静态切片
    const static_msg = "HTTP/3 200 OK Direct Slice Test Payload";
    try std.testing.expectEqual(static_msg.len, try stream.writeDirect(static_msg));
    try std.testing.expectEqual(@as(usize, 0), stream.tx_buf.items.len);
    try std.testing.expectEqual(@as(u16, 0), stream.inline_tx_len);
    try std.testing.expectEqualStrings(static_msg, stream.getPendingTxData());

    // 消费一部分后，剩余部分仍可见
    stream.consumePendingTx(7);
    try std.testing.expectEqualStrings(static_msg[7..], stream.getPendingTxData());

    // 当 direct_tx_slice 存在且再次进行标准 write 时，自动固化剩余数据并 append 新数据
    const more_data = " - Appended Tail";
    _ = try stream.write(more_data);
    try std.testing.expect(stream.direct_tx_slice == null);
    try std.testing.expectEqualStrings("200 OK Direct Slice Test Payload - Appended Tail", stream.getPendingTxData());
    stream.consumePendingTx(stream.getPendingTxData().len);
    try std.testing.expectEqual(@as(usize, 0), stream.getPendingTxData().len);
}
