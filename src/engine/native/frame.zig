//! RFC 9000 第 19 章 QUIC 帧编解码。
// RFC 9000 第 19 章 QUIC 帧编解码器
//
// 职责：
//   - 支持全量 RFC 9000 规范核心帧编解码（PADDING, PING, ACK, CRYPTO, STREAM, CLOSE, etc.）
//   - 零堆分配、直接借用切片、边界严格防御
//   - 识别未知帧并分类为标准 Transport Error

const std = @import("std");
const packet = @import("packet.zig");
const VarInt = packet.VarInt;

pub const FrameType = enum(u64) {
    padding = 0x00,
    ping = 0x01,
    ack = 0x02,
    ack_ecn = 0x03,
    reset_stream = 0x04,
    stop_sending = 0x05,
    crypto = 0x06,
    new_token = 0x07,
    stream_base = 0x08,
    max_data = 0x10,
    max_stream_data = 0x11,
    max_streams_bidi = 0x12,
    max_streams_uni = 0x13,
    data_blocked = 0x14,
    stream_data_blocked = 0x15,
    streams_blocked_bidi = 0x16,
    streams_blocked_uni = 0x17,
    new_connection_id = 0x18,
    retire_connection_id = 0x19,
    path_challenge = 0x1a,
    path_response = 0x1b,
    connection_close_quic = 0x1c,
    connection_close_app = 0x1d,
    handshake_done = 0x1e,
    _,

    pub inline fn isStream(val: u64) bool {
        return val >= 0x08 and val <= 0x0f;
    }
};

pub const AckRange = struct {
    gap: u64,
    range_length: u64,
};
pub const MAX_ACK_RANGES: usize = 32;

/// 接收包号区间跟踪器。旧实现只记 largest_rx_pn，出向 ACK 恒为（P0-opt）
/// `writeAck(largest,0,0)`——一旦乱序/丢包，低于 largest 的已收包无法被确认，
/// 对端会白白重传。这里维护至多 MAX_ACK_RANGES 个「互不相邻」的闭区间（升序），
/// 生成带 gap 的完整 ACK。区间满时丢弃最小的区间（等价于暂不确认，对端重传即可，
/// 不影响正确性）。零堆分配，作为 PnSpace 的定长字段内嵌。
pub const RxPacketRanges = struct {
    low: [MAX_ACK_RANGES]u64 = undefined,
    high: [MAX_ACK_RANGES]u64 = undefined,
    len: usize = 0,

    pub fn reset(self: *RxPacketRanges) void {
        self.len = 0;
    }

    pub fn largest(self: *const RxPacketRanges) ?u64 {
        if (self.len == 0) return null;
        return self.high[self.len - 1];
    }

    /// 插入单个包号，并与相邻/重叠区间合并。包号 < 2^62，故 high+1、low-1 均不溢出。
    pub fn insert(self: *RxPacketRanges, pn: u64) void {
        var out_low: [MAX_ACK_RANGES]u64 = undefined;
        var out_high: [MAX_ACK_RANGES]u64 = undefined;
        var n: usize = 0;
        var lo = pn;
        var hi = pn;
        var i: usize = 0;
        // 完全低于 pn（且不相邻）的区间原样保留
        while (i < self.len and self.high[i] + 1 < pn) : (i += 1) {
            out_low[n] = self.low[i];
            out_high[n] = self.high[i];
            n += 1;
        }
        // 吸收与 pn 相邻或重叠的区间（可能连带扩展 hi，从而继续吸收）
        while (i < self.len and self.low[i] <= hi + 1) : (i += 1) {
            if (self.low[i] < lo) lo = self.low[i];
            if (self.high[i] > hi) hi = self.high[i];
        }
        // 落入合并后的新区间
        if (n < MAX_ACK_RANGES) {
            out_low[n] = lo;
            out_high[n] = hi;
            n += 1;
        } else {
            // 容量已满且无法向下合并：丢弃一个最低区间为新增腾位（保持升序尾部）
            std.mem.copyForwards(u64, out_low[0 .. n - 1], out_low[1..n]);
            std.mem.copyForwards(u64, out_high[0 .. n - 1], out_high[1..n]);
            out_low[n - 1] = lo;
            out_high[n - 1] = hi;
        }
        // 复制剩余更高区间（正常情况下都放得下）
        while (i < self.len and n < MAX_ACK_RANGES) : (i += 1) {
            out_low[n] = self.low[i];
            out_high[n] = self.high[i];
            n += 1;
        }
        self.low = out_low;
        self.high = out_high;
        self.len = n;
    }

    /// 生成完整 ACK 帧（含 gap 区间）。ack_delay 语义沿用调用方现值（当前为 0）。
    /// 返回写入字节数；len==0 时不应调用（调用方以 largest()!=null 守卫）。
    pub fn writeAck(self: *const RxPacketRanges, out: []u8, ack_delay: u64) !usize {
        std.debug.assert(self.len != 0);
        var ranges: [MAX_ACK_RANGES]AckRange = undefined;
        var count: usize = 0;
        // 自最高区间向下编码：first_range 覆盖最高区间，其余以 (gap, range_length) 表示
        var prev_low = self.low[self.len - 1];
        var i = self.len - 1;
        while (i > 0) {
            i -= 1;
            if (prev_low < 2) break; // 低于 pkt 2 无法再编码 gap
            const cur_high = self.high[i];
            const cur_low = self.low[i];
            ranges[count] = .{ .gap = prev_low - cur_high - 2, .range_length = cur_high - cur_low };
            count += 1;
            prev_low = cur_low;
        }
        const top = self.high[self.len - 1];
        const first_range = top - self.low[self.len - 1];
        // 自适应退化：缓冲不够时逐个丢弃最低位的 gap 区间（最高区间始终经
        // first_range 表达），保证只要有 ~19B 就必定能写下一个合法 ACK，
        // 从而使各调用点不会因 ACK 长度而失败。未确认的低包对端会重传。
        var k: usize = count;
        while (true) {
            if (FrameWriter.writeAckRanges(out, top, ack_delay, first_range, ranges[0..k])) |n| {
                return n;
            } else |err| switch (err) {
                error.BufferTooShort => {
                    if (k == 0) return err;
                    k -= 1;
                },
                else => return err,
            }
        }
    }
};

pub const Frame = union(enum) {
    padding: void,
    ping: void,
    ack: AckFrame,
    reset_stream: ResetStreamFrame,
    stop_sending: StopSendingFrame,
    crypto: CryptoFrame,
    new_token: []const u8,
    stream: StreamFrame,
    max_data: u64,
    max_stream_data: struct { stream_id: i64, max_data: u64 },
    max_streams: struct { is_bidi: bool, max_streams: u64 },
    data_blocked: u64,
    stream_data_blocked: struct { stream_id: i64, stream_data_limit: u64 },
    streams_blocked: struct { is_bidi: bool, stream_limit: u64 },
    new_connection_id: NewConnectionIdFrame,
    retire_connection_id: u64,
    path_challenge: [8]u8,
    path_response: [8]u8,
    connection_close: ConnectionCloseFrame,
    handshake_done: void,

    pub const AckFrame = struct {
        largest_acknowledged: u64,
        ack_delay: u64,
        first_ack_range: u64,
        ranges: []const AckRange = &.{},
        ecn: ?struct { ect0: u64, ect1: u64, ecn_ce: u64 } = null,
    };

    pub const ResetStreamFrame = struct {
        stream_id: i64,
        app_error_code: u64,
        final_size: u64,
    };

    pub const StopSendingFrame = struct {
        stream_id: i64,
        app_error_code: u64,
    };

    pub const CryptoFrame = struct {
        offset: u64,
        data: []const u8,
    };

    pub const NewConnectionIdFrame = struct {
        sequence: u64,
        retire_prior_to: u64,
        connection_id: []const u8,
        reset_token: [16]u8,
    };

    pub const StreamFrame = struct {
        stream_id: i64,
        offset: u64 = 0,
        data: []const u8,
        fin: bool = false,
    };

    pub const ConnectionCloseFrame = struct {
        is_app: bool,
        error_code: u64,
        frame_type: ?u64 = null,
        reason_phrase: []const u8 = &.{},
    };
};

pub const FrameWriter = struct {
    pub inline fn writePadding(out: []u8, count: usize) !usize {
        if (out.len < count) return error.BufferTooShort;
        @memset(out[0..count], 0);
        return count;
    }

    pub inline fn writePing(out: []u8) !usize {
        if (out.len < 1) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.ping);
        return 1;
    }

    pub inline fn writePathChallenge(out: []u8, data: [8]u8) !usize {
        if (out.len < 9) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.path_challenge);
        @memcpy(out[1..9], &data);
        return 9;
    }

    pub inline fn writePathResponse(out: []u8, data: [8]u8) !usize {
        if (out.len < 9) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.path_response);
        @memcpy(out[1..9], &data);
        return 9;
    }

    pub inline fn writeAck(out: []u8, largest_acked: u64, ack_delay: u64, first_range: u64) !usize {
        return writeAckRanges(out, largest_acked, ack_delay, first_range, &.{});
    }

    pub fn writeAckRanges(out: []u8, largest_acked: u64, ack_delay: u64, first_range: u64, ranges: []const AckRange) !usize {
        if (ranges.len > MAX_ACK_RANGES or first_range > largest_acked) return error.InvalidAckRange;
        var lower = largest_acked - first_range;
        for (ranges) |range| {
            if (lower < 2 or range.gap > lower - 2) return error.InvalidAckRange;
            const upper = lower - range.gap - 2;
            if (range.range_length > upper) return error.InvalidAckRange;
            lower = upper - range.range_length;
        }
        var pos: usize = 0;
        if (out.len < 1) return error.BufferTooShort;
        out[pos] = @intFromEnum(FrameType.ack);
        pos += 1;

        pos += try VarInt.encode(largest_acked, out[pos..]);
        pos += try VarInt.encode(ack_delay, out[pos..]);
        pos += try VarInt.encode(ranges.len, out[pos..]);
        pos += try VarInt.encode(first_range, out[pos..]);
        for (ranges) |range| {
            pos += try VarInt.encode(range.gap, out[pos..]);
            pos += try VarInt.encode(range.range_length, out[pos..]);
        }
        return pos;
    }

    pub inline fn writeCrypto(out: []u8, offset: u64, data: []const u8) !usize {
        var pos: usize = 0;
        if (out.len < 1) return error.BufferTooShort;
        out[pos] = @intFromEnum(FrameType.crypto);
        pos += 1;

        pos += try VarInt.encode(offset, out[pos..]);
        pos += try VarInt.encode(data.len, out[pos..]);
        if (out.len < pos + data.len) return error.BufferTooShort;
        @memcpy(out[pos .. pos + data.len], data);
        pos += data.len;
        return pos;
    }

    pub inline fn writeStream(out: []u8, stream_id: i64, offset: u64, data: []const u8, fin: bool) !usize {
        var pos: usize = 0;
        if (out.len < 1) return error.BufferTooShort;

        const has_off = (offset > 0);
        const has_len = true; // 总是写长度以支持报文合并与填充
        var ft: u8 = 0x08;
        if (has_off) ft |= 0x04;
        if (has_len) ft |= 0x02;
        if (fin) ft |= 0x01;
        out[pos] = ft;
        pos += 1;

        pos += try VarInt.encode(@bitCast(stream_id), out[pos..]);
        if (has_off) {
            pos += try VarInt.encode(offset, out[pos..]);
        }
        pos += try VarInt.encode(data.len, out[pos..]);
        if (out.len < pos + data.len) return error.BufferTooShort;
        @memcpy(out[pos .. pos + data.len], data);
        pos += data.len;
        return pos;
    }

    pub fn writeRetireConnectionId(out: []u8, sequence: u64) !usize {
        if (out.len == 0) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.retire_connection_id);
        return 1 + try VarInt.encode(sequence, out[1..]);
    }

    pub fn writeMaxData(out: []u8, limit: u64) !usize {
        if (out.len < 1) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.max_data);
        return 1 + try VarInt.encode(limit, out[1..]);
    }

    pub fn writeResetStream(out: []u8, stream_id: u64, code: u64, final_size: u64) !usize {
        if (out.len == 0) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.reset_stream);
        var pos: usize = 1;
        pos += try VarInt.encode(stream_id, out[pos..]);
        pos += try VarInt.encode(code, out[pos..]);
        pos += try VarInt.encode(final_size, out[pos..]);
        return pos;
    }

    pub fn writeStopSending(out: []u8, stream_id: u64, code: u64) !usize {
        if (out.len == 0) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.stop_sending);
        var pos: usize = 1;
        pos += try VarInt.encode(stream_id, out[pos..]);
        pos += try VarInt.encode(code, out[pos..]);
        return pos;
    }

    pub fn writeMaxStreamData(out: []u8, stream_id: i64, limit: u64) !usize {
        if (stream_id < 0 or @as(u64, @intCast(stream_id)) > VarInt.MAX) return error.InvalidStreamId;
        if (out.len < 1) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.max_stream_data);
        var pos: usize = 1;
        pos += try VarInt.encode(@intCast(stream_id), out[pos..]);
        pos += try VarInt.encode(limit, out[pos..]);
        return pos;
    }

    pub fn writeMaxStreams(out: []u8, is_bidi: bool, limit: u64) !usize {
        // RFC 9000 §19.11：流数量限制为 2^60。
        if (limit > (1 << 60)) return error.InvalidStreamLimit;
        if (out.len < 1) return error.BufferTooShort;
        out[0] = @intCast(@intFromEnum(if (is_bidi) FrameType.max_streams_bidi else FrameType.max_streams_uni));
        return 1 + try VarInt.encode(limit, out[1..]);
    }

    pub inline fn writeHandshakeDone(out: []u8) !usize {
        if (out.len < 1) return error.BufferTooShort;
        out[0] = @intFromEnum(FrameType.handshake_done);
        return 1;
    }

    pub inline fn writeConnectionClose(out: []u8, is_app: bool, error_code: u64, frame_type: ?u64, reason: []const u8) !usize {
        var pos: usize = 0;
        if (out.len < 1) return error.BufferTooShort;
        out[pos] = if (is_app) @intFromEnum(FrameType.connection_close_app) else @intFromEnum(FrameType.connection_close_quic);
        pos += 1;

        pos += try VarInt.encode(error_code, out[pos..]);
        if (!is_app) {
            pos += try VarInt.encode(frame_type orelse 0, out[pos..]);
        }
        pos += try VarInt.encode(reason.len, out[pos..]);
        if (out.len < pos + reason.len) return error.BufferTooShort;
        @memcpy(out[pos .. pos + reason.len], reason);
        pos += reason.len;
        return pos;
    }
};

/// 顺序迭代已解密有效载荷中的 QUIC 帧
pub const FrameIterator = struct {
    payload: []const u8,
    pos: usize = 0,
    ack_ranges_scratch: [MAX_ACK_RANGES]AckRange = undefined,

    pub fn init(payload: []const u8) FrameIterator {
        return .{ .payload = payload, .pos = 0 };
    }

    pub fn next(self: *FrameIterator) !?Frame {
        if (self.pos >= self.payload.len) return null;

        // P0-opt: 快速跳过全部连续的 PADDING (0x00) 字节，避免逐字节解析 VarInt 与 switch 分支
        if (self.payload[self.pos] == 0) {
            self.pos += 1;
            while (self.pos + 8 <= self.payload.len) {
                if (std.mem.readInt(u64, self.payload[self.pos..][0..8], .native) == 0) {
                    self.pos += 8;
                } else {
                    break;
                }
            }
            while (self.pos < self.payload.len and self.payload[self.pos] == 0) {
                self.pos += 1;
            }
            return Frame{ .padding = {} };
        }

        const ft_res = try VarInt.decode(self.payload[self.pos..]);
        self.pos += ft_res.len;
        const ft_val = ft_res.val;

        if (FrameType.isStream(ft_val)) {
            // STREAM 帧：0b00001OFF (bit 2: OFF, bit 1: LEN, bit 0: FIN)
            const has_off = (ft_val & 0x04) != 0;
            const has_len = (ft_val & 0x02) != 0;
            const is_fin = (ft_val & 0x01) != 0;

            const sid_res = try VarInt.decode(self.payload[self.pos..]);
            self.pos += sid_res.len;

            var offset: u64 = 0;
            if (has_off) {
                const off_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += off_res.len;
                offset = off_res.val;
            }

            var length: usize = undefined;
            if (has_len) {
                const len_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += len_res.len;
                length = @intCast(len_res.val);
                if (self.pos + length > self.payload.len) return error.BufferTooShort;
            } else {
                length = self.payload.len - self.pos;
            }

            const data = self.payload[self.pos .. self.pos + length];
            self.pos += length;

            return Frame{
                .stream = .{
                    .stream_id = @bitCast(sid_res.val),
                    .offset = offset,
                    .data = data,
                    .fin = is_fin,
                },
            };
        }

        switch (@as(FrameType, @enumFromInt(ft_val))) {
            .padding => return Frame{ .padding = {} },
            .ping => return Frame{ .ping = {} },
            .crypto => {
                const off_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += off_res.len;
                const len_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += len_res.len;
                const length: usize = @intCast(len_res.val);
                if (self.pos + length > self.payload.len) return error.BufferTooShort;
                const data = self.payload[self.pos .. self.pos + length];
                self.pos += length;
                return Frame{ .crypto = .{ .offset = off_res.val, .data = data } };
            },
            .ack, .ack_ecn => {
                const is_ecn = (ft_val == @intFromEnum(FrameType.ack_ecn));
                const largest_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += largest_res.len;
                const delay_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += delay_res.len;
                const count_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += count_res.len;
                const first_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += first_res.len;

                if (first_res.val > largest_res.val or count_res.val > MAX_ACK_RANGES) return error.InvalidAckRange;
                var extra_ranges: []const AckRange = &.{};
                if (count_res.val > 0) {
                    var lower = largest_res.val - first_res.val;
                    var i: u64 = 0;
                    while (i < count_res.val) : (i += 1) {
                        const gap_res = try VarInt.decode(self.payload[self.pos..]);
                        self.pos += gap_res.len;
                        const rlen_res = try VarInt.decode(self.payload[self.pos..]);
                        self.pos += rlen_res.len;
                        if (lower < 2 or gap_res.val > lower - 2) return error.InvalidAckRange;
                        const upper = lower - gap_res.val - 2;
                        if (rlen_res.val > upper) return error.InvalidAckRange;
                        lower = upper - rlen_res.val;
                        self.ack_ranges_scratch[@intCast(i)] = .{ .gap = gap_res.val, .range_length = rlen_res.val };
                    }
                    extra_ranges = self.ack_ranges_scratch[0..@intCast(count_res.val)];
                }

                var ecn: @FieldType(Frame.AckFrame, "ecn") = null;
                if (is_ecn) {
                    const ect0 = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += ect0.len;
                    const ect1 = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += ect1.len;
                    const ce = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += ce.len;
                    ecn = .{ .ect0 = ect0.val, .ect1 = ect1.val, .ecn_ce = ce.val };
                }

                return Frame{
                    .ack = .{
                        .largest_acknowledged = largest_res.val,
                        .ack_delay = delay_res.val,
                        .first_ack_range = first_res.val,
                        .ranges = extra_ranges,
                        .ecn = ecn,
                    },
                };
            },
            .reset_stream => {
                const sid = try VarInt.decode(self.payload[self.pos..]);
                self.pos += sid.len;
                const err = try VarInt.decode(self.payload[self.pos..]);
                self.pos += err.len;
                const fsize = try VarInt.decode(self.payload[self.pos..]);
                self.pos += fsize.len;
                return Frame{
                    .reset_stream = .{
                        .stream_id = @bitCast(sid.val),
                        .app_error_code = err.val,
                        .final_size = fsize.val,
                    },
                };
            },
            .stop_sending => {
                const sid = try VarInt.decode(self.payload[self.pos..]);
                self.pos += sid.len;
                const err = try VarInt.decode(self.payload[self.pos..]);
                self.pos += err.len;
                return Frame{
                    .stop_sending = .{
                        .stream_id = @bitCast(sid.val),
                        .app_error_code = err.val,
                    },
                };
            },
            .max_data => {
                const md = try VarInt.decode(self.payload[self.pos..]);
                self.pos += md.len;
                return Frame{ .max_data = md.val };
            },
            .max_stream_data => {
                const sid = try VarInt.decode(self.payload[self.pos..]);
                self.pos += sid.len;
                const md = try VarInt.decode(self.payload[self.pos..]);
                self.pos += md.len;
                return Frame{ .max_stream_data = .{ .stream_id = @bitCast(sid.val), .max_data = md.val } };
            },
            .max_streams_bidi, .max_streams_uni => {
                const limit = try VarInt.decode(self.payload[self.pos..]);
                self.pos += limit.len;
                if (limit.val > (1 << 60)) return error.InvalidStreamLimit;
                return Frame{ .max_streams = .{
                    .is_bidi = ft_val == @intFromEnum(FrameType.max_streams_bidi),
                    .max_streams = limit.val,
                } };
            },
            .new_connection_id => {
                const sequence = try VarInt.decode(self.payload[self.pos..]);
                self.pos += sequence.len;
                const retire = try VarInt.decode(self.payload[self.pos..]);
                self.pos += retire.len;
                if (retire.val > sequence.val) return error.InvalidConnectionIdFrame;
                if (self.pos >= self.payload.len) return error.BufferTooShort;
                const cid_len: usize = self.payload[self.pos];
                self.pos += 1;
                if (cid_len == 0 or cid_len > 20) return error.InvalidConnectionIdFrame;
                if (self.payload.len - self.pos < cid_len + 16) return error.BufferTooShort;
                const cid = self.payload[self.pos..][0..cid_len];
                self.pos += cid_len;
                const token = self.payload[self.pos..][0..16].*;
                self.pos += 16;
                return Frame{ .new_connection_id = .{
                    .sequence = sequence.val,
                    .retire_prior_to = retire.val,
                    .connection_id = cid,
                    .reset_token = token,
                } };
            },
            .retire_connection_id => {
                const sequence = try VarInt.decode(self.payload[self.pos..]);
                self.pos += sequence.len;
                return Frame{ .retire_connection_id = sequence.val };
            },
            .path_challenge, .path_response => {
                if (self.payload.len - self.pos < 8) return error.BufferTooShort;
                const token = self.payload[self.pos..][0..8].*;
                self.pos += 8;
                return if (ft_val == @intFromEnum(FrameType.path_challenge))
                    Frame{ .path_challenge = token }
                else
                    Frame{ .path_response = token };
            },
            .connection_close_quic, .connection_close_app => {
                const is_app = (ft_val == @intFromEnum(FrameType.connection_close_app));
                const err_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += err_res.len;

                var trigger_ft: ?u64 = null;
                if (!is_app) {
                    const tft_res = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += tft_res.len;
                    trigger_ft = tft_res.val;
                }

                const rlen_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += rlen_res.len;
                const rlen: usize = @intCast(rlen_res.val);
                if (self.pos + rlen > self.payload.len) return error.BufferTooShort;
                const reason = self.payload[self.pos .. self.pos + rlen];
                self.pos += rlen;

                return Frame{
                    .connection_close = .{
                        .is_app = is_app,
                        .error_code = err_res.val,
                        .frame_type = trigger_ft,
                        .reason_phrase = reason,
                    },
                };
            },
            .handshake_done => return Frame{ .handshake_done = {} },
            .new_token => {
                const len_res = try VarInt.decode(self.payload[self.pos..]);
                self.pos += len_res.len;
                const token_len: usize = @intCast(len_res.val);
                if (self.pos + token_len > self.payload.len) return error.BufferTooShort;
                const token = self.payload[self.pos .. self.pos + token_len];
                self.pos += token_len;
                return Frame{ .new_token = token };
            },
            else => return error.UnknownFrameType,
        }
    }
};

test "frame: NEW_CONNECTION_ID parsing validates boundaries and preserves following frames" {
    const wire = [_]u8{ 0x18, 1, 0, 2, 0xaa, 0xbb } ++ [_]u8{0x42} ** 16 ++ [_]u8{0x01};
    var iter = FrameIterator.init(&wire);
    const frame = (try iter.next()).?.new_connection_id;
    try std.testing.expectEqual(@as(u64, 1), frame.sequence);
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, frame.connection_id);
    try std.testing.expectEqualSlices(u8, &([_]u8{0x42} ** 16), &frame.reset_token);
    try std.testing.expect((try iter.next()).? == .ping);
    var bad_retire = FrameIterator.init(&.{ 0x18, 1, 2, 1 });
    try std.testing.expectError(error.InvalidConnectionIdFrame, bad_retire.next());
    var bad_length = FrameIterator.init(&.{ 0x18, 1, 0, 0 });
    try std.testing.expectError(error.InvalidConnectionIdFrame, bad_length.next());
    var truncated = FrameIterator.init(wire[0 .. wire.len - 2]);
    try std.testing.expectError(error.BufferTooShort, truncated.next());
    var retire = FrameIterator.init(&.{ 0x19, 1 });
    try std.testing.expectEqual(@as(u64, 1), (try retire.next()).?.retire_connection_id);
}

test "frame: ACK multiple ranges and ECN are retained, invalid ranges are rejected" {
    const testing = std.testing;
    const ranges = [_]AckRange{ .{ .gap = 1, .range_length = 2 }, .{ .gap = 0, .range_length = 1 } };
    var buf: [64]u8 = undefined;
    const len = try FrameWriter.writeAckRanges(&buf, 20, 3, 1, &ranges);
    var iter = FrameIterator.init(buf[0..len]);
    const ack = (try iter.next()).?.ack;
    try testing.expectEqual(@as(usize, 2), ack.ranges.len);
    try testing.expectEqualDeep(ranges[0], ack.ranges[0]);
    try testing.expectEqualDeep(ranges[1], ack.ranges[1]);
    try testing.expectEqual(@as(?Frame, null), try iter.next());

    try testing.expectError(error.InvalidAckRange, FrameWriter.writeAckRanges(&buf, 1, 0, 2, &.{}));
    try testing.expectError(error.InvalidAckRange, FrameWriter.writeAckRanges(&buf, 3, 0, 0, &.{.{ .gap = 2, .range_length = 0 }}));
    var malformed = [_]u8{ 0x02, 3, 0, 1, 0, 2, 0 };
    iter = FrameIterator.init(&malformed);
    try testing.expectError(error.InvalidAckRange, iter.next());

    const too_many = [_]u8{ 0x02, 63, 0, MAX_ACK_RANGES + 1, 0 };
    iter = FrameIterator.init(&too_many);
    try testing.expectError(error.InvalidAckRange, iter.next());

    const ecn_wire = [_]u8{ 0x03, 4, 0, 0, 0, 7, 8, 9 };
    iter = FrameIterator.init(&ecn_wire);
    try testing.expectEqual(@as(u64, 9), (try iter.next()).?.ack.ecn.?.ecn_ce);
}

test "Frame serialization & parsing roundtrip: PING, CRYPTO, STREAM, ACK" {
    const testing = std.testing;

    // 构造 payload: PING + CRYPTO(offset=0, len=4, data="HELO") + STREAM(id=4, off=10, len=3, fin=true, data="BYE")
    var buf: [128]u8 = undefined;
    var pos: usize = 0;

    // PING
    buf[pos] = @intFromEnum(FrameType.ping);
    pos += 1;

    // CRYPTO: 0x06 + off=0 + len=4 + "HELO"
    buf[pos] = @intFromEnum(FrameType.crypto);
    pos += 1;
    pos += try VarInt.encode(0, buf[pos..]);
    pos += try VarInt.encode(4, buf[pos..]);
    @memcpy(buf[pos .. pos + 4], "HELO");
    pos += 4;

    // STREAM: 0x08 | OFF(4) | LEN(2) | FIN(1) = 0x0f
    buf[pos] = 0x0f;
    pos += 1;
    pos += try VarInt.encode(4, buf[pos..]); // sid = 4
    pos += try VarInt.encode(10, buf[pos..]); // off = 10
    pos += try VarInt.encode(3, buf[pos..]); // len = 3
    @memcpy(buf[pos .. pos + 3], "BYE");
    pos += 3;

    // 解析并断言
    var iter = FrameIterator.init(buf[0..pos]);

    const f1 = (try iter.next()).?;
    try testing.expect(f1 == .ping);

    const f2 = (try iter.next()).?;
    switch (f2) {
        .crypto => |cf| {
            try testing.expectEqual(@as(u64, 0), cf.offset);
            try testing.expectEqualSlices(u8, "HELO", cf.data);
        },
        else => unreachable,
    }

    const f3 = (try iter.next()).?;
    switch (f3) {
        .stream => |sf| {
            try testing.expectEqual(@as(i64, 4), sf.stream_id);
            try testing.expectEqual(@as(u64, 10), sf.offset);
            try testing.expectEqualSlices(u8, "BYE", sf.data);
            try testing.expect(sf.fin);
        },
        else => unreachable,
    }

    try testing.expectEqual(@as(?Frame, null), try iter.next());
}

test "frame: FrameWriter helper serialization" {
    const testing = std.testing;
    var buf: [256]u8 = undefined;
    var pos: usize = 0;

    pos += try FrameWriter.writePing(buf[pos..]);
    pos += try FrameWriter.writeAck(buf[pos..], 100, 2, 0);
    pos += try FrameWriter.writeCrypto(buf[pos..], 0, "TLS_DATA");
    pos += try FrameWriter.writeStream(buf[pos..], 4, 0, "H3_DATA", true);
    pos += try FrameWriter.writeHandshakeDone(buf[pos..]);

    var iter = FrameIterator.init(buf[0..pos]);
    const f1 = (try iter.next()).?;
    try testing.expect(f1 == .ping);

    const f2 = (try iter.next()).?;
    switch (f2) {
        .ack => |af| {
            try testing.expectEqual(@as(u64, 100), af.largest_acknowledged);
            try testing.expectEqual(@as(u64, 2), af.ack_delay);
        },
        else => unreachable,
    }

    const f3 = (try iter.next()).?;
    switch (f3) {
        .crypto => |cf| {
            try testing.expectEqualSlices(u8, "TLS_DATA", cf.data);
        },
        else => unreachable,
    }

    const f4 = (try iter.next()).?;
    switch (f4) {
        .stream => |sf| {
            try testing.expectEqual(@as(i64, 4), sf.stream_id);
            try testing.expectEqualSlices(u8, "H3_DATA", sf.data);
            try testing.expect(sf.fin);
        },
        else => unreachable,
    }

    const f5 = (try iter.next()).?;
    try testing.expect(f5 == .handshake_done);

    try testing.expectEqual(@as(?Frame, null), try iter.next());
}

test "frame: MAX_DATA MAX_STREAM_DATA and MAX_STREAMS roundtrip and limits" {
    const testing = std.testing;
    var buf: [64]u8 = undefined;
    var pos: usize = 0;
    pos += try FrameWriter.writeMaxData(buf[pos..], 1000);
    pos += try FrameWriter.writeMaxStreamData(buf[pos..], 4, 2000);
    pos += try FrameWriter.writeMaxStreams(buf[pos..], true, 1 << 60);
    pos += try FrameWriter.writeMaxStreams(buf[pos..], false, 3);

    var iter = FrameIterator.init(buf[0..pos]);
    try testing.expectEqual(@as(u64, 1000), (try iter.next()).?.max_data);
    const stream_limit = (try iter.next()).?.max_stream_data;
    try testing.expectEqual(@as(i64, 4), stream_limit.stream_id);
    try testing.expectEqual(@as(u64, 2000), stream_limit.max_data);
    const bidi = (try iter.next()).?.max_streams;
    try testing.expect(bidi.is_bidi);
    try testing.expectEqual(@as(u64, 1 << 60), bidi.max_streams);
    const uni = (try iter.next()).?.max_streams;
    try testing.expect(!uni.is_bidi);
    try testing.expectEqual(@as(u64, 3), uni.max_streams);
    try testing.expectEqual(@as(?Frame, null), try iter.next());

    try testing.expectError(error.InvalidStreamLimit, FrameWriter.writeMaxStreams(&buf, true, (1 << 60) + 1));
    try testing.expectError(error.InvalidStreamId, FrameWriter.writeMaxStreamData(&buf, -1, 1));
    var malformed: [9]u8 = undefined;
    malformed[0] = @intFromEnum(FrameType.max_streams_uni);
    _ = try VarInt.encode((1 << 60) + 1, malformed[1..]);
    iter = FrameIterator.init(&malformed);
    try testing.expectError(error.InvalidStreamLimit, iter.next());
}

test "frame: PATH_CHALLENGE / PATH_RESPONSE roundtrip preserves the 8-byte token" {
    const testing = std.testing;
    const challenge = [8]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const response = [8]u8{ 8, 7, 6, 5, 4, 3, 2, 1 };
    var buf: [32]u8 = undefined;
    var pos: usize = 0;
    pos += try FrameWriter.writePathChallenge(buf[pos..], challenge);
    pos += try FrameWriter.writePathResponse(buf[pos..], response);

    var iter = FrameIterator.init(buf[0..pos]);
    const f1 = (try iter.next()).?;
    try testing.expectEqualSlices(u8, &challenge, &f1.path_challenge);
    const f2 = (try iter.next()).?;
    try testing.expectEqualSlices(u8, &response, &f2.path_response);
    try testing.expectEqual(@as(?Frame, null), try iter.next());

    // 缓冲区不足必须拒绝而不是写出半个 token。
    try testing.expectError(error.BufferTooShort, FrameWriter.writePathResponse(buf[0..8], response));
}
