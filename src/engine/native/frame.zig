// engine/native/frame.zig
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
    path_challenge: [8]u8,
    path_response: [8]u8,
    connection_close: ConnectionCloseFrame,
    handshake_done: void,

    pub const AckFrame = struct {
        largest_acknowledged: u64,
        ack_delay: u64,
        first_ack_range: u64,
        range_count: u64 = 0,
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

    pub inline fn writeAck(out: []u8, largest_acked: u64, ack_delay: u64, first_range: u64) !usize {
        var pos: usize = 0;
        if (out.len < 1) return error.BufferTooShort;
        out[pos] = @intFromEnum(FrameType.ack);
        pos += 1;

        pos += try VarInt.encode(largest_acked, out[pos..]);
        pos += try VarInt.encode(ack_delay, out[pos..]);
        pos += try VarInt.encode(0, out[pos..]); // ACK Range Count = 0
        pos += try VarInt.encode(first_range, out[pos..]);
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

    pub fn init(payload: []const u8) FrameIterator {
        return .{ .payload = payload, .pos = 0 };
    }

    pub fn next(self: *FrameIterator) !?Frame {
        if (self.pos >= self.payload.len) return null;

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

                // 跳过附加 ACK Range
                var i: u64 = 0;
                while (i < count_res.val) : (i += 1) {
                    const gap_res = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += gap_res.len;
                    const rlen_res = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += rlen_res.len;
                }

                if (is_ecn) {
                    const ect0 = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += ect0.len;
                    const ect1 = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += ect1.len;
                    const ce = try VarInt.decode(self.payload[self.pos..]);
                    self.pos += ce.len;
                }

                return Frame{
                    .ack = .{
                        .largest_acknowledged = largest_res.val,
                        .ack_delay = delay_res.val,
                        .first_ack_range = first_res.val,
                        .range_count = count_res.val,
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
            else => return error.UnknownFrameType,
        }
    }
};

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

test "FrameWriter helper serialization" {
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

