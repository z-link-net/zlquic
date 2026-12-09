//! QUIC v1 报文头与包号编解码。
// QUIC v1 (RFC 9000) 报文头与包号编解码器
//
// 职责：
//   - VarInt 变长整数编解码（RFC 9000 §16）
//   - Packet Number 截断与重构算法（RFC 9000 Appendix A）
//   - Long Header / Short Header 序列化与反序列化
//   - Coalesced Packet 数据报合并分段解析
//   - 零堆分配、严格边界检查、Fail-Closed

const std = @import("std");
const trait = @import("../trait.zig");
pub const ConnectionId = trait.ConnectionId;

pub const QUIC_VERSION_V1: u32 = 0x00000001;
pub const MIN_INITIAL_PACKET_SIZE: usize = 1200;

pub const PacketType = enum(u8) {
    initial = 0x00,
    zero_rtt = 0x01,
    handshake = 0x02,
    retry = 0x03,
    one_rtt = 0x04,
    version_negotiation = 0x05,
};

/// RFC 9000 §16: 变长整数 VarInt
pub const VarInt = struct {
    pub const MAX: u64 = (1 << 62) - 1;

    pub inline fn encodedLen(val: u64) u8 {
        if (val <= 63) return 1;
        if (val <= 16383) return 2;
        if (val <= 1073741823) return 4;
        return 8;
    }

    pub inline fn encode(val: u64, out: []u8) !u8 {
        if (val > MAX) return error.ValueTooLarge;
        if (val <= 63) {
            if (out.len < 1) return error.BufferTooShort;
            out[0] = @intCast(val);
            return 1;
        } else if (val <= 16383) {
            if (out.len < 2) return error.BufferTooShort;
            out[0] = @as(u8, 0x40) | @as(u8, @intCast((val >> 8) & 0x3f));
            out[1] = @intCast(val & 0xff);
            return 2;
        } else if (val <= 1073741823) {
            if (out.len < 4) return error.BufferTooShort;
            out[0] = @as(u8, 0x80) | @as(u8, @intCast((val >> 24) & 0x3f));
            out[1] = @intCast((val >> 16) & 0xff);
            out[2] = @intCast((val >> 8) & 0xff);
            out[3] = @intCast(val & 0xff);
            return 4;
        } else {
            if (out.len < 8) return error.BufferTooShort;
            out[0] = @as(u8, 0xc0) | @as(u8, @intCast((val >> 56) & 0x3f));
            out[1] = @intCast((val >> 48) & 0xff);
            out[2] = @intCast((val >> 40) & 0xff);
            out[3] = @intCast((val >> 32) & 0xff);
            out[4] = @intCast((val >> 24) & 0xff);
            out[5] = @intCast((val >> 16) & 0xff);
            out[6] = @intCast((val >> 8) & 0xff);
            out[7] = @intCast(val & 0xff);
            return 8;
        }
    }

    pub inline fn decode(bytes: []const u8) !struct { val: u64, len: u8 } {
        if (bytes.len == 0) return error.BufferTooShort;
        const prefix = bytes[0] >> 6;
        const length: u8 = @as(u8, 1) << @intCast(prefix);
        if (bytes.len < length) return error.BufferTooShort;

        var val: u64 = bytes[0] & 0x3f;
        for (bytes[1..length]) |b| {
            val = (val << 8) | b;
        }
        return .{ .val = val, .len = length };
    }
};

/// RFC 9000 Appendix A: 包号截断恢复算法
pub const PacketNumber = struct {
    pub inline fn decode(largest_acked: u64, truncated_pn: u64, pn_nbits: u8) u64 {
        const expected_pn = largest_acked + 1;
        const pn_win: u64 = @as(u64, 1) << @intCast(pn_nbits);
        const pn_hwin = pn_win / 2;
        const pn_mask = pn_win - 1;
        const candidate_pn = (expected_pn & ~pn_mask) | truncated_pn;

        if (candidate_pn + pn_hwin <= expected_pn and candidate_pn + pn_win < (@as(u64, 1) << 62)) {
            return candidate_pn + pn_win;
        }
        if (candidate_pn > expected_pn + pn_hwin and candidate_pn >= pn_win) {
            return candidate_pn - pn_win;
        }
        return candidate_pn;
    }

    pub inline fn encode(pn: u64, largest_acked: ?u64) struct { val: u64, len: u8 } {
        const num_unacked = if (largest_acked) |la| pn - la else pn + 1;
        if (num_unacked < (1 << 7)) {
            return .{ .val = pn & 0xff, .len = 1 };
        } else if (num_unacked < (1 << 14)) {
            return .{ .val = pn & 0xffff, .len = 2 };
        } else if (num_unacked < (1 << 22)) {
            return .{ .val = pn & 0xffffff, .len = 3 };
        } else {
            return .{ .val = pn & 0xffffffff, .len = 4 };
        }
    }
};

pub const Header = union(enum) {
    long_header: LongHeader,
    short_header: ShortHeader,

    pub const LongHeader = struct {
        first_byte: u8,
        packet_type: PacketType,
        version: u32,
        dcid: ConnectionId,
        scid: ConnectionId,
        token: []const u8 = &.{},
        payload_length: u64 = 0,
        packet_number: u64 = 0,
        pn_len: u8 = 0,
        header_len: usize = 0,
    };

    pub const ShortHeader = struct {
        first_byte: u8,
        spin_bit: bool = false,
        key_phase: bool = false,
        dcid: ConnectionId,
        packet_number: u64 = 0,
        pn_len: u8 = 0,
        header_len: usize = 0,
    };

    /// 探测报文头类型
    pub inline fn isLongHeader(first_byte: u8) bool {
        return (first_byte & 0x80) != 0;
    }

    /// 提取未去保护前报文的长包头基础信息（不推进解密）
    pub fn parseRaw(raw: []const u8, short_dcid_len: u8) !Header {
        if (raw.len == 0) return error.BufferTooShort;
        const first_byte = raw[0];

        if (isLongHeader(first_byte)) {
            if ((first_byte & 0x40) == 0) return error.InvalidFixedBit;
            if (raw.len < 5) return error.BufferTooShort;
            const version = std.mem.readInt(u32, raw[1..5], .big);

            if (version == 0) {
                // 版本协商
                if (raw.len < 7) return error.BufferTooShort;
                const dcid_len = raw[5];
                var pos: usize = 6;
                if (raw.len < pos + dcid_len + 1) return error.BufferTooShort;
                const dcid = ConnectionId.init(raw[pos .. pos + dcid_len]);
                pos += dcid_len;
                const scid_len = raw[pos];
                pos += 1;
                if (raw.len < pos + scid_len) return error.BufferTooShort;
                const scid = ConnectionId.init(raw[pos .. pos + scid_len]);
                pos += scid_len;

                return Header{
                    .long_header = .{
                        .first_byte = first_byte,
                        .packet_type = .version_negotiation,
                        .version = 0,
                        .dcid = dcid,
                        .scid = scid,
                        .header_len = pos,
                    },
                };
            }

            const raw_type = (first_byte >> 4) & 0x03;
            const pkt_type: PacketType = switch (raw_type) {
                0 => .initial,
                1 => .zero_rtt,
                2 => .handshake,
                3 => .retry,
                else => unreachable,
            };

            var pos: usize = 5;
            if (raw.len <= pos) return error.BufferTooShort;
            const dcid_len = raw[pos];
            pos += 1;
            if (dcid_len > 20 or raw.len < pos + dcid_len) return error.InvalidConnectionIdLength;
            const dcid = ConnectionId.init(raw[pos .. pos + dcid_len]);
            pos += dcid_len;

            if (raw.len <= pos) return error.BufferTooShort;
            const scid_len = raw[pos];
            pos += 1;
            if (scid_len > 20 or raw.len < pos + scid_len) return error.InvalidConnectionIdLength;
            const scid = ConnectionId.init(raw[pos .. pos + scid_len]);
            pos += scid_len;

            var token: []const u8 = &.{};
            if (pkt_type == .initial) {
                const token_len_res = try VarInt.decode(raw[pos..]);
                pos += token_len_res.len;
                if (raw.len < pos + token_len_res.val) return error.BufferTooShort;
                token = raw[pos .. pos + @as(usize, @intCast(token_len_res.val))];
                pos += @intCast(token_len_res.val);
            }

            var payload_len: u64 = 0;
            if (pkt_type != .retry) {
                const len_res = try VarInt.decode(raw[pos..]);
                pos += len_res.len;
                payload_len = len_res.val;
            }

            return Header{
                .long_header = .{
                    .first_byte = first_byte,
                    .packet_type = pkt_type,
                    .version = version,
                    .dcid = dcid,
                    .scid = scid,
                    .token = token,
                    .payload_length = payload_len,
                    .header_len = pos,
                },
            };
        } else {
            // 短头（1-RTT）
            if ((first_byte & 0x40) == 0) return error.InvalidFixedBit;
            const spin = (first_byte & 0x20) != 0;
            const key_phase = (first_byte & 0x04) != 0;

            if (raw.len < 1 + @as(usize, short_dcid_len)) return error.BufferTooShort;
            const dcid = ConnectionId.init(raw[1 .. 1 + short_dcid_len]);
            const pos = 1 + short_dcid_len;

            return Header{
                .short_header = .{
                    .first_byte = first_byte,
                    .spin_bit = spin,
                    .key_phase = key_phase,
                    .dcid = dcid,
                    .header_len = pos,
                },
            };
        }
    }
};

test "packet: VarInt RFC 9000 §16 roundtrip and limits" {
    const testing = std.testing;
    var buf: [8]u8 = undefined;

    // 1 字节上限（63）
    const len1 = try VarInt.encode(63, &buf);
    try testing.expectEqual(@as(u8, 1), len1);
    const dec1 = try VarInt.decode(buf[0..len1]);
    try testing.expectEqual(@as(u64, 63), dec1.val);

    // 2 字节上限（16383）
    const len2 = try VarInt.encode(16383, &buf);
    try testing.expectEqual(@as(u8, 2), len2);
    const dec2 = try VarInt.decode(buf[0..len2]);
    try testing.expectEqual(@as(u64, 16383), dec2.val);

    // 4 字节上限（1073741823）
    const len4 = try VarInt.encode(1073741823, &buf);
    try testing.expectEqual(@as(u8, 4), len4);
    const dec4 = try VarInt.decode(buf[0..len4]);
    try testing.expectEqual(@as(u64, 1073741823), dec4.val);

    // 8 字节上限（(1 << 62) - 1）
    const len8 = try VarInt.encode(VarInt.MAX, &buf);
    try testing.expectEqual(@as(u8, 8), len8);
    const dec8 = try VarInt.decode(buf[0..len8]);
    try testing.expectEqual(VarInt.MAX, dec8.val);

    // 超过最大值错误
    try testing.expectError(error.ValueTooLarge, VarInt.encode(VarInt.MAX + 1, &buf));
}

test "packet: PacketNumber reconstruction RFC 9000 Appendix A" {
    const testing = std.testing;
    // 期望 PN = 0xa82f30ea，解码的 16 位截断 PN = 0x9b32 -> 重建 = 0xa82f9b32
    const reconstructed = PacketNumber.decode(0xa82f30e9, 0x9b32, 16);
    try testing.expectEqual(@as(u64, 0xa82f9b32), reconstructed);
}

test "packet: Long Header raw parse (Initial packet)" {
    const testing = std.testing;
    // 构造合法的 Initial 头
    var raw_pkt: [64]u8 = undefined;
    raw_pkt[0] = 0xc0; // 长头 + Initial（0x00）+ Fixed bit（0x40）
    std.mem.writeInt(u32, raw_pkt[1..5], QUIC_VERSION_V1, .big);
    raw_pkt[5] = 4; // DCID 长度
    raw_pkt[6] = 0x01;
    raw_pkt[7] = 0x02;
    raw_pkt[8] = 0x03;
    raw_pkt[9] = 0x04;
    raw_pkt[10] = 4; // SCID 长度
    raw_pkt[11] = 0x05;
    raw_pkt[12] = 0x06;
    raw_pkt[13] = 0x07;
    raw_pkt[14] = 0x08;
    raw_pkt[15] = 0x00; // Token 长度 = 0
    raw_pkt[16] = 0x20; // 载荷长度 = 32

    const hdr = try Header.parseRaw(raw_pkt[0..32], 8);
    switch (hdr) {
        .long_header => |lh| {
            try testing.expectEqual(PacketType.initial, lh.packet_type);
            try testing.expectEqual(QUIC_VERSION_V1, lh.version);
            try testing.expectEqual(@as(u8, 4), lh.dcid.len);
            try testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4 }, lh.dcid.slice());
            try testing.expectEqual(@as(u8, 4), lh.scid.len);
            try testing.expectEqualSlices(u8, &[_]u8{ 5, 6, 7, 8 }, lh.scid.slice());
            try testing.expectEqual(@as(u64, 32), lh.payload_length);
        },
        .short_header => unreachable,
    }
}

// ============================================================================
// T1b 跨仓 golden 向量（与 zlstack runtime/datapath/ingress_parser.zig 的 T1b 逐字节一致）
// ============================================================================
// R-6：同一线格式的两份独立实现（zlquic parseRaw / zlstack extractQuicLongHeader）必须同向判定，
// 任一侧改边界校验而另一侧不动 ⇒ “zlquic 能解、daemon 不能学”默默降级。本测锁定 zlquic 侧：
//   long-parse：Initial/0-RTT/Handshake 的 (packet_type, dcid, scid) 与 zlstack 全等；
//   exclude：Retry / VN 仍解析出 dcid/scid（zlstack 侧对这两型返回 null 不登记，属预期差异）；
//   invalid：Fixed Bit=0 / dcid_len>20 / 截断 —— 两侧都拒绝（zlstack null / zlquic 报错）。
const GOLD_DCID = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 };
const GOLD_SCID = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x05, 0x06, 0x07, 0x08 };

fn goldenInitialLike(first: u8) [25]u8 {
    var b = [_]u8{0} ** 25;
    b[0] = first;
    b[1] = 0;
    b[2] = 0;
    b[3] = 0;
    b[4] = 1; // version = 1
    b[5] = GOLD_DCID.len;
    @memcpy(b[6 .. 6 + GOLD_DCID.len], &GOLD_DCID);
    b[14] = GOLD_SCID.len;
    @memcpy(b[15 .. 15 + GOLD_SCID.len], &GOLD_SCID);
    b[23] = 0x00; // token varint = 0（Initial 读）
    b[24] = 0x00; // payload length varint = 0
    return b;
}

test "packet: T1b 跨仓 golden：zlquic Header.parseRaw 对锁定向量的判定" {
    const testing = std.testing;

    // long-parse：三型共用同一 dcid/scid，仅首字节 type 位不同。
    const long_cases = [_]struct { b: [25]u8, pt: PacketType }{
        .{ .b = goldenInitialLike(0xC0), .pt = .initial },
        .{ .b = goldenInitialLike(0xD0), .pt = .zero_rtt },
        .{ .b = goldenInitialLike(0xE0), .pt = .handshake },
    };
    for (long_cases) |c| {
        switch (try Header.parseRaw(&c.b, 8)) {
            .long_header => |lh| {
                try testing.expectEqual(c.pt, lh.packet_type);
                try testing.expectEqualSlices(u8, &GOLD_DCID, lh.dcid.slice());
                try testing.expectEqualSlices(u8, &GOLD_SCID, lh.scid.slice());
            },
            .short_header => return error.TestUnexpectedResult,
        }
    }

    // exclude：Retry / VN —— zlquic 仍解出 dcid/scid，zlstack 对这两型返回 null。
    const v_retry = goldenInitialLike(0xF0);
    switch (try Header.parseRaw(&v_retry, 8)) {
        .long_header => |lh| {
            try testing.expectEqual(PacketType.retry, lh.packet_type);
            try testing.expectEqualSlices(u8, &GOLD_DCID, lh.dcid.slice());
        },
        .short_header => return error.TestUnexpectedResult,
    }
    var v_vn = goldenInitialLike(0xC0);
    v_vn[4] = 0; // version = 0 → VN
    switch (try Header.parseRaw(&v_vn, 8)) {
        .long_header => |lh| {
            try testing.expectEqual(PacketType.version_negotiation, lh.packet_type);
            try testing.expectEqualSlices(u8, &GOLD_DCID, lh.dcid.slice());
            try testing.expectEqualSlices(u8, &GOLD_SCID, lh.scid.slice());
        },
        .short_header => return error.TestUnexpectedResult,
    }

    // invalid：三例两侧都拒绝。
    var rejected: usize = 0;
    {
        const b = goldenInitialLike(0x80); // long=1, fixed=0
        if (Header.parseRaw(&b, 8)) |_| {} else |_| {
            rejected += 1;
        }
    }
    {
        var b = goldenInitialLike(0xC0);
        b[5] = 21; // dcid_len > 20
        if (Header.parseRaw(&b, 8)) |_| {} else |_| {
            rejected += 1;
        }
    }
    {
        const b = [_]u8{ 0xC0, 0, 0, 0, 1, 8, 0xDE, 0xAD, 0xBE, 0xEF }; // 声明 dcid_len=8 但只供 4 字节
        if (Header.parseRaw(&b, 8)) |_| {} else |_| {
            rejected += 1;
        }
    }
    try testing.expectEqual(@as(usize, 3), rejected);
}
