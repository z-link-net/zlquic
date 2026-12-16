//! HTTP/3 低层帧、varint 与 SETTINGS 编解码。
// RFC 9114 HTTP/3 低层帧、varint 与 SETTINGS 编解码
const std = @import("std");
const qpack = @import("qpack.zig");
const Header = qpack.Header;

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

pub const StreamType = struct {
    pub const CONTROL: u64 = 0x00;
    pub const PUSH: u64 = 0x01;
    pub const QPACK_ENCODER: u64 = 0x02;
    pub const QPACK_DECODER: u64 = 0x03;
};

/// RFC 9114 §7.2.4.1: HTTP/3 设置标识符
pub const SettingId = struct {
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    /// RFC 9204 §4.2.2：对端可接收的压缩字段块上限
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
    /// RFC 9220 §3：允许对端使用扩展 CONNECT（:protocol）建立隧道。
    pub const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
};

pub const Setting = struct {
    id: u64,
    value: u64,
};

pub const SETTINGS_MAX_HEADER_LIST_SIZE: u64 = 65536;
/// 单个 HTTP/3 帧 payload 的硬上限（防御畸形 varint 长度；远大于 64KB 头部总限）
pub const MAX_FRAME_PAYLOAD: u64 = 1 << 20;

/// QPACK 动态表能力宣告。
///
/// 必须与解码实现一致：`parseRequest` 走静态表路径（`decodeHeaders` 不接
/// DynTable），一旦宣告非 0，对端就会合法地使用动态表插入，而本端解不出来
/// （fail-closed 报 InvalidQpackInstruction）——即"宣告能力 > 实现能力"的互操作硬伤。
/// 动态表完整实现（Section Prefix Base 计算 + decoder stream 反馈）落地后再调回 4096。
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0;
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0;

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

/// QUIC varint 编码后的字节数（RFC 9000 §16：2-bit 前缀决定 1/2/4/8 字节）。
pub fn varIntEncodedLen(val: u64) u64 {
    if (val <= 0x3f) return 1;
    if (val <= 0x3fff) return 2;
    if (val <= 0x3fffffff) return 4;
    return 8;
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
    // P0-7: 用减法比较，避免 offset + payload_len 在畸形长度（varint 可达 2^62-1）下溢出；
    // 同时给出单帧硬上限，拒绝超大声明长度（总头部上限另由 MAX_HEADER_LIST_SIZE 把关）。
    if (payload_len > MAX_FRAME_PAYLOAD) return error.FrameTooLarge;
    if (payload_len > data.len - offset) return error.IncompleteFrame;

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
    var buf: [256]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    var payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    var used_fba = true;
    for (settings) |s| {
        encodeVarInt(s.id, &payload, fba.allocator()) catch {
            used_fba = false;
            break;
        };
        encodeVarInt(s.value, &payload, fba.allocator()) catch {
            used_fba = false;
            break;
        };
    }
    if (used_fba) {
        try encodeFrame(FrameType.SETTINGS, payload.items, out, allocator);
        return;
    }

    // 极大 settings 集合回退路径
    var heap_payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer heap_payload.deinit(allocator);
    for (settings) |s| {
        try encodeVarInt(s.id, &heap_payload, allocator);
        try encodeVarInt(s.value, &heap_payload, allocator);
    }
    try encodeFrame(FrameType.SETTINGS, heap_payload.items, out, allocator);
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

/// 对端 HTTP/3 控制流 SETTINGS 的已解析视图（RFC 9114 §7.2.4.1 + RFC 9204 §4.2.2）。
pub const PeerSettings = struct {
    /// 对端可接收的字段节大小上限；未宣告时没有协议限制。
    max_field_section_size: u64 = std.math.maxInt(u64),
    max_header_list_size: u64 = SETTINGS_MAX_HEADER_LIST_SIZE,
    /// 对端自身愿意维护的动态表容量；本端解码走静态表，故只记录不据此发指令。
    qpack_max_table_capacity: u64 = 0,
    qpack_blocked_streams: u64 = 0,
    /// 已完整解析到 SETTINGS 帧。RFC 9114 §7.2.4.1：控制流首帧必须是 SETTINGS。
    parsed: bool = false,

    pub fn apply(self: *PeerSettings, s: Setting) void {
        switch (s.id) {
            SettingId.MAX_FIELD_SECTION_SIZE => self.max_field_section_size = s.value,
            SettingId.QPACK_MAX_TABLE_CAPACITY => self.qpack_max_table_capacity = s.value,
            SettingId.QPACK_BLOCKED_STREAMS => self.qpack_blocked_streams = s.value,
            // RFC 9114 §7.2.4.2：未知设置标识符必须忽略
            else => {},
        }
    }

    /// 本端准备发出的响应头部是否落在对端宣告的额度内
    /// （RFC 9114 §4.2.2 + RFC 9204 §5.2）。两个限额语义不同，都要判：
    ///   - max_field_section_size：QPACK 字段块大小 = 每条 (32 开销 + 名字 + 值)；
    ///   - max_header_list_size：未压缩的头部列表字节数 = 名字 + 值之和。
    /// 超限还硬发，严格对端会判 H3_EXCESSIVE_LOAD 直接断掉整条连接 —— 为一个响应
    /// 牺牲所有连接。`headers` 只传业务头部：`:status` 伪头部由编码路径自己补，
    /// 其开销在这里一并计入（名字 7 + 值 3）。
    pub fn acceptsFieldSection(self: PeerSettings, headers: []const Header) bool {
        var section: u64 = 42; // :status 的字段块开销（32 + 7 + 3）
        var list: u64 = 10; // :status 的未压缩开销（7 + 3）
        for (headers) |h| {
            const line: u64 = @as(u64, h.name.len) + @as(u64, h.value.len);
            section +|= 32;
            section +|= line;
            list +|= line;
        }
        return section <= self.max_field_section_size and list <= self.max_header_list_size;
    }
};

test "server: HTTP/3 VarInt roundtrip" {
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

test "server: PeerSettings 头部额度：字段块与未压缩列表分别裁决" {
    const h = [_]Header{.{ .name = "content-type", .value = "text/plain" }};
    var ps = PeerSettings{};
    // 默认额度放行。字节账：:status = 10 未压缩 / 42 字段块；
    // content-type+text/plain = 22 未压缩 / 54 字段块 → 合计 32 / 96。
    try std.testing.expect(ps.acceptsFieldSection(&h));
    ps.max_field_section_size = 95;
    try std.testing.expect(!ps.acceptsFieldSection(&h));
    ps.max_field_section_size = 96;
    try std.testing.expect(ps.acceptsFieldSection(&h));
    ps.max_header_list_size = 31;
    try std.testing.expect(!ps.acceptsFieldSection(&h));
    ps.max_header_list_size = 32;
    try std.testing.expect(ps.acceptsFieldSection(&h));
    // 额度为 0 的对端：连裸 :status 都装不下
    ps.max_field_section_size = 0;
    ps.max_header_list_size = 0;
    try std.testing.expect(!ps.acceptsFieldSection(&h));
    try std.testing.expect(!ps.acceptsFieldSection(&.{}));
}
