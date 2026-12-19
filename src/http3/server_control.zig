//! HTTP/3 控制流与优先级帧编解码。
// RFC 9114 / RFC 9218 HTTP/3 控制流与优先级帧编解码
const std = @import("std");
const frames = @import("server_frames.zig");

const FrameType = frames.FrameType;
const StreamType = frames.StreamType;
const Setting = frames.Setting;
const SettingId = frames.SettingId;
const PeerSettings = frames.PeerSettings;
const encodeVarInt = frames.encodeVarInt;
const decodeVarInt = frames.decodeVarInt;
const decodeFrame = frames.decodeFrame;
const encodeFrame = frames.encodeFrame;
const encodeSettingsFrame = frames.encodeSettingsFrame;
const SETTINGS_MAX_HEADER_LIST_SIZE = frames.SETTINGS_MAX_HEADER_LIST_SIZE;
const SETTINGS_QPACK_MAX_TABLE_CAPACITY = frames.SETTINGS_QPACK_MAX_TABLE_CAPACITY;
const SETTINGS_QPACK_BLOCKED_STREAMS = frames.SETTINGS_QPACK_BLOCKED_STREAMS;

/// RFC 9114 §5.2: GOAWAY 帧解析结果
pub const GoAwayInfo = struct {
    /// 最大 stream/push ID（客户端收到后不应再发起新请求）
    max_id: u64,
};

/// 解析 GOAWAY 帧 payload
pub fn parseGoAway(payload: []const u8) !GoAwayInfo {
    if (payload.len == 0) return error.IncompleteFrame;
    const id_res = try decodeVarInt(payload);
    return .{ .max_id = id_res.val };
}

/// RFC 9218 §2: 优先级帧字段
pub const PriorityField = struct {
    /// 0 = 请求，1 = 推送
    element_type: u8 = 0,
    /// 请求/推送流 ID
    element_id: u64,
    /// 优先级值（urgency: 0-7, incremental: bool）
    urgency: u8 = 3,
    incremental: bool = false,
};

/// 解析 PRIORITY_UPDATE 帧 payload（RFC 9218 §2.2 & §7.1）
pub fn parsePriorityUpdate(payload: []const u8) !PriorityField {
    if (payload.len == 0) return error.IncompleteFrame;
    var pos: usize = 0;
    const id_res = try decodeVarInt(payload[pos..]);
    pos += id_res.len;
    var pf = PriorityField{ .element_id = id_res.val };
    // 剩余字节为 Priority Field Value（RFC 9218 §2.2 / §7.1: ASCII 结构化字典）
    if (pos < payload.len) {
        parsePriorityFieldValue(payload[pos..], &pf);
    }
    return pf;
}

/// 解析 RFC 9218 §2 结构化字段字典（Structured Field Dictionary, RFC 8941）
/// 支持 "u=5, i", "u=0", "i=?1", "i=?0", "u=3", 以及兼容历史二进制格式
pub fn parsePriorityFieldValue(text: []const u8, pf: *PriorityField) void {
    if (text.len == 0) return;

    // 兼容历史遗留的纯数字格式（如果首字节 < 8 且无 '=' 或 'i'，当做旧二进制 urgency 读）
    if (text[0] < 8 and std.mem.indexOfScalar(u8, text, '=') == null and std.mem.indexOfScalar(u8, text, 'i') == null) {
        pf.urgency = text[0];
        return;
    }

    var it = std.mem.tokenizeScalar(u8, text, ',');
    while (it.next()) |raw_member| {
        const member = std.mem.trim(u8, raw_member, " \t\r\n");
        if (member.len == 0) continue;

        if (std.mem.startsWith(u8, member, "u=")) {
            const val_str = std.mem.trim(u8, member[2..], " \t");
            if (val_str.len > 0 and val_str[0] >= '0' and val_str[0] <= '7') {
                pf.urgency = @intCast(val_str[0] - '0');
            }
        } else if (std.mem.eql(u8, member, "i") or std.mem.eql(u8, member, "i=?1")) {
            pf.incremental = true;
        } else if (std.mem.eql(u8, member, "i=?0")) {
            pf.incremental = false;
        }
    }
}

/// 编码 PRIORITY_UPDATE 帧（RFC 9218 §7.1）
pub fn encodePriorityUpdate(
    pf: PriorityField,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    const frame_type = if (pf.element_type == 0)
        FrameType.PRIORITY_UPDATE_REQUEST
    else
        FrameType.PRIORITY_UPDATE_PUSH;

    var payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer payload.deinit(allocator);

    try encodeVarInt(pf.element_id, &payload, allocator);

    // ASCII 格式 Dictionary: "u={d}" / "u={d}, i" / "i"
    var dict_buf: [16]u8 = undefined;
    var dict_len: usize = 0;
    if (pf.urgency != 3 and pf.incremental) {
        const s = try std.fmt.bufPrint(&dict_buf, "u={d}, i", .{pf.urgency});
        dict_len = s.len;
    } else if (pf.urgency != 3) {
        const s = try std.fmt.bufPrint(&dict_buf, "u={d}", .{pf.urgency});
        dict_len = s.len;
    } else if (pf.incremental) {
        const s = try std.fmt.bufPrint(&dict_buf, "i", .{});
        dict_len = s.len;
    }
    if (dict_len > 0) {
        try payload.appendSlice(allocator, dict_buf[0..dict_len]);
    }

    try encodeFrame(frame_type, payload.items, out, allocator);
}

pub const ControlParseResult = enum {
    /// SETTINGS 已完整解析，调用方可停止缓存并释放该流缓冲
    parsed,
    /// 数据尚不完整，等后续重组
    incomplete,
    /// 帧序列非法（非控制流类型 / HEADERS 出现在控制流 / 设置编码残缺）
    malformed,
    missing_settings,
    settings_error,
    excessive_load,
};

/// 校验并应用单帧 SETTINGS payload（RFC 9114 §7.2.4）：保留标识符禁用、
/// 标识符唯一性与未知扩展忽略规则，任一步失败都不发布部分设置。
pub fn applySettingsPayload(payload: []const u8, settings: *PeerSettings) ControlParseResult {
    var candidate = settings.*;
    var off: usize = 0;
    var identifiers: [256]u64 = undefined;
    var count: usize = 0;
    while (off < payload.len) {
        if (count == identifiers.len) return .excessive_load;
        const id_res = decodeVarInt(payload[off..]) catch return .malformed;
        const after_id = off + id_res.len;
        if (after_id >= payload.len) return .malformed;
        const val_res = decodeVarInt(payload[after_id..]) catch return .malformed;
        if (id_res.val >= 0x02 and id_res.val <= 0x05) return .settings_error;
        identifiers[count] = id_res.val;
        count += 1;
        candidate.apply(.{ .id = id_res.val, .value = val_res.val });
        off = after_id + val_res.len;
    }
    std.mem.sort(u64, identifiers[0..count], {}, std.sort.asc(u64));
    for (identifiers[@min(count, 1)..count], 1..) |id, i| {
        if (id == identifiers[i - 1]) return .settings_error;
    }
    candidate.parsed = true;
    settings.* = candidate;
    return .parsed;
}

/// 增量解析对端控制流（uni stream type 0x00）字节流并抽取 SETTINGS。
/// `data` 为已重组的连续字节（含首字节流类型）。解析成功后控制流其余帧
/// （GOAWAY/MAX_PUSH_ID/PRIORITY_UPDATE）由引擎的增量控制流解析器消费。
pub fn parsePeerControlStream(data: []const u8, settings: *PeerSettings) ControlParseResult {
    if (settings.parsed) return .parsed;
    if (data.len == 0) return .incomplete;

    const ty_res = decodeVarInt(data) catch return .incomplete;
    if (ty_res.val != StreamType.CONTROL) return .malformed;

    var pos: usize = ty_res.len;
    while (pos < data.len) {
        const fr = decodeFrame(data[pos..]) catch |err| switch (err) {
            error.IncompleteFrame, error.UnexpectedEof => return .incomplete,
            else => return .malformed,
        };
        pos += fr.read_len;
        if (fr.frame_type != FrameType.SETTINGS) return .missing_settings;
        return applySettingsPayload(fr.payload, settings);
    }
    return .incomplete;
}

/// RFC 9204 §4.2/§4.3：每个端点都必须各自发起 QPACK 编码器流与解码器流。
/// 本端宣告 capacity=0，两条流只写类型字节、不发任何指令，但严格对端会校验其存在性。
pub const QPACK_ENCODER_STREAM_INIT = [_]u8{@intCast(StreamType.QPACK_ENCODER)};
pub const QPACK_DECODER_STREAM_INIT = [_]u8{@intCast(StreamType.QPACK_DECODER)};

/// 编码控制流初始序列（Stream Type + SETTINGS 帧）
/// 支持可配置 QPACK 动态表容量
pub fn encodeControlStreamInit(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    try encodeControlStreamInitWithDyn(out, allocator, SETTINGS_QPACK_MAX_TABLE_CAPACITY, SETTINGS_QPACK_BLOCKED_STREAMS);
}

/// 编码控制流初始序列（可配置 QPACK 动态表容量）
/// qpack_max_table_capacity > 0 时宣告动态表支持
pub fn encodeControlStreamInitWithDyn(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    qpack_max_table_capacity: u64,
    qpack_blocked_streams: u64,
) !void {
    try encodeControlStreamInitInternal(out, allocator, qpack_max_table_capacity, qpack_blocked_streams, false);
}

/// 服务端控制流初始化：额外通告 RFC 9220 扩展 CONNECT（:protocol）能力。
pub fn encodeControlStreamInitForServer(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    try encodeControlStreamInitInternal(out, allocator, SETTINGS_QPACK_MAX_TABLE_CAPACITY, SETTINGS_QPACK_BLOCKED_STREAMS, true);
}

fn encodeControlStreamInitInternal(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    qpack_max_table_capacity: u64,
    qpack_blocked_streams: u64,
    enable_connect_protocol: bool,
) !void {
    // 1. 写入 Stream Type = 0x00 (Control Stream)
    try encodeVarInt(StreamType.CONTROL, out, allocator);

    // 2. 写入 SETTINGS 帧
    var settings_buf: [4]Setting = undefined;
    var count: usize = 0;
    settings_buf[count] = .{ .id = SettingId.MAX_FIELD_SECTION_SIZE, .value = SETTINGS_MAX_HEADER_LIST_SIZE };
    count += 1;
    settings_buf[count] = .{ .id = SettingId.QPACK_MAX_TABLE_CAPACITY, .value = qpack_max_table_capacity };
    count += 1;
    settings_buf[count] = .{ .id = SettingId.QPACK_BLOCKED_STREAMS, .value = qpack_blocked_streams };
    count += 1;
    if (enable_connect_protocol) {
        settings_buf[count] = .{ .id = SettingId.ENABLE_CONNECT_PROTOCOL, .value = 1 };
        count += 1;
    }
    try encodeSettingsFrame(settings_buf[0..count], out, allocator);
}

/// 编码 HTTP/3 GOAWAY 帧（RFC 9114 §7.2.6：type=0x07，负载为单个 varint 标识符）。
/// 该帧只能落在控制流上（§7.2.6 "always sent on the control stream"），调用方负责
/// 追加到本端控制流的待发字节序列末尾（SETTINGS 之后，帧与帧天然顺序拼接）。
pub fn encodeGoaway(id: u64, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    // 帧结构 = varint(type) + varint(length) + varint(id)：负载就那一个 varint，
    // 长度按编码规则直接算出来，不必先编进临时缓冲再量长度（也就不必为它分配内存）。
    try encodeVarInt(FrameType.GOAWAY, out, allocator);
    try encodeVarInt(frames.varIntEncodedLen(id), out, allocator);
    try encodeVarInt(id, out, allocator);
}

test "server: parsePeerControlStream 抽取对端 SETTINGS 并对残缺/违例分级" {
    const allocator = std.testing.allocator;

    // 1. 完整序列：type 0x00 + SETTINGS
    var ctrl: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl.deinit(allocator);
    try encodeControlStreamInit(&ctrl, allocator);
    var ps = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.parsed, parsePeerControlStream(ctrl.items, &ps));
    try std.testing.expect(ps.parsed);
    try std.testing.expectEqual(SETTINGS_QPACK_MAX_TABLE_CAPACITY, ps.qpack_max_table_capacity);
    try std.testing.expectEqual(SETTINGS_MAX_HEADER_LIST_SIZE, ps.max_header_list_size);
    try std.testing.expectEqual(@as(u64, SETTINGS_MAX_HEADER_LIST_SIZE), ps.max_field_section_size);

    // 2. 截断：只给类型字节 → incomplete（不得误判为已解析）
    var ps2 = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.incomplete, parsePeerControlStream(&[_]u8{@intCast(StreamType.CONTROL)}, &ps2));
    try std.testing.expect(!ps2.parsed);

    // 3. 非控制流类型 → malformed
    var ps3 = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.malformed, parsePeerControlStream(&[_]u8{ 0x02, 0x00 }, &ps3));

    // 4. 控制流上出现 HEADERS 帧 → malformed
    var bad: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer bad.deinit(allocator);
    try encodeVarInt(StreamType.CONTROL, &bad, allocator);
    try encodeFrame(FrameType.HEADERS, &[_]u8{0x01}, &bad, allocator);
    var ps4 = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.missing_settings, parsePeerControlStream(bad.items, &ps4));

    // 5. 未知设置标识符被忽略而非报错（RFC 9114 §7.2.4.2）
    var unk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer unk.deinit(allocator);
    try encodeVarInt(StreamType.CONTROL, &unk, allocator);
    var payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer payload.deinit(allocator);
    try encodeVarInt(0x0909, &payload, allocator);
    try encodeVarInt(7, &payload, allocator);
    try encodeFrame(FrameType.SETTINGS, payload.items, &unk, allocator);
    var ps5 = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.parsed, parsePeerControlStream(unk.items, &ps5));
    try std.testing.expectEqual(std.math.maxInt(u64), ps5.max_field_section_size);
}

test "server: HTTP/3 Control Stream and Settings Frame encode/decode" {
    const allocator = std.testing.allocator;
    var ctrl_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl_buf.deinit(allocator);

    try encodeControlStreamInit(&ctrl_buf, allocator);
    try std.testing.expect(ctrl_buf.items.len > 0);

    // 验证 Stream Type
    const stream_type_res = try decodeVarInt(ctrl_buf.items);
    try std.testing.expectEqual(StreamType.CONTROL, stream_type_res.val);

    // 验证 SETTINGS 帧
    const frame = try decodeFrame(ctrl_buf.items[stream_type_res.len..]);
    try std.testing.expectEqual(FrameType.SETTINGS, frame.frame_type);

    var settings: std.ArrayListUnmanaged(Setting) = .{ .items = &.{}, .capacity = 0 };
    defer settings.deinit(allocator);
    try frames.decodeSettingsFrame(frame.payload, &settings, allocator);
    try std.testing.expectEqual(@as(usize, 3), settings.items.len);
    try std.testing.expectEqual(SettingId.MAX_FIELD_SECTION_SIZE, settings.items[0].id);
    try std.testing.expectEqual(@as(u64, 65536), settings.items[0].value);
    try std.testing.expectEqual(SettingId.QPACK_MAX_TABLE_CAPACITY, settings.items[1].id);
    try std.testing.expectEqual(SETTINGS_QPACK_MAX_TABLE_CAPACITY, settings.items[1].value);
}

test "server: encodeGoaway 产出 RFC 9114 §7.2.6 的帧字节" {
    var out = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer out.deinit(std.testing.allocator);

    try encodeGoaway(0, &out, std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x07, 0x01, 0x00 }, out.items);

    out.clearRetainingCapacity();
    // 1020 落在双字节 varint 区间：(1020|0x4000) 大端 = 0x43FC
    try encodeGoaway(1020, &out, std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x07, 0x02, 0x43, 0xfc }, out.items);
}

test "server: GOAWAY frame parse" {
    // GOAWAY 帧 payload: varint stream ID
    const payload = [_]u8{0x00}; // stream ID = 0
    const info = try parseGoAway(&payload);
    try std.testing.expectEqual(@as(u64, 0), info.max_id);
}

test "server: GOAWAY frame parse large ID" {
    // stream ID = 100 编码为 QUIC varint（RFC 9000 §16）
    // 100 = 0x64，prefix=00（1 字节），因此字节 = 0b00_1100100 = 0x64
    // 但 100 > 63，因此需要 2 字节：0b01_000000 0b0_1100100 = 0x40 0x64
    const payload = [_]u8{ 0x40, 0x64 };
    const info = try parseGoAway(&payload);
    try std.testing.expectEqual(@as(u64, 100), info.max_id);
}

test "server: PRIORITY_UPDATE frame parse" {
    // 1. 兼容旧二进制格式
    const payload = [_]u8{ 0x00, 0x03 };
    const pf = try parsePriorityUpdate(&payload);
    try std.testing.expectEqual(@as(u64, 0), pf.element_id);
    try std.testing.expectEqual(@as(u8, 3), pf.urgency);
    try std.testing.expect(!pf.incremental);

    // 2. RFC 9218 §2 标准 ASCII 字典: "u=5, i"
    const p2 = "\x04u=5, i";
    const pf2 = try parsePriorityUpdate(p2);
    try std.testing.expectEqual(@as(u64, 4), pf2.element_id);
    try std.testing.expectEqual(@as(u8, 5), pf2.urgency);
    try std.testing.expect(pf2.incremental);

    // 3. RFC 9218 §2 标准 ASCII 字典: "u=0"
    const p3 = "\x08u=0";
    const pf3 = try parsePriorityUpdate(p3);
    try std.testing.expectEqual(@as(u64, 8), pf3.element_id);
    try std.testing.expectEqual(@as(u8, 0), pf3.urgency);
    try std.testing.expect(!pf3.incremental);

    // 4. RFC 9218 §2 标准 ASCII 字典: "i=?1"
    const p4 = "\x00i=?1";
    const pf4 = try parsePriorityUpdate(p4);
    try std.testing.expectEqual(@as(u64, 0), pf4.element_id);
    try std.testing.expectEqual(@as(u8, 3), pf4.urgency); // 默认 3
    try std.testing.expect(pf4.incremental);

    // 5. 往返编解码验证
    var out: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer out.deinit(std.testing.allocator);
    try encodePriorityUpdate(.{ .element_id = 12, .urgency = 2, .incremental = true }, &out, std.testing.allocator);
    const decoded_fr = try decodeFrame(out.items);
    try std.testing.expectEqual(FrameType.PRIORITY_UPDATE_REQUEST, decoded_fr.frame_type);
    const pf_rt = try parsePriorityUpdate(decoded_fr.payload);
    try std.testing.expectEqual(@as(u64, 12), pf_rt.element_id);
    try std.testing.expectEqual(@as(u8, 2), pf_rt.urgency);
    try std.testing.expect(pf_rt.incremental);
}

test "server: SETTINGS frame with dynamic table capacity" {
    const allocator = std.testing.allocator;
    var ctrl_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl_buf.deinit(allocator);
    try encodeControlStreamInitWithDyn(&ctrl_buf, allocator, 4096, 100);
    try std.testing.expect(ctrl_buf.items.len > 0);

    const stream_type_res = try decodeVarInt(ctrl_buf.items);
    try std.testing.expectEqual(StreamType.CONTROL, stream_type_res.val);

    const frame = try decodeFrame(ctrl_buf.items[stream_type_res.len..]);
    try std.testing.expectEqual(FrameType.SETTINGS, frame.frame_type);

    var settings: std.ArrayListUnmanaged(Setting) = .{ .items = &.{}, .capacity = 0 };
    defer settings.deinit(allocator);
    try frames.decodeSettingsFrame(frame.payload, &settings, allocator);
    try std.testing.expectEqual(@as(usize, 3), settings.items.len);

    var has_dyn_cap = false;
    for (settings.items) |s| {
        if (s.id == SettingId.QPACK_MAX_TABLE_CAPACITY and s.value == 4096) {
            has_dyn_cap = true;
        }
    }
    try std.testing.expect(has_dyn_cap);
}

test "server: peer settings reject duplicates and reserved identifiers atomically" {
    const invalid = [_][]const u8{
        &.{ 0x00, 0x04, 0x04, 0x01, 0x01, 0x01, 0x02 },
        &.{ 0x00, 0x04, 0x02, 0x02, 0x00 },
        &.{ 0x00, 0x04, 0x02, 0x05, 0x00 },
        &.{ 0x00, 0x21, 0x00 },
        &.{ 0x00, 0x04, 0x01, 0x01 },
    };
    for (invalid) |bytes| {
        var settings = PeerSettings{};
        const expected: ControlParseResult = if (bytes[1] == 0x21) .missing_settings else if (bytes.len == 4) .malformed else .settings_error;
        try std.testing.expectEqual(expected, parsePeerControlStream(bytes, &settings));
        try std.testing.expect(!settings.parsed);
        try std.testing.expectEqual(@as(u64, 0), settings.qpack_max_table_capacity);
    }
}

test "server: peer settings bound unique identifiers and detect duplicate unknown identifiers" {
    const a = std.testing.allocator;
    var payload: std.ArrayListUnmanaged(u8) = .empty;
    defer payload.deinit(a);
    var wire: std.ArrayListUnmanaged(u8) = .empty;
    defer wire.deinit(a);
    for (0..256) |i| {
        try encodeVarInt(0x100 + i, &payload, a);
        try encodeVarInt(0, &payload, a);
    }
    try encodeVarInt(StreamType.CONTROL, &wire, a);
    try encodeFrame(FrameType.SETTINGS, payload.items, &wire, a);
    var ok = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.parsed, parsePeerControlStream(wire.items, &ok));

    try encodeVarInt(0x100, &payload, a);
    try encodeVarInt(0, &payload, a);
    wire.clearRetainingCapacity();
    try encodeVarInt(StreamType.CONTROL, &wire, a);
    try encodeFrame(FrameType.SETTINGS, payload.items, &wire, a);
    var excessive = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.excessive_load, parsePeerControlStream(wire.items, &excessive));
    try std.testing.expect(!excessive.parsed);

    payload.clearRetainingCapacity();
    try encodeVarInt(0x100, &payload, a);
    try encodeVarInt(0, &payload, a);
    try encodeVarInt(0x100, &payload, a);
    try encodeVarInt(1, &payload, a);
    wire.clearRetainingCapacity();
    try encodeVarInt(StreamType.CONTROL, &wire, a);
    try encodeFrame(FrameType.SETTINGS, payload.items, &wire, a);
    var duplicate = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.settings_error, parsePeerControlStream(wire.items, &duplicate));
}
