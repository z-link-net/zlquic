// QUIC v1 transport parameters (RFC 9000 section 18). This module encodes the
// extension body, not the TLS extension header. All CIDs are copied by value.
const std = @import("std");
const packet = @import("packet.zig");
const ConnectionId = @import("../trait.zig").ConnectionId;
const QuicConfig = @import("../../config.zig").QuicConfig;
const VarInt = packet.VarInt;

/// The native receive path enforces these fixed initial flow-control windows.
pub const native_max_retained_streams: u64 = 65536;
pub fn nativeStreamLimits(cfg: QuicConfig) struct { bidi: u64, uni: u64 } {
    const uni = @min(cfg.max_streams_uni, 64);
    return .{ .bidi = @min(cfg.max_streams_bidi, native_max_retained_streams - uni), .uni = uni };
}

pub const native_initial_max_data: u64 = 16 * 1024 * 1024;
pub const native_initial_max_stream_data: u64 = 16 * 1024 * 1024;

pub const ClientParams = struct {
    initial_source_connection_id: ConnectionId,
    max_idle_timeout: u64 = 0,
    max_udp_payload_size: u64 = 65527,
    initial_max_data: u64 = 0,
    initial_max_stream_data_bidi_local: u64 = 0,
    initial_max_stream_data_bidi_remote: u64 = 0,
    initial_max_stream_data_uni: u64 = 0,
    initial_max_streams_bidi: u64 = 0,
    initial_max_streams_uni: u64 = 0,
    ack_delay_exponent: u64 = 3,
    max_ack_delay: u64 = 25,
    active_connection_id_limit: u64 = 2,
    disable_active_migration: bool = false,
};

const Id = enum(u64) {
    original_dcid = 0x00,
    max_idle_timeout = 0x01,
    stateless_reset_token = 0x02,
    max_udp_payload_size = 0x03,
    initial_max_data = 0x04,
    initial_max_stream_data_bidi_local = 0x05,
    initial_max_stream_data_bidi_remote = 0x06,
    initial_max_stream_data_uni = 0x07,
    initial_max_streams_bidi = 0x08,
    initial_max_streams_uni = 0x09,
    ack_delay_exponent = 0x0a,
    max_ack_delay = 0x0b,
    disable_active_migration = 0x0c,
    preferred_address = 0x0d,
    active_connection_id_limit = 0x0e,
    initial_scid = 0x0f,
    retry_scid = 0x10,
    _,
};

fn appendRaw(out: []u8, pos: *usize, id: u64, value: []const u8) !void {
    const required = @as(usize, VarInt.encodedLen(id)) + @as(usize, VarInt.encodedLen(value.len)) + value.len;
    if (out.len - pos.* < required) return error.BufferTooShort;
    pos.* += try VarInt.encode(id, out[pos.*..]);
    pos.* += try VarInt.encode(value.len, out[pos.*..]);
    @memcpy(out[pos.*..][0..value.len], value);
    pos.* += value.len;
}

fn appendInt(out: []u8, pos: *usize, id: Id, value: u64) !void {
    var buf: [8]u8 = undefined;
    const len = try VarInt.encode(value, &buf);
    try appendRaw(out, pos, @intFromEnum(id), buf[0..len]);
}

/// `original_dcid` is the DCID of the first client Initial; `initial_scid` is
/// the SCID in the first server Initial. Pass retry_scid only after a Retry.
/// The returned slice borrows `out` and must remain valid until the TLS provider
/// has consumed processClientHello's input.
pub fn encodeServer(out: []u8, cfg: QuicConfig, original_dcid: ConnectionId, initial_scid: ConnectionId, retry_scid: ?ConnectionId) ![]const u8 {
    try cfg.validate();
    if (original_dcid.len < 8 or original_dcid.len > 20 or initial_scid.len == 0 or initial_scid.len > 20) return error.InvalidConnectionId;
    if (retry_scid) |cid| if (cid.len == 0 or cid.len > 20) return error.InvalidConnectionId;
    // RFC 9000: these must fit their transport-parameter bounds.
    if (cfg.max_ack_delay_ms > 16383 or cfg.max_streams_bidi > (1 << 60) or cfg.max_streams_uni > (1 << 60)) return error.InvalidConfig;
    var pos: usize = 0;
    try appendRaw(out, &pos, @intFromEnum(Id.original_dcid), original_dcid.slice());
    try appendInt(out, &pos, .max_idle_timeout, cfg.idle_timeout_ms);
    try appendInt(out, &pos, .max_udp_payload_size, cfg.max_ptu);
    try appendInt(out, &pos, .initial_max_data, native_initial_max_data);
    try appendInt(out, &pos, .initial_max_stream_data_bidi_local, native_initial_max_stream_data);
    try appendInt(out, &pos, .initial_max_stream_data_bidi_remote, native_initial_max_stream_data);
    try appendInt(out, &pos, .initial_max_stream_data_uni, native_initial_max_stream_data);
    const stream_limits = nativeStreamLimits(cfg);
    try appendInt(out, &pos, .initial_max_streams_bidi, stream_limits.bidi);
    try appendInt(out, &pos, .initial_max_streams_uni, stream_limits.uni);
    try appendInt(out, &pos, .ack_delay_exponent, cfg.ack_delay_exponent);
    try appendInt(out, &pos, .max_ack_delay, cfg.max_ack_delay_ms);
    // Native currently has no path validation / migration handling. Advertise
    // this restriction even if the shared config enables migration for ngtcp2.
    try appendRaw(out, &pos, @intFromEnum(Id.disable_active_migration), &.{});
    try appendInt(out, &pos, .active_connection_id_limit, cfg.active_connection_id_limit);
    try appendRaw(out, &pos, @intFromEnum(Id.initial_scid), initial_scid.slice());
    if (retry_scid) |cid| try appendRaw(out, &pos, @intFromEnum(Id.retry_scid), cid.slice());
    return out[0..pos];
}

/// Encode client-side QUIC transport parameters (RFC 9000 §18.2).
pub fn encodeClient(out: []u8, cfg: QuicConfig, initial_scid: ConnectionId) ![]const u8 {
    try cfg.validate();
    if (initial_scid.len > 20) return error.InvalidConnectionId;
    if (cfg.max_ack_delay_ms > 16383 or cfg.max_streams_bidi > (1 << 60) or cfg.max_streams_uni > (1 << 60)) return error.InvalidConfig;
    var pos: usize = 0;
    try appendInt(out, &pos, .max_idle_timeout, cfg.idle_timeout_ms);
    try appendInt(out, &pos, .max_udp_payload_size, cfg.max_ptu);
    try appendInt(out, &pos, .initial_max_data, native_initial_max_data);
    try appendInt(out, &pos, .initial_max_stream_data_bidi_local, native_initial_max_stream_data);
    try appendInt(out, &pos, .initial_max_stream_data_bidi_remote, native_initial_max_stream_data);
    try appendInt(out, &pos, .initial_max_stream_data_uni, native_initial_max_stream_data);
    const stream_limits = nativeStreamLimits(cfg);
    try appendInt(out, &pos, .initial_max_streams_bidi, stream_limits.bidi);
    try appendInt(out, &pos, .initial_max_streams_uni, stream_limits.uni);
    try appendInt(out, &pos, .ack_delay_exponent, cfg.ack_delay_exponent);
    try appendInt(out, &pos, .max_ack_delay, cfg.max_ack_delay_ms);
    try appendRaw(out, &pos, @intFromEnum(Id.disable_active_migration), &.{});
    try appendInt(out, &pos, .active_connection_id_limit, cfg.active_connection_id_limit);
    try appendRaw(out, &pos, @intFromEnum(Id.initial_scid), initial_scid.slice());
    return out[0..pos];
}

fn readVar(bytes: []const u8, pos: *usize) !u64 {
    const decoded = try VarInt.decode(bytes[pos.*..]);
    pos.* += decoded.len;
    return decoded.val;
}

fn readInt(bytes: []const u8) !u64 {
    var pos: usize = 0;
    const val = try readVar(bytes, &pos);
    if (pos != bytes.len) return error.InvalidTransportParameter;
    return val;
}

/// Decoded CIDs are owned values; the result does not borrow `bytes`.
/// `expected_initial_scid` is the SCID in the client's first Initial.
pub fn decodeClient(allocator: std.mem.Allocator, bytes: []const u8, expected_initial_scid: ConnectionId) !ClientParams {
    if (expected_initial_scid.len > 20) return error.InvalidConnectionId;
    var seen = std.AutoHashMap(u64, void).init(allocator);
    defer seen.deinit();
    var result = ClientParams{ .initial_source_connection_id = .{} };
    var have_scid = false;
    var pos: usize = 0;
    while (pos < bytes.len) {
        const id_num = try readVar(bytes, &pos);
        const len = try readVar(bytes, &pos);
        if (len > bytes.len - pos) return error.InvalidTransportParameter;
        const value = bytes[pos..][0..@intCast(len)];
        pos += @intCast(len);
        const gop = try seen.getOrPut(id_num);
        if (gop.found_existing) return error.DuplicateTransportParameter;
        const id: Id = @enumFromInt(id_num);
        switch (id) {
            .original_dcid, .retry_scid, .stateless_reset_token, .preferred_address => return error.ServerOnlyTransportParameter,
            .initial_scid => {
                if (value.len > 20) return error.InvalidTransportParameter;
                result.initial_source_connection_id = ConnectionId.init(value);
                have_scid = true;
            },
            .max_idle_timeout => result.max_idle_timeout = try readInt(value),
            .max_udp_payload_size => result.max_udp_payload_size = try readInt(value),
            .initial_max_data => result.initial_max_data = try readInt(value),
            .initial_max_stream_data_bidi_local => result.initial_max_stream_data_bidi_local = try readInt(value),
            .initial_max_stream_data_bidi_remote => result.initial_max_stream_data_bidi_remote = try readInt(value),
            .initial_max_stream_data_uni => result.initial_max_stream_data_uni = try readInt(value),
            .initial_max_streams_bidi => result.initial_max_streams_bidi = try readInt(value),
            .initial_max_streams_uni => result.initial_max_streams_uni = try readInt(value),
            .ack_delay_exponent => result.ack_delay_exponent = try readInt(value),
            .max_ack_delay => result.max_ack_delay = try readInt(value),
            .disable_active_migration => {
                if (value.len != 0) return error.InvalidTransportParameter;
                result.disable_active_migration = true;
            },
            .active_connection_id_limit => result.active_connection_id_limit = try readInt(value),
            else => {}, // Unknown/GREASE parameters are ignored after duplicate check.
        }
    }
    if (!have_scid or !result.initial_source_connection_id.eql(expected_initial_scid)) return error.InvalidInitialSourceConnectionId;
    if (result.max_udp_payload_size < 1200 or result.ack_delay_exponent > 20 or result.max_ack_delay > 16383 or result.active_connection_id_limit < 2 or result.initial_max_streams_bidi > (1 << 60) or result.initial_max_streams_uni > (1 << 60)) return error.InvalidTransportParameter;
    return result;
}

/// Decode server-side QUIC transport parameters received in EncryptedExtensions.
pub fn decodeServer(allocator: std.mem.Allocator, bytes: []const u8) !ClientParams {
    var seen = std.AutoHashMap(u64, void).init(allocator);
    defer seen.deinit();
    var result = ClientParams{ .initial_source_connection_id = .{} };
    var pos: usize = 0;
    while (pos < bytes.len) {
        const id_num = try readVar(bytes, &pos);
        const len = try readVar(bytes, &pos);
        if (len > bytes.len - pos) return error.InvalidTransportParameter;
        const value = bytes[pos..][0..@intCast(len)];
        pos += @intCast(len);
        const gop = try seen.getOrPut(id_num);
        if (gop.found_existing) return error.DuplicateTransportParameter;
        const id: Id = @enumFromInt(id_num);
        switch (id) {
            .original_dcid, .retry_scid => {
                if (value.len > 20) return error.InvalidTransportParameter;
            },
            .stateless_reset_token => {
                if (value.len != 16) return error.InvalidTransportParameter;
            },
            .preferred_address => {},
            .initial_scid => {
                if (value.len > 20) return error.InvalidTransportParameter;
                result.initial_source_connection_id = ConnectionId.init(value);
            },
            .max_idle_timeout => result.max_idle_timeout = try readInt(value),
            .max_udp_payload_size => result.max_udp_payload_size = try readInt(value),
            .initial_max_data => result.initial_max_data = try readInt(value),
            .initial_max_stream_data_bidi_local => result.initial_max_stream_data_bidi_local = try readInt(value),
            .initial_max_stream_data_bidi_remote => result.initial_max_stream_data_bidi_remote = try readInt(value),
            .initial_max_stream_data_uni => result.initial_max_stream_data_uni = try readInt(value),
            .initial_max_streams_bidi => result.initial_max_streams_bidi = try readInt(value),
            .initial_max_streams_uni => result.initial_max_streams_uni = try readInt(value),
            .ack_delay_exponent => result.ack_delay_exponent = try readInt(value),
            .max_ack_delay => result.max_ack_delay = try readInt(value),
            .disable_active_migration => {
                if (value.len != 0) return error.InvalidTransportParameter;
                result.disable_active_migration = true;
            },
            .active_connection_id_limit => result.active_connection_id_limit = try readInt(value),
            else => {},
        }
    }
    if (result.max_udp_payload_size < 1200 or result.ack_delay_exponent > 20 or result.max_ack_delay > 16383 or result.active_connection_id_limit < 2 or result.initial_max_streams_bidi > (1 << 60) or result.initial_max_streams_uni > (1 << 60)) return error.InvalidTransportParameter;
    return result;
}

test "transport_params: encodeClient and decodeServer roundtrip" {
    var buf: [256]u8 = undefined;
    const scid = ConnectionId.init("client01");
    const encoded = try encodeClient(&buf, .{}, scid);
    const decoded = try decodeClient(std.testing.allocator, encoded, scid);
    try std.testing.expect(decoded.initial_source_connection_id.eql(scid));

    const server_encoded = try encodeServer(&buf, .{}, ConnectionId.init("origdcid"), ConnectionId.init("serv01"), null);
    const server_decoded = try decodeServer(std.testing.allocator, server_encoded);
    try std.testing.expect(server_decoded.initial_source_connection_id.eql(ConnectionId.init("serv01")));
    try std.testing.expectEqual(native_initial_max_data, server_decoded.initial_max_data);
}

test "transport_params: advertised stream limits fit retained stream capacity" {
    var buf: [256]u8 = undefined;
    const scid = ConnectionId.init("server");
    const encoded = try encodeServer(&buf, .{}, ConnectionId.init("original"), scid, null);
    const limits = nativeStreamLimits(.{});
    var pos: usize = 0;
    var found_bidi = false;
    var found_uni = false;
    while (pos < encoded.len) {
        const id = try VarInt.decode(encoded[pos..]);
        pos += id.len;
        const len = try VarInt.decode(encoded[pos..]);
        pos += len.len;
        const end = pos + @as(usize, @intCast(len.val));
        if (id.val == @intFromEnum(Id.initial_max_streams_bidi)) {
            try std.testing.expectEqual(limits.bidi, (try VarInt.decode(encoded[pos..end])).val);
            found_bidi = true;
        }
        if (id.val == @intFromEnum(Id.initial_max_streams_uni)) {
            try std.testing.expectEqual(limits.uni, (try VarInt.decode(encoded[pos..end])).val);
            found_uni = true;
        }
        pos = end;
    }
    try std.testing.expect(found_bidi and found_uni);
    try std.testing.expect(limits.bidi + limits.uni <= native_max_retained_streams);
}

test "transport_params: server parameters include mandatory CIDs and Retry only when used" {
    const odcid = ConnectionId.init("original");
    const scid = ConnectionId.init("server");
    const retry = ConnectionId.init("retry");
    var buf: [256]u8 = undefined;
    const encoded = try encodeServer(&buf, .{}, odcid, scid, null);
    try std.testing.expectEqual(@as(u8, 0), encoded[0]);
    try std.testing.expectEqual(@as(u8, 8), encoded[1]);
    try std.testing.expectEqualSlices(u8, "original", encoded[2..10]);
    try std.testing.expect(std.mem.indexOf(u8, encoded, "server") != null);
    try std.testing.expect(std.mem.indexOf(u8, encoded, "retry") == null);
    const with_retry = try encodeServer(&buf, .{}, odcid, scid, retry);
    try std.testing.expect(std.mem.indexOf(u8, with_retry, "retry") != null);
    try std.testing.expectError(error.BufferTooShort, encodeServer(buf[0..4], .{}, odcid, scid, null));
}

test "transport_params: client parameters validate CID, duplicate and value bounds" {
    const scid = ConnectionId.init("client");
    var buf: [128]u8 = undefined;
    var pos: usize = 0;
    try appendRaw(&buf, &pos, @intFromEnum(Id.initial_scid), scid.slice());
    try appendInt(&buf, &pos, .initial_max_data, 1234);
    const decoded = try decodeClient(std.testing.allocator, buf[0..pos], scid);
    try std.testing.expectEqual(@as(u64, 1234), decoded.initial_max_data);
    try std.testing.expectError(error.InvalidInitialSourceConnectionId, decodeClient(std.testing.allocator, buf[0..pos], ConnectionId.init("other")));
    try appendRaw(&buf, &pos, @intFromEnum(Id.initial_scid), scid.slice());
    try std.testing.expectError(error.DuplicateTransportParameter, decodeClient(std.testing.allocator, buf[0..pos], scid));
    pos = 0;
    try appendRaw(&buf, &pos, @intFromEnum(Id.initial_scid), scid.slice());
    try appendInt(&buf, &pos, .max_udp_payload_size, 1199);
    try std.testing.expectError(error.InvalidTransportParameter, decodeClient(std.testing.allocator, buf[0..pos], scid));
    pos = 0;
    try appendRaw(&buf, &pos, @intFromEnum(Id.initial_scid), scid.slice());
    try appendRaw(&buf, &pos, @intFromEnum(Id.retry_scid), "forbidden");
    try std.testing.expectError(error.ServerOnlyTransportParameter, decodeClient(std.testing.allocator, buf[0..pos], scid));
}

test "transport_params: client parameters require SCID and reject malformed or repeated unknown IDs" {
    const scid = ConnectionId.init("client");
    try std.testing.expectError(error.InvalidInitialSourceConnectionId, decodeClient(std.testing.allocator, &.{}, scid));
    const zero_scid = ConnectionId.init(&.{});
    const zero_encoded = [_]u8{ 0x0f, 0x00 };
    _ = try decodeClient(std.testing.allocator, &zero_encoded, zero_scid);
    var buf: [128]u8 = undefined;
    var pos: usize = 0;
    try appendRaw(&buf, &pos, @intFromEnum(Id.initial_scid), scid.slice());
    try appendRaw(&buf, &pos, 0x1b, "one");
    try appendRaw(&buf, &pos, 0x1b, "two");
    try std.testing.expectError(error.DuplicateTransportParameter, decodeClient(std.testing.allocator, buf[0..pos], scid));
    try std.testing.expectError(error.InvalidTransportParameter, decodeClient(std.testing.allocator, &.{ 0x0f, 0x06, 'x' }, scid));
}

test "transport_params: server encoding validates RFC bounds and exact receive windows" {
    var buf: [256]u8 = undefined;
    const cid = ConnectionId.init("client01");
    var cfg = QuicConfig{};
    cfg.max_ack_delay_ms = 16384;
    try std.testing.expectError(error.InvalidConfig, encodeServer(&buf, cfg, cid, cid, null));
    cfg = .{};
    const encoded = try encodeServer(&buf, cfg, cid, cid, null);
    var pos: usize = 0;
    var saw_data = false;
    var saw_stream = false;
    var saw_disable_migration = false;
    while (pos < encoded.len) {
        const id = try readVar(encoded, &pos);
        const len = try readVar(encoded, &pos);
        const value = encoded[pos..][0..@intCast(len)];
        pos += @intCast(len);
        if (id == @intFromEnum(Id.initial_max_data)) {
            try std.testing.expectEqual(native_initial_max_data, try readInt(value));
            saw_data = true;
        }
        if (id == @intFromEnum(Id.initial_max_stream_data_uni)) {
            try std.testing.expectEqual(native_initial_max_stream_data, try readInt(value));
            saw_stream = true;
        }
        if (id == @intFromEnum(Id.disable_active_migration)) {
            try std.testing.expectEqual(@as(usize, 0), value.len);
            saw_disable_migration = true;
        }
    }
    try std.testing.expect(saw_data and saw_stream and saw_disable_migration);
}
