//! Native QUIC 连接状态机共享的纯值类型。
const std = @import("std");
const trait = @import("../trait.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const cp = @import("../../crypto_provider.zig");
const retransmit = @import("retransmit.zig");
const recovery = @import("recovery.zig");
const stream_mod = @import("../../quic/stream.zig");
const conn_mod = @import("../../quic/connection.zig");
const transport_params = @import("transport_params.zig");

pub const ConnectionId = trait.ConnectionId;
pub const RemoteAddr = trait.RemoteAddr;
pub const Header = packet.Header;
pub const PacketType = packet.PacketType;
pub const Frame = frame.Frame;
pub const FrameWriter = frame.FrameWriter;
pub const FrameIterator = frame.FrameIterator;
pub const LevelCrypto = crypto.LevelCrypto;
pub const Stream = stream_mod.Stream;
pub const StreamMap = conn_mod.StreamMap;

pub const Http3Dispatcher = trait.Http3Dispatcher;

pub const ConnectionState = enum(u8) {
    initial,
    handshaking,
    established,
    closing,
    draining,
    closed,
};

pub const PnSpace = struct {
    crypto_keys: LevelCrypto = .{},
    next_tx_pn: u64 = 0,
    largest_rx_pn: ?u64 = null,
    /// largest_rx_pn 所在数据报的接收时刻（ns）。出向 ACK 的 ack_delay（P0-opt）
    /// 自此计时（RFC 9000 §19.3.1）；0 表示未采样（上报 0）。
    largest_rx_ts: u64 = 0,
    /// 接收包号区间集合，用于生成带 gap 的完整 ACK（取代只确认 largest）（P0-opt）。
    /// 与 largest_rx_pn 同步更新；仅在 deinit/空间丢弃时重置。
    rx_pns: frame.RxPacketRanges = .{},
    largest_acked_pn: ?u64 = null,
    ack_needed: bool = false,
    /// ACK Decimation (RFC 9002 §2.1) 累计未确认的 ack-eliciting 包数（P3-opt）
    ack_eliciting_rx_count: u8 = 0,
    crypto_tx_offset: u64 = 0,
    crypto_rx_offset: u64 = 0,
    sent_numbers: recovery.SentNumberHistory = .{},

    pub fn deinit(self: *PnSpace, prov: cp.CryptoProvider) void {
        self.crypto_keys.deinit(prov);
        self.* = .{};
    }
};

pub const TxSpace = enum { initial, handshake, app };

pub const PendingTxPacket = struct {
    len: usize = 0,
    pn: u64 = 0,
    retransmit_reservation: ?retransmit.Reservation = null,
    space: TxSpace = .app,
    tracked: bool = false,
    pto_probe: bool = false,
    response_fin: bool = false,
    ack_eliciting: bool = true,
    /// 迁移校验时显式指定目标地址（PATH_CHALLENGE/PATH_RESPONSE）；为空则用
    /// `NativeConnection.remote_addr`。
    dst_addr: ?RemoteAddr = null,
    data: [1500]u8 = undefined,

    pub fn slice(self: *const PendingTxPacket) []const u8 {
        return self.data[0..self.len];
    }
};

pub const MAX_PENDING_TX: usize = 8;
pub const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;
pub const MAX_CLIENT_FINISHED_BYTES: usize = 4 * 1024;
/// mTLS 客户端握手飞行（Certificate + CertificateVerify + Finished）上限。
pub const MAX_CLIENT_HANDSHAKE_BYTES: usize = 16 * 1024; // allow-hardcoded: 客户端握手飞行上限
/// 服务端握手飞行可能包含 ML-DSA 叶+CA 链与 OCSP staple，允许 64 KiB。
pub const MAX_SERVER_HANDSHAKE_FLIGHT_BYTES: usize = 64 * 1024;

pub const CryptoMessage = struct {
    bytes: []u8 = &.{},
    seen: []u8 = &.{},
    contiguous: usize = 0,
    message_len: ?usize = null,

    pub fn deinit(self: *CryptoMessage, allocator: std.mem.Allocator) void {
        if (self.bytes.len > 0) allocator.free(self.bytes);
        if (self.seen.len > 0) allocator.free(self.seen);
        self.* = .{};
    }

    pub fn append(self: *CryptoMessage, allocator: std.mem.Allocator, offset: u64, data: []const u8, expected_type: u8, max_len: usize) !?[]const u8 {
        if (offset > max_len or data.len > max_len - @as(usize, @intCast(offset))) return error.CryptoMessageTooLarge;
        const start: usize = @intCast(offset);
        if (self.message_len) |total| {
            if (start > total or data.len > total - start) return error.CryptoDataBeyondMessage;
        }
        if (self.bytes.len == 0) {
            self.bytes = try allocator.alloc(u8, max_len);
            errdefer {
                allocator.free(self.bytes);
                self.bytes = &.{};
            }
            self.seen = try allocator.alloc(u8, max_len);
            @memset(self.seen, 0);
        }
        for (data, 0..) |byte, i| {
            const pos = start + i;
            if (self.seen[pos] != 0) {
                if (self.bytes[pos] != byte) return error.CryptoDataConflict;
            } else {
                self.bytes[pos] = byte;
                self.seen[pos] = 1;
            }
        }
        while (self.contiguous < max_len and self.seen[self.contiguous] != 0) self.contiguous += 1;
        if (self.message_len == null and self.contiguous >= 4) {
            if (self.bytes[0] != expected_type) return error.UnexpectedCryptoMessage;
            const body_len = (@as(usize, self.bytes[1]) << 16) | (@as(usize, self.bytes[2]) << 8) | self.bytes[3];
            if (body_len > max_len - 4) return error.CryptoMessageTooLarge;
            self.message_len = body_len + 4;
        }
        if (self.message_len) |total| {
            if (self.contiguous > total) return error.CryptoDataBeyondMessage;
            if (self.contiguous == total) return self.bytes[0..total];
        }
        return null;
    }
};

/// 重组多消息客户端握手 CRYPTO 流（EE + Cert + CV + Finished）。
pub const CryptoStreamBuffer = struct {
    bytes: []u8 = &.{},
    seen: []u8 = &.{},
    contiguous: usize = 0,

    pub fn deinit(self: *CryptoStreamBuffer, allocator: std.mem.Allocator) void {
        if (self.bytes.len > 0) allocator.free(self.bytes);
        if (self.seen.len > 0) allocator.free(self.seen);
        self.* = .{};
    }

    pub fn append(self: *CryptoStreamBuffer, allocator: std.mem.Allocator, offset: u64, data: []const u8, max_len: usize) ![]const u8 {
        if (offset > max_len or data.len > max_len - @as(usize, @intCast(offset))) return error.CryptoMessageTooLarge;
        const start: usize = @intCast(offset);
        if (self.bytes.len == 0) {
            self.bytes = try allocator.alloc(u8, max_len);
            errdefer {
                allocator.free(self.bytes);
                self.bytes = &.{};
            }
            self.seen = try allocator.alloc(u8, max_len);
            @memset(self.seen, 0);
        }
        for (data, 0..) |byte, i| {
            const pos = start + i;
            if (self.seen[pos] != 0) {
                if (self.bytes[pos] != byte) return error.CryptoDataConflict;
            } else {
                self.bytes[pos] = byte;
                self.seen[pos] = 1;
            }
        }
        while (self.contiguous < max_len and self.seen[self.contiguous] != 0) self.contiguous += 1;
        return self.bytes[0..self.contiguous];
    }
};

pub const CryptoLevel = enum { initial, handshake, application };

pub const MAX_RETAINED_STREAMS: usize = @intCast(transport_params.native_max_retained_streams);
/// 客户端后握手 CRYPTO（NewSessionTicket 等）单连接缓冲上限。
pub const MAX_APP_CRYPTO_BYTES: usize = 1 << 16;
pub const MAX_PENDING_RESPONSE_BYTES: usize = 1024 * 1024;
pub const PendingResponse = struct {
    bytes: []const u8,
    cursor: usize = 0,
    owned: bool = false,
    /// 稳定生命周期的 body（静态 mmap）；bytes 发完后从这里按流控切片发送。
    body: []const u8 = &.{},
    body_cursor: usize = 0,
    /// 是否在本条目字节发完后关闭流（FIN）；流式写回会在后续分片到达前保持 false。
    fin: bool = true,
    /// FIN 是否已交给传输层。
    fin_sent: bool = false,
};
pub const PeerConnectionId = struct { sequence: u64, cid: ConnectionId, reset_token: [16]u8 };

pub fn InlineStreamSet(comptime CAPACITY: usize) type {
    return struct {
        items: [CAPACITY]i64 = undefined,
        len: usize = 0,

        pub inline fn count(self: *const @This()) usize {
            return self.len;
        }

        pub fn contains(self: *const @This(), id: i64) bool {
            for (self.items[0..self.len]) |sid| {
                if (sid == id) return true;
            }
            return false;
        }

        pub fn put(self: *@This(), allocator: std.mem.Allocator, id: i64, _: void) !void {
            _ = allocator;
            if (self.contains(id)) return;
            if (self.len >= CAPACITY) return error.StreamStateCapacity;
            self.items[self.len] = id;
            self.len += 1;
        }

        pub fn remove(self: *@This(), id: i64) bool {
            for (self.items[0..self.len], 0..) |sid, i| {
                if (sid == id) {
                    self.items[i] = self.items[self.len - 1];
                    self.len -= 1;
                    return true;
                }
            }
            return false;
        }

        pub const Iterator = struct {
            items: []const i64,
            index: usize = 0,

            pub fn next(it: *Iterator) ?*const i64 {
                if (it.index >= it.items.len) return null;
                const ptr = &it.items[it.index];
                it.index += 1;
                return ptr;
            }
        };

        pub fn keyIterator(self: *const @This()) Iterator {
            return .{ .items = self.items[0..self.len] };
        }

        pub fn clearRetainingCapacity(self: *@This()) void {
            self.len = 0;
        }

        pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            _ = self;
            _ = allocator;
        }
    };
}

pub const PendingResponses = struct {
    pub const CAPACITY: usize = 64;
    pub const Entry = struct {
        key: i64,
        value: PendingResponse,
    };

    items: [CAPACITY]Entry = undefined,
    len: usize = 0,

    pub inline fn count(self: *const PendingResponses) usize {
        return self.len;
    }

    pub fn getOrPut(self: *PendingResponses, allocator: std.mem.Allocator, stream_id: i64) !struct { found_existing: bool, value_ptr: *PendingResponse } {
        _ = allocator;
        for (self.items[0..self.len]) |*entry| {
            if (entry.key == stream_id) {
                return .{ .found_existing = true, .value_ptr = &entry.value };
            }
        }
        if (self.len >= CAPACITY) return error.StreamStateCapacity;
        const idx = self.len;
        self.items[idx] = .{
            .key = stream_id,
            .value = undefined,
        };
        self.len += 1;
        return .{ .found_existing = false, .value_ptr = &self.items[idx].value };
    }

    pub fn remove(self: *PendingResponses, stream_id: i64) bool {
        for (self.items[0..self.len], 0..) |*entry, i| {
            if (entry.key == stream_id) {
                self.items[i] = self.items[self.len - 1];
                self.len -= 1;
                return true;
            }
        }
        return false;
    }

    pub fn fetchRemove(self: *PendingResponses, stream_id: i64) ?Entry {
        for (self.items[0..self.len], 0..) |*entry, i| {
            if (entry.key == stream_id) {
                const ret = entry.*;
                self.items[i] = self.items[self.len - 1];
                self.len -= 1;
                return ret;
            }
        }
        return null;
    }

    pub const Iterator = struct {
        items: []Entry,
        index: usize = 0,

        pub fn next(it: *Iterator) ?struct { key_ptr: *const i64, value_ptr: *PendingResponse } {
            if (it.index >= it.items.len) return null;
            const item = &it.items[it.index];
            it.index += 1;
            return .{ .key_ptr = &item.key, .value_ptr = &item.value };
        }
    };

    pub fn iterator(self: *PendingResponses) Iterator {
        return .{ .items = self.items[0..self.len] };
    }

    pub const ValueIterator = struct {
        items: []Entry,
        index: usize = 0,

        pub fn next(it: *ValueIterator) ?*PendingResponse {
            if (it.index >= it.items.len) return null;
            const item = &it.items[it.index];
            it.index += 1;
            return &item.value;
        }
    };

    pub fn valueIterator(self: *PendingResponses) ValueIterator {
        return .{ .items = self.items[0..self.len] };
    }

    pub fn clearRetainingCapacity(self: *PendingResponses) void {
        self.len = 0;
    }

    pub fn deinit(self: *PendingResponses, allocator: std.mem.Allocator) void {
        _ = self;
        _ = allocator;
    }
};

pub const StreamPool = struct {
    items: [128]*Stream = undefined,
    len: usize = 0,

    pub fn popOrNull(self: *StreamPool) ?*Stream {
        if (self.len == 0) return null;
        self.len -= 1;
        return self.items[self.len];
    }

    pub fn append(self: *StreamPool, item: *Stream) bool {
        if (self.len >= self.items.len) return false;
        self.items[self.len] = item;
        self.len += 1;
        return true;
    }

    pub fn slice(self: *const StreamPool) []*Stream {
        return @constCast(self.items[0..self.len]);
    }
};

pub const TxFastGate = extern struct {
    tx_count: usize = 0,
    tx_head: usize = 0,
    tx_tail: usize = 0,
    next_pacing_ts: u64 = 0,
    bytes_sent: u64 = 0,
    bytes_received: u64 = 0,
    state: ConnectionState = .initial,
    in_tx_pending: bool = false,
    address_validated: bool = false,
    _pad: [13]u8 = [_]u8{0} ** 13,
};
