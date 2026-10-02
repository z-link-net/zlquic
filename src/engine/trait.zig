// engine/trait.zig
// QUIC 引擎抽象接口（VTable 模式）
//
// zlquic 自包含的类型定义，不依赖 zlcore。
// zlcore 引用 zlquic 时，通过此接口驱动 QUIC 引擎。

const std = @import("std");
const crypto_provider = @import("../crypto_provider.zig");
const transport_provider = @import("../transport_provider.zig");

pub const CryptoProvider = crypto_provider.CryptoProvider;
pub const TransportProvider = transport_provider.TransportProvider;

pub const ConnectionId = struct {
    data: [20]u8,
    len: u8,

    pub fn init(bytes: []const u8) ConnectionId {
        var cid: ConnectionId = .{ .data = undefined, .len = @min(bytes.len, 20) };
        @memset(&cid.data, 0);
        @memcpy(cid.data[0..cid.len], bytes[0..cid.len]);
        return cid;
    }

    pub fn hash(self: ConnectionId) u64 {
        return std.mem.hash(u8, self.data[0..self.len]);
    }

    pub fn eql(l: ConnectionId, r: ConnectionId) bool {
        return l.len == r.len and std.mem.eql(u8, l.data[0..l.len], r.data[0..r.len]);
    }

    pub fn copy(self: *ConnectionId, bytes: []const u8) void {
        @memset(&self.data, 0);
        self.len = @min(bytes.len, 20);
        @memcpy(self.data[0..self.len], bytes[0..self.len]);
    }

    pub fn slice(self: ConnectionId) []const u8 {
        return self.data[0..self.len];
    }
};

pub const RemoteAddr = struct {
    ip: u32,
    port: u16,
};

pub const Stats = struct {
    bytes_sent: u64,
    bytes_recv: u64,
    packets_sent: u64,
    packets_recv: u64,
    retransmissions: u64,
    min_rtt: u64,
    smoothed_rtt: u64,
};

/// QUIC 引擎抽象 — 由 zlcore 通过此接口驱动 QUIC 协议处理
///
/// 引擎初始化时需要注入两个 provider：
///   - `crypto` : 加密提供者（由 zlcore 实现，提供 AEAD/HKDF/HP 等能力）
///   - `transport` : UDP 传输提供者（由 zlcore 实现，提供底层收发能力）
pub const QuicEngine = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        deinit: *const fn (*anyopaque) void,

        // 连接管理
        createConnection: *const fn (*anyopaque, ConnectionId) anyerror!void,
        closeConnection: *const fn (*anyopaque, ConnectionId) void,

        // 数据处理
        onUdpPacket: *const fn (*anyopaque, []const u8, RemoteAddr) anyerror!void,

        // 状态查询
        getConnectionStats: *const fn (*anyopaque, ConnectionId) ?Stats,
    };

    pub fn deinit(self: QuicEngine) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn createConnection(self: QuicEngine, conn_id: ConnectionId) !void {
        return self.vtable.createConnection(self.ptr, conn_id);
    }

    pub fn closeConnection(self: QuicEngine, conn_id: ConnectionId) void {
        return self.vtable.closeConnection(self.ptr, conn_id);
    }

    pub fn onUdpPacket(self: QuicEngine, data: []const u8, addr: RemoteAddr) !void {
        return self.vtable.onUdpPacket(self.ptr, data, addr);
    }

    pub fn getConnectionStats(self: QuicEngine, conn_id: ConnectionId) ?Stats {
        return self.vtable.getConnectionStats(self.ptr, conn_id);
    }
};
