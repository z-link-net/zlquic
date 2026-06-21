const std = @import("std");
const zlcore = @import("zlcore");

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
