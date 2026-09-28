// quic/connection.zig
// QUIC 连接抽象与连接表（RFC 9000 第 5 章）
//
// 职责：
//   - 维护单条 QUIC 连接的生命周期（CID、对端地址、状态、流映射表）
//   - 维护连接内的所有活跃 Stream，提供按 StreamId 的多路复用查找
//   - ConnectionTable: 提供基于 ConnectionId 的极速连接查找与生命周期管理
const std = @import("std");
const stream_mod = @import("stream.zig");
const Stream = stream_mod.Stream;
const trait = @import("../engine/trait.zig");
pub const ConnectionId = trait.ConnectionId;
pub const RemoteAddr = trait.RemoteAddr;

pub const ConnectionState = enum {
    initial,
    handshaking,
    established,
    closing,
    draining,
    closed,
};

pub const Connection = struct {
    allocator: std.mem.Allocator,
    scid: ConnectionId, // Source Connection ID
    dcid: ConnectionId, // Destination Connection ID
    remote_addr: RemoteAddr,
    state: ConnectionState = .initial,

    // 底层协议引擎句柄（例如 *c.ngtcp2_conn）
    engine_conn: ?*anyopaque = null,

    // 连接内部的流集合（按 StreamId 索引）
    streams: std.AutoHashMap(i64, *Stream),

    // 活跃统计与时间戳
    created_at_ns: i128,
    last_active_ns: i128,
    bytes_sent: u64 = 0,
    bytes_recv: u64 = 0,
    packets_sent: u64 = 0,
    packets_recv: u64 = 0,

    // 用户业务上下文指针（供应用层挂载 RequestContext 等）
    user_data: ?*anyopaque = null,

    pub fn init(
        allocator: std.mem.Allocator,
        scid: ConnectionId,
        dcid: ConnectionId,
        remote_addr: RemoteAddr,
        now_ns: i128,
    ) !*Connection {
        const conn = try allocator.create(Connection);
        conn.* = .{
            .allocator = allocator,
            .scid = scid,
            .dcid = dcid,
            .remote_addr = remote_addr,
            .streams = std.AutoHashMap(i64, *Stream).init(allocator),
            .created_at_ns = now_ns,
            .last_active_ns = now_ns,
        };
        return conn;
    }

    pub fn deinit(self: *Connection) void {
        var iter = self.streams.iterator();
        while (iter.next()) |entry| {
            entry.value_ptr.*.deinit();
        }
        self.streams.deinit();
        self.allocator.destroy(self);
    }

    /// 获取或创建指定 ID 的流
    pub fn getOrCreateStream(self: *Connection, stream_id: i64) !*Stream {
        if (self.streams.get(stream_id)) |s| {
            return s;
        }

        const s = try Stream.init(self.allocator, stream_id);
        errdefer s.deinit();
        try self.streams.put(stream_id, s);
        return s;
    }

    /// 查询流
    pub fn getStream(self: *const Connection, stream_id: i64) ?*Stream {
        return self.streams.get(stream_id);
    }

    /// 关闭并移除指定流
    pub fn closeStream(self: *Connection, stream_id: i64) void {
        if (self.streams.fetchRemove(stream_id)) |entry| {
            entry.value.deinit();
        }
    }

    /// 更新连接活跃时间戳
    pub inline fn touch(self: *Connection, now_ns: i128) void {
        self.last_active_ns = now_ns;
    }

    /// 判断连接是否已超时
    pub inline fn isExpired(self: *const Connection, now_ns: i128, timeout_ns: i128) bool {
        return (now_ns - self.last_active_ns) > timeout_ns;
    }
};

/// ConnectionTable: 按 ConnectionId 索引的管理表
pub const ConnectionTable = struct {
    allocator: std.mem.Allocator,
    connections: std.AutoHashMap(ConnectionId, *Connection),

    pub fn init(allocator: std.mem.Allocator) ConnectionTable {
        return .{
            .allocator = allocator,
            .connections = std.AutoHashMap(ConnectionId, *Connection).init(allocator),
        };
    }

    pub fn deinit(self: *ConnectionTable) void {
        var iter = self.connections.iterator();
        while (iter.next()) |entry| {
            entry.value_ptr.*.deinit();
        }
        self.connections.deinit();
    }

    pub fn get(self: *const ConnectionTable, cid: ConnectionId) ?*Connection {
        return self.connections.get(cid);
    }

    pub fn add(
        self: *ConnectionTable,
        scid: ConnectionId,
        dcid: ConnectionId,
        remote_addr: RemoteAddr,
        now_ns: i128,
    ) !*Connection {
        const conn = try Connection.init(self.allocator, scid, dcid, remote_addr, now_ns);
        errdefer conn.deinit();
        try self.connections.put(scid, conn);
        return conn;
    }

    pub fn remove(self: *ConnectionTable, cid: ConnectionId) void {
        if (self.connections.fetchRemove(cid)) |entry| {
            entry.value.deinit();
        }
    }

    pub inline fn count(self: *const ConnectionTable) usize {
        return self.connections.count();
    }
};

// ============================================================================
// 单元测试
// ============================================================================
test "Connection and Stream lifecycle" {
    const allocator = std.testing.allocator;
    const cid = ConnectionId.init("test_cid_001");
    const addr = RemoteAddr{ .ip = 0x7F000001, .port = 8080 };
    const now: i128 = 1000_000_000;

    const conn = try Connection.init(allocator, cid, cid, addr, now);
    defer conn.deinit();

    try std.testing.expectEqual(ConnectionState.initial, conn.state);
    try std.testing.expectEqual(@as(usize, 0), conn.streams.count());

    // 创建 Stream 0 和 Stream 4
    const s0 = try conn.getOrCreateStream(0);
    _ = try s0.write("request payload");
    try std.testing.expectEqual(@as(usize, 1), conn.streams.count());

    const s4 = try conn.getOrCreateStream(4);
    try std.testing.expectEqual(@as(usize, 2), conn.streams.count());
    _ = s4;

    // 获取并验证
    const found = conn.getStream(0);
    try std.testing.expect(found != null);
    try std.testing.expectEqualStrings("request payload", found.?.getPendingTxData());

    // 移除单个流
    conn.closeStream(0);
    try std.testing.expectEqual(@as(usize, 1), conn.streams.count());
    try std.testing.expect(conn.getStream(0) == null);
}

test "ConnectionTable CRUD" {
    const allocator = std.testing.allocator;
    var table = ConnectionTable.init(allocator);
    defer table.deinit();

    const cid1 = ConnectionId.init("client_conn_1");
    const cid2 = ConnectionId.init("client_conn_2");
    const addr = RemoteAddr{ .ip = 0x0A000001, .port = 4433 };

    _ = try table.add(cid1, cid1, addr, 100);
    _ = try table.add(cid2, cid2, addr, 200);
    try std.testing.expectEqual(@as(usize, 2), table.count());

    try std.testing.expect(table.get(cid1) != null);
    try std.testing.expect(table.get(cid2) != null);

    table.remove(cid1);
    try std.testing.expectEqual(@as(usize, 1), table.count());
    try std.testing.expect(table.get(cid1) == null);
    try std.testing.expect(table.get(cid2) != null);
}
