// quic/connection_table.zig
// QUIC 连接表管理（RFC 9000 第 5 章）
//
// 职责：
//   - 基于 Source CID 与 Destination CID 提供 O(1) 极速双向连接路由
//   - 连接创建、查找、移除与生命周期维护
//   - 实施最大连接容量限制防护
//   - 提供超时连接扫描与批量清收（reapExpired）
//
// 并发安全说明（P2-10）：
//   ConnectionTable 本身不是线程安全的。当前架构中，ConnectionTable 由
//   Ngtcp2Engine 单线程驱动（epoll 事件循环 + 回调），不会跨线程并发访问。
//   若未来需要多线程访问（如多 Worker 架构），有以下选项：
//   1. 外部加锁：调用方持有 std.Thread.Mutex 保护所有 ConnectionTable 操作
//   2. 分片锁：按 DCID hash 分 N 个 shard，每 shard 独立锁（降低竞争）
//   3. 无锁读：用 RCU 风格的原子指针读 + epoch GC 写（高性能但实现复杂）
//   当前选择方案 1（外部加锁），因为 ngtcp2 回调路径已保证单线程性。
const std = @import("std");
const conn_mod = @import("connection.zig");
const Connection = conn_mod.Connection;
const trait = @import("../engine/trait.zig");
pub const ConnectionId = trait.ConnectionId;
pub const RemoteAddr = trait.RemoteAddr;

pub const ConnectionTable = struct {
    allocator: std.mem.Allocator,
    by_scid: std.AutoHashMap(ConnectionId, *Connection),
    by_dcid: std.AutoHashMap(ConnectionId, *Connection),
    max_connections: usize,
    // P0-3: 连接→关联 DCID 列表的映射，避免 removeConn 全量扫描 by_dcid
    conn_to_dcids: std.AutoHashMap(*Connection, std.ArrayListUnmanaged(ConnectionId)) = undefined,

    pub fn init(allocator: std.mem.Allocator) ConnectionTable {
        return initWithCapacity(allocator, 65536);
    }


    pub fn initWithCapacity(allocator: std.mem.Allocator, max_connections: usize) ConnectionTable {
        return .{
            .allocator = allocator,
            .by_scid = std.AutoHashMap(ConnectionId, *Connection).init(allocator),
            .by_dcid = std.AutoHashMap(ConnectionId, *Connection).init(allocator),
            .max_connections = max_connections,
            .conn_to_dcids = std.AutoHashMap(*Connection, std.ArrayListUnmanaged(ConnectionId)).init(allocator),
        };
    }

    pub fn deinit(self: *ConnectionTable) void {
        var iter = self.by_scid.iterator();
        while (iter.next()) |entry| {
            entry.value_ptr.*.deinit();
        }
        // P0-3: 清理 conn_to_dcids 中的 ArrayList
        var dcid_iter = self.conn_to_dcids.iterator();
        while (dcid_iter.next()) |entry| {
            entry.value_ptr.deinit(self.allocator);
        }
        self.conn_to_dcids.deinit();
        self.by_scid.deinit();
        self.by_dcid.deinit();
    }

    /// 根据 ConnectionId 查找连接（优先匹配 SCID，未命中则匹配 DCID）
    pub fn get(self: *const ConnectionTable, cid: ConnectionId) ?*Connection {
        if (self.by_scid.get(cid)) |conn| return conn;
        return self.by_dcid.get(cid);
    }

    /// 精确匹配 Source Connection ID
    pub fn getByScid(self: *const ConnectionTable, scid: ConnectionId) ?*Connection {
        return self.by_scid.get(scid);
    }

    /// 精确匹配 Destination Connection ID
    pub fn getByDcid(self: *const ConnectionTable, dcid: ConnectionId) ?*Connection {
        return self.by_dcid.get(dcid);
    }

    /// 创建并注册一条新连接
    pub fn add(
        self: *ConnectionTable,
        scid: ConnectionId,
        dcid: ConnectionId,
        remote_addr: RemoteAddr,
        now_ns: i128,
    ) !*Connection {
        if (self.by_scid.count() >= self.max_connections) {
            return error.ConnectionTableFull;
        }

        const conn = try Connection.init(self.allocator, scid, dcid, remote_addr, now_ns);
        errdefer conn.deinit();

        try self.by_scid.put(scid, conn);
        errdefer _ = self.by_scid.remove(scid);

        if (dcid.len > 0 and !scid.eql(dcid)) {
            try self.by_dcid.put(dcid, conn);
            // P0-3: 记录 conn→dcid 关联
            var dcid_list = self.conn_to_dcids.getPtr(conn);
            if (dcid_list == null) {
                try self.conn_to_dcids.put(conn, .{ .items = &.{}, .capacity = 0 });
                dcid_list = self.conn_to_dcids.getPtr(conn);
            }
            try dcid_list.?.append(self.allocator, dcid);
        }

        return conn;
    }

    /// 将已构造的连接插入表内（用于与底层引擎已有实例绑定）
    pub fn insert(self: *ConnectionTable, conn: *Connection) !void {
        if (self.by_scid.count() >= self.max_connections) {
            return error.ConnectionTableFull;
        }

        try self.by_scid.put(conn.scid, conn);
        errdefer _ = self.by_scid.remove(conn.scid);

        if (conn.dcid.len > 0 and !conn.scid.eql(conn.dcid)) {
            try self.by_dcid.put(conn.dcid, conn);
            // P0-3: 记录 conn→dcid 关联
            var dcid_list = self.conn_to_dcids.getPtr(conn);
            if (dcid_list == null) {
                try self.conn_to_dcids.put(conn, .{ .items = &.{}, .capacity = 0 });
                dcid_list = self.conn_to_dcids.getPtr(conn);
            }
            try dcid_list.?.append(self.allocator, conn.dcid);
        }
    }

    /// 按 ConnectionId 移除并销毁连接
    pub fn remove(self: *ConnectionTable, cid: ConnectionId) void {
        const conn = self.get(cid) orelse return;
        self.removeConn(conn);
    }

    /// 移除并释放指定连接对象
    /// P0-3: 使用 conn_to_dcids 精确删除关联 DCID，消除 O(N) 全量扫描
    pub fn removeConn(self: *ConnectionTable, conn: *Connection) void {
        _ = self.by_scid.remove(conn.scid);
        // 始终尝试从 by_dcid 移除当前 dcid
        if (conn.dcid.len > 0) {
            _ = self.by_dcid.remove(conn.dcid);
        }
        // P0-3: 精确删除所有关联的 DCID（连接迁移场景可能有多组）
        if (self.conn_to_dcids.fetchRemove(conn)) |entry| {
            for (entry.value.items) |dcid| {
                _ = self.by_dcid.remove(dcid);
            }
            var stale = entry.value;
            stale.deinit(self.allocator);
        }
        conn.deinit();
    }

    /// 从表中解绑连接但不销毁内存（转交调用方持有）
    /// P0-3: 使用 conn_to_dcids 精确删除关联 DCID，消除 O(N) 全量扫描
    pub fn extract(self: *ConnectionTable, cid: ConnectionId) ?*Connection {
        const conn = self.get(cid) orelse return null;
        _ = self.by_scid.remove(conn.scid);
        if (conn.dcid.len > 0) {
            _ = self.by_dcid.remove(conn.dcid);
        }
        // P0-3: 精确删除所有关联的 DCID
        if (self.conn_to_dcids.fetchRemove(conn)) |entry| {
            for (entry.value.items) |dcid| {
                _ = self.by_dcid.remove(dcid);
            }
            var stale = entry.value;
            stale.deinit(self.allocator);
        }
        return conn;
    }

    /// 扫描并回收超时的连接
    /// 返回回收的连接总数
    pub fn reapExpired(
        self: *ConnectionTable,
        now_ns: i128,
        default_timeout_ns: i128,
        out_closed: ?*std.ArrayListUnmanaged(*Connection),
    ) usize {
        var to_remove: std.ArrayListUnmanaged(ConnectionId) = .{ .items = &.{}, .capacity = 0 };
        defer to_remove.deinit(self.allocator);

        var iter = self.by_scid.iterator();
        while (iter.next()) |entry| {
            const conn = entry.value_ptr.*;
            const timeout = if (conn.idle_timeout_ns > 0) conn.idle_timeout_ns else default_timeout_ns;
            if (conn.isExpired(now_ns, timeout) or conn.state == .closed) {
                to_remove.append(self.allocator, conn.scid) catch break;
            }
        }

        var reaped: usize = 0;
        for (to_remove.items) |scid| {
            if (out_closed) |list| {
                if (self.extract(scid)) |conn| {
                    conn.state = .closed;
                    list.append(self.allocator, conn) catch {
                        conn.deinit();
                    };
                    reaped += 1;
                }
            } else {
                self.remove(scid);
                reaped += 1;
            }
        }

        return reaped;
    }

    /// 返回当前连接总数
    pub inline fn count(self: *const ConnectionTable) usize {
        return self.by_scid.count();
    }
};

// ============================================================================
// 单元测试
// ============================================================================
test "ConnectionTable CRUD and dual CID indexing" {
    const allocator = std.testing.allocator;
    var table = ConnectionTable.init(allocator);
    defer table.deinit();

    const scid1 = ConnectionId.init("scid_client_001");
    const dcid1 = ConnectionId.init("dcid_server_001");
    const addr = RemoteAddr{ .ip = 0x7F000001, .port = 8443 };

    const conn = try table.add(scid1, dcid1, addr, 1000);
    try std.testing.expectEqual(@as(usize, 1), table.count());

    // SCID 与 DCID 均可精确查到同一连接
    const by_s = table.getByScid(scid1);
    const by_d = table.getByDcid(dcid1);
    const by_any = table.get(dcid1);

    try std.testing.expectEqual(conn, by_s.?);
    try std.testing.expectEqual(conn, by_d.?);
    try std.testing.expectEqual(conn, by_any.?);

    // 移除
    table.remove(scid1);
    try std.testing.expectEqual(@as(usize, 0), table.count());
    try std.testing.expect(table.get(scid1) == null);
    try std.testing.expect(table.get(dcid1) == null);
}

test "ConnectionTable capacity limit" {
    const allocator = std.testing.allocator;
    var table = ConnectionTable.initWithCapacity(allocator, 2);
    defer table.deinit();

    const cid1 = ConnectionId.init("cid_1");
    const cid2 = ConnectionId.init("cid_2");
    const cid3 = ConnectionId.init("cid_3");
    const addr = RemoteAddr{ .ip = 0, .port = 0 };

    _ = try table.add(cid1, cid1, addr, 0);
    _ = try table.add(cid2, cid2, addr, 0);
    try std.testing.expectError(error.ConnectionTableFull, table.add(cid3, cid3, addr, 0));
}

test "ConnectionTable reapExpired" {
    const allocator = std.testing.allocator;
    var table = ConnectionTable.init(allocator);
    defer table.deinit();

    const cid_active = ConnectionId.init("conn_active");
    const cid_old = ConnectionId.init("conn_old");
    const addr = RemoteAddr{ .ip = 0, .port = 0 };

    const c1 = try table.add(cid_active, cid_active, addr, 10_000);
    c1.idle_timeout_ns = 5_000;

    const c2 = try table.add(cid_old, cid_old, addr, 1_000);
    c2.idle_timeout_ns = 2_000;

    // now = 4000: c2 超时 (4000 - 1000 = 3000 >= 2000), c1 未超时 (4000 - 10000 < 5000)
    const reaped = table.reapExpired(4_000, 30_000, null);
    try std.testing.expectEqual(@as(usize, 1), reaped);
    try std.testing.expectEqual(@as(usize, 1), table.count());
    try std.testing.expect(table.get(cid_active) != null);
    try std.testing.expect(table.get(cid_old) == null);
}
