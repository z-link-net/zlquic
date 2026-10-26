// zero_rtt.zig
// 0-RTT Early Data 支持（RFC 9000 §14.2, RFC 8446 §2.3）
//
// 提供客户端 0-RTT 数据发送和服务端 0-RTT 数据接收的接口框架。
// 0-RTT 允许客户端在握手完成前发送应用数据，利用 TLS 1.3 PSK（预共享密钥）恢复会话。

const std = @import("std");

/// 0-RTT 状态
pub const ZeroRttState = enum {
    /// 未使用 0-RTT
    disabled,
    /// 客户端：正在发送 0-RTT 数据
    sending,
    /// 服务端：正在接收 0-RTT 数据
    receiving,
    /// 0-RTT 被服务端拒绝（回退到 1-RTT）
    rejected,
    /// 0-RTT 被服务端接受
    accepted,
};

/// PSK（预共享密钥）信息
pub const PskInfo = struct {
    /// PSK 标识符（session ticket）
    identity: []const u8,
    /// PSK 密钥材料
    secret: []const u8,
    /// 密码套件
    cipher_suite: u16,
    /// 创建时间戳（纳秒）
    created_ns: i128,
    /// 最大允许 0-RTT 数据量
    max_early_data_size: u32 = 65536,
};

/// 0-RTT 连接上下文
pub const ZeroRttContext = struct {
    state: ZeroRttState = .disabled,
    /// PSK 信息（客户端恢复时使用）
    psk: ?PskInfo = null,
    /// 已发送/接收的 0-RTT 数据量（字节）
    early_data_bytes: u64 = 0,
    /// 最大 0-RTT 数据量限制
    max_early_data: u32 = 65536,

    /// 检查是否允许发送更多 0-RTT 数据
    pub fn canSendEarlyData(self: *const ZeroRttContext, additional: u32) bool {
        if (self.state != .sending) return false;
        return self.early_data_bytes + additional <= self.max_early_data;
    }

    /// 记录已发送的 0-RTT 数据量
    pub fn recordEarlyDataSent(self: *ZeroRttContext, n: u32) void {
        self.early_data_bytes += n;
    }

    /// 服务端接受 0-RTT
    pub fn accept(self: *ZeroRttContext) void {
        self.state = .accepted;
    }

    /// 服务端拒绝 0-RTT
    pub fn reject(self: *ZeroRttContext) void {
        self.state = .rejected;
    }
};

/// PSK 缓存（存储最近会话的 PSK 以供 0-RTT 恢复使用）
/// P2-13: 使用 HashMap 哈希索引替代线性扫描，O(1) 查找
/// P1-2: insertion_order 改用 swapRemove 替代 orderedRemove，消除 O(N) 内存搬移
pub const PskCache = struct {
    allocator: std.mem.Allocator,
    /// PSK 哈希表（identity → PskInfo）
    entries: std.StringHashMapUnmanaged(PskInfo) = .{},
    /// 最大缓存条目数
    max_entries: usize = 64,
    /// 插入顺序追踪（用于 LRU 淘汰）
    insertion_order: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },

    pub fn init(allocator: std.mem.Allocator) PskCache {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *PskCache) void {
        var iter = self.entries.iterator();
        while (iter.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.secret);
        }
        self.entries.deinit(self.allocator);
        self.insertion_order.deinit(self.allocator);
    }

    /// 添加 PSK 到缓存
    pub fn put(self: *PskCache, psk: PskInfo) !void {
        // 如果已存在同名 identity，先移除旧的
        if (self.entries.fetchRemove(psk.identity)) |old_entry| {
            self.allocator.free(old_entry.key);
            self.allocator.free(old_entry.value.secret);
            // P1-2: 从 insertion_order 中移除旧 key，使用 swapRemove 替代 orderedRemove 避免 O(N) 搬移
            for (self.insertion_order.items, 0..) |k, i| {
                if (std.mem.eql(u8, k, psk.identity)) {
                    _ = self.insertion_order.swapRemove(i);
                    break;
                }
            }
        }

        // LRU 淘汰
        while (self.entries.count() >= self.max_entries) {
            if (self.insertion_order.items.len > 0) {
                // P1-2: 使用 swapRemove 替代 orderedRemove(0)，消除 O(N) 内存搬移
                const oldest_key = self.insertion_order.swapRemove(0);
                if (self.entries.fetchRemove(oldest_key)) |old| {
                    self.allocator.free(old.key);
                    self.allocator.free(old.value.secret);
                }
            } else {
                break;
            }
        }

        // 复制 identity 和 secret（缓存拥有所有权）
        const identity_copy = try self.allocator.dupe(u8, psk.identity);
        const secret_copy = try self.allocator.dupe(u8, psk.secret);
        const stored_psk = PskInfo{
            .identity = identity_copy,
            .secret = secret_copy,
            .cipher_suite = psk.cipher_suite,
            .created_ns = psk.created_ns,
            .max_early_data_size = psk.max_early_data_size,
        };
        try self.entries.put(self.allocator, identity_copy, stored_psk);
        try self.insertion_order.append(self.allocator, identity_copy);

        // 释放调用方传入的 identity 和 secret（缓存持有自己的拷贝）
        // 注意：调用方仍需自行管理原始内存
    }

    /// 查找 PSK（通过 identity 哈希查找，O(1)）
    pub fn lookup(self: *const PskCache, identity: []const u8) ?PskInfo {
        return self.entries.get(identity);
    }
};

// ============================================================================
// 单元测试
// ============================================================================

test "ZeroRttContext basic" {
    var ctx = ZeroRttContext{ .state = .sending };
    try std.testing.expect(ctx.canSendEarlyData(1000));
    ctx.recordEarlyDataSent(50000);
    try std.testing.expect(ctx.canSendEarlyData(15000));
    try std.testing.expect(!ctx.canSendEarlyData(20000)); // 50000 + 20000 > 65536
    ctx.reject();
    try std.testing.expect(!ctx.canSendEarlyData(1));
}

test "PskCache basic" {
    var cache = PskCache.init(std.testing.allocator);
    defer cache.deinit();
    const identity = try std.testing.allocator.dupe(u8, "session-ticket-1");
    defer std.testing.allocator.free(identity);
    const secret = try std.testing.allocator.dupe(u8, "psk-secret-32-bytes-aaaaaaaaaa");
    defer std.testing.allocator.free(secret);
    try cache.put(.{
        .identity = identity,
        .secret = secret,
        .cipher_suite = 0x1301,
        .created_ns = 1000,
    });
    const found = cache.lookup("session-ticket-1");
    try std.testing.expect(found != null);
    try std.testing.expectEqual(@as(u16, 0x1301), found.?.cipher_suite);
    try std.testing.expect(cache.lookup("nonexistent") == null);
}
