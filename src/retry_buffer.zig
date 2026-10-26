// retry_buffer.zig
// 精确重传统计与重传缓冲区管理
//
// 记录每条已发送 QUIC 包的重传状态，支持精确的 PTO/丢包重传统计。
// 配合 ngtcp2 引擎的内部重传机制，提供应用层可观测的重传统计指标。

const std = @import("std");

/// 单条已发送包的追踪记录
pub const PacketTracker = struct {
    /// 包号
    packet_number: u64,
    /// 发送时间戳（纳秒）
    sent_ns: i128,
    /// 包大小（字节）
    size: u16,
    /// 是否已确认
    acked: bool = false,
    /// 是否已判定丢包
    lost: bool = false,
    /// 重传次数
    retransmit_count: u16 = 0,
    /// 最近一次重传时间戳
    last_retransmit_ns: ?i128 = null,
};

/// 重传统计聚合
pub const RetryStats = struct {
    /// 总发送包数
    packets_sent: u64 = 0,
    /// 总确认包数
    packets_acked: u64 = 0,
    /// 总丢包数
    packets_lost: u64 = 0,
    /// 总重传次数
    total_retransmits: u64 = 0,
    /// PTO 触发次数
    pto_count: u64 = 0,
    /// 总发送字节数（含重传）
    bytes_sent: u64 = 0,
    /// 总重传字节数
    bytes_retransmitted: u64 = 0,

    /// 丢包率（0.0~1.0）
    pub fn lossRate(self: *const RetryStats) f64 {
        if (self.packets_sent == 0) return 0.0;
        return @as(f64, @floatFromInt(self.packets_lost)) / @as(f64, @floatFromInt(self.packets_sent));
    }

    /// 重传率（0.0~1.0）
    pub fn retransmitRate(self: *const RetryStats) f64 {
        if (self.packets_sent == 0) return 0.0;
        return @as(f64, @floatFromInt(self.total_retransmits)) / @as(f64, @floatFromInt(self.packets_sent));
    }

    /// 重置统计
    pub fn reset(self: *RetryStats) void {
        self.* = .{};
    }
};

/// 连接级重传追踪器
/// 追踪已发送但未确认的包，提供精确的重传统计
pub const RetryTracker = struct {
    allocator: std.mem.Allocator,
    /// 在途包追踪表（packet_number -> PacketTracker）
    in_flight: std.AutoHashMap(u64, PacketTracker),
    /// 聚合统计
    stats: RetryStats = .{},

    pub fn init(allocator: std.mem.Allocator) RetryTracker {
        return .{
            .allocator = allocator,
            .in_flight = std.AutoHashMap(u64, PacketTracker).init(allocator),
        };
    }

    pub fn deinit(self: *RetryTracker) void {
        self.in_flight.deinit();
    }

    /// 记录新发送的包
    pub fn recordSent(self: *RetryTracker, packet_number: u64, size: u16, now_ns: i128) !void {
        try self.in_flight.put(packet_number, .{
            .packet_number = packet_number,
            .sent_ns = now_ns,
            .size = size,
        });
        self.stats.packets_sent += 1;
        self.stats.bytes_sent += size;
    }

    /// 记录包确认
    pub fn recordAcked(self: *RetryTracker, packet_number: u64) void {
        if (self.in_flight.fetchRemove(packet_number)) |entry| {
            var tracker = entry.value;
            tracker.acked = true;
            self.stats.packets_acked += 1;
        }
    }

    /// 记录包丢包
    pub fn recordLost(self: *RetryTracker, packet_number: u64, now_ns: i128) void {
        if (self.in_flight.getPtr(packet_number)) |tracker| {
            tracker.lost = true;
            tracker.retransmit_count += 1;
            tracker.last_retransmit_ns = now_ns;
            self.stats.packets_lost += 1;
            self.stats.total_retransmits += 1;
            self.stats.bytes_retransmitted += tracker.size;
        }
    }

    /// 记录 PTO 触发
    pub fn recordPto(self: *RetryTracker) void {
        self.stats.pto_count += 1;
    }

    /// 获取当前在途包数量
    pub fn inFlightCount(self: *const RetryTracker) usize {
        return self.in_flight.count();
    }
};

// ============================================================================
// 单元测试
// ============================================================================

test "RetryStats lossRate and retransmitRate" {
    var stats = RetryStats{};
    stats.packets_sent = 100;
    stats.packets_lost = 5;
    stats.total_retransmits = 8;
    try std.testing.expectApproxEqAbs(@as(f64, 0.05), stats.lossRate(), 0.001);
    try std.testing.expectApproxEqAbs(@as(f64, 0.08), stats.retransmitRate(), 0.001);
}

test "RetryTracker basic lifecycle" {
    var tracker = RetryTracker.init(std.testing.allocator);
    defer tracker.deinit();

    try tracker.recordSent(1, 1200, 1000);
    try tracker.recordSent(2, 800, 2000);
    try tracker.recordSent(3, 1500, 3000);
    try std.testing.expectEqual(@as(usize, 3), tracker.inFlightCount());
    try std.testing.expectEqual(@as(u64, 3), tracker.stats.packets_sent);
    try std.testing.expectEqual(@as(u64, 3500), tracker.stats.bytes_sent);

    tracker.recordAcked(1);
    try std.testing.expectEqual(@as(u64, 1), tracker.stats.packets_acked);
    try std.testing.expectEqual(@as(usize, 2), tracker.inFlightCount());

    tracker.recordLost(2, 5000);
    try std.testing.expectEqual(@as(u64, 1), tracker.stats.packets_lost);
    try std.testing.expectEqual(@as(u64, 1), tracker.stats.total_retransmits);
    try std.testing.expectEqual(@as(u64, 800), tracker.stats.bytes_retransmitted);

    tracker.recordPto();
    try std.testing.expectEqual(@as(u64, 1), tracker.stats.pto_count);
}
