// engine/native/congestion.zig
// RFC 9002 QUIC 拥塞控制（NewReno 与 Pacing）
//
// 职责：
//   - 慢启动 (Slow Start)、拥塞避免 (Congestion Avoidance)、快速恢复 (Recovery) 三态管理
//   - 拥塞窗口 (cwnd) 与慢启动阈值 (ssthresh) 精准推进与乘法减半
//   - 带宽利用与发包起搏间隔 (Pacing Interval) 计算

const std = @import("std");

pub const CongestionState = enum {
    slow_start,
    congestion_avoidance,
    recovery,
};

pub const NewReno = struct {
    max_datagram_size: usize = 1200,
    congestion_window: usize = 12000, // 初始 10 个数据报 (RFC 9002 §7.2)
    min_window: usize = 2400, // 2 个数据报
    ssthresh: usize = std.math.maxInt(usize),
    state: CongestionState = .slow_start,
    recovery_start_time_ns: u64 = 0,

    pub fn init(max_datagram_size: usize) NewReno {
        const initial_window = @max(2 * max_datagram_size, @min(10 * max_datagram_size, 14720));
        return .{
            .max_datagram_size = max_datagram_size,
            .congestion_window = initial_window,
            .min_window = 2 * max_datagram_size,
            .ssthresh = std.math.maxInt(usize),
            .state = .slow_start,
        };
    }

    /// 发送权限判定：当前飞行字节数是否低于拥塞窗口
    pub inline fn canSend(self: *const NewReno, bytes_in_flight: usize) bool {
        return bytes_in_flight < self.congestion_window;
    }

    /// 收到报文确认推进拥塞窗口
    pub fn onPacketAcked(self: *NewReno, acked_bytes: usize) void {
        switch (self.state) {
            .slow_start => {
                self.congestion_window += acked_bytes;
                if (self.congestion_window >= self.ssthresh) {
                    self.state = .congestion_avoidance;
                }
            },
            .congestion_avoidance => {
                // 每经过一个完整 RTT 增加约一个满载报文大小
                const inc = (self.max_datagram_size * acked_bytes) / self.congestion_window;
                self.congestion_window += @max(1, inc);
            },
            .recovery => {
                // 恢复期内暂不扩大窗口，直接转入拥塞避免
                self.state = .congestion_avoidance;
            },
        }
    }

    /// 检测到丢包或 ECN-CE 触发拥塞事件
    pub fn onCongestionEvent(self: *NewReno, now_ns: u64, largest_lost_sent_time_ns: u64) void {
        if (largest_lost_sent_time_ns <= self.recovery_start_time_ns) {
            // 丢失的报文是在进入当前恢复期之前发送的，避免反复减半
            return;
        }

        self.recovery_start_time_ns = now_ns;
        // ssthresh = max(cwnd / 2, min_window)
        self.ssthresh = @max(self.congestion_window / 2, self.min_window);
        self.congestion_window = self.ssthresh;
        self.state = .recovery;
    }

    /// 计算起搏间隔（Pacing Interval，纳秒）：发包间隔 = (smoothed_rtt * max_datagram_size) / cwnd
    pub fn computePacingInterval(self: *const NewReno, smoothed_rtt_ns: u64) u64 {
        if (self.congestion_window == 0) return 0;
        return (smoothed_rtt_ns * @as(u64, @intCast(self.max_datagram_size))) / @as(u64, @intCast(self.congestion_window));
    }
};

test "NewReno slow start, congestion avoidance, loss recovery and pacing" {
    const testing = std.testing;
    var cc = NewReno.init(1200);

    try testing.expectEqual(@as(usize, 12000), cc.congestion_window);
    try testing.expectEqual(CongestionState.slow_start, cc.state);
    try testing.expect(cc.canSend(10000));
    try testing.expect(!cc.canSend(13000));

    // 1. 慢启动增长
    cc.onPacketAcked(1200);
    try testing.expectEqual(@as(usize, 13200), cc.congestion_window);

    // 2. 丢包触发拥塞事件
    cc.onCongestionEvent(10_000, 5_000);
    try testing.expectEqual(CongestionState.recovery, cc.state);
    try testing.expectEqual(@as(usize, 6600), cc.congestion_window);
    try testing.expectEqual(@as(usize, 6600), cc.ssthresh);

    // 3. 恢复期收到 ACK -> 转入拥塞避免
    cc.onPacketAcked(1200);
    try testing.expectEqual(CongestionState.congestion_avoidance, cc.state);

    // 4. 起搏间隔计算
    const pacing = cc.computePacingInterval(50_000_000); // RTT = 50ms
    try testing.expect(pacing > 0 and pacing < 50_000_000);
}

