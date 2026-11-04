// engine/native/recovery.zig
// RFC 9002 QUIC 丢包检测与 RTT 估算器
//
// 职责：
//   - RTT 采样与平滑（min_rtt, smoothed_rtt, rttvar，RFC 9002 §5.3）
//   - PTO 探测超时计算（RFC 9002 §5.2.1）与指数退避
//   - 已发送报文账本（SentPacketTracker，零动态分配定长循环缓冲区）
//   - 丢包判定：包号乱序阈值 (kPacketThreshold=3) 与时间乱序阈值 (kTimeThreshold=9/8)

const std = @import("std");

pub const K_PACKET_THRESHOLD: u64 = 3;
pub const K_TIME_THRESHOLD_NUMERATOR: u64 = 9;
pub const K_TIME_THRESHOLD_DENOMINATOR: u64 = 8;
pub const K_GRANULARITY_NS: u64 = 1_000_000; // 1ms
pub const INITIAL_RTT_NS: u64 = 100_000_000; // 100ms
pub const MAX_ACK_DELAY_NS: u64 = 25_000_000; // 25ms 默认

pub const RttEstimator = struct {
    min_rtt: u64 = std.math.maxInt(u64),
    smoothed_rtt: u64 = INITIAL_RTT_NS,
    rttvar: u64 = INITIAL_RTT_NS / 2,
    latest_rtt: u64 = 0,
    first_sample: bool = true,

    pub fn update(self: *RttEstimator, latest_rtt_ns: u64, ack_delay_ns: u64) void {
        self.latest_rtt = latest_rtt_ns;
        if (self.first_sample) {
            self.min_rtt = latest_rtt_ns;
            self.smoothed_rtt = latest_rtt_ns;
            self.rttvar = latest_rtt_ns / 2;
            self.first_sample = false;
            return;
        }

        if (latest_rtt_ns < self.min_rtt) {
            self.min_rtt = latest_rtt_ns;
        }

        // 经 ack_delay 修正的往返时间
        var adjusted_rtt = latest_rtt_ns;
        const effective_delay = @min(ack_delay_ns, MAX_ACK_DELAY_NS);
        if (latest_rtt_ns >= self.min_rtt + effective_delay) {
            adjusted_rtt -= effective_delay;
        }

        // rttvar = 3/4 * rttvar + 1/4 * |smoothed_rtt - adjusted_rtt|
        const diff = if (self.smoothed_rtt > adjusted_rtt)
            self.smoothed_rtt - adjusted_rtt
        else
            adjusted_rtt - self.smoothed_rtt;

        self.rttvar = (self.rttvar * 3 + diff) / 4;
        // smoothed_rtt = 7/8 * smoothed_rtt + 1/8 * adjusted_rtt
        self.smoothed_rtt = (self.smoothed_rtt * 7 + adjusted_rtt) / 8;
    }

    /// 计算 PTO 超时时长（纳秒）：PTO = smoothed_rtt + max(4*rttvar, kGranularity) + max_ack_delay
    pub fn computePto(self: *const RttEstimator, pto_count: u32) u64 {
        const var4 = @max(self.rttvar * 4, K_GRANULARITY_NS);
        const base_pto = self.smoothed_rtt + var4 + MAX_ACK_DELAY_NS;
        // 指数退避：base_pto * 2^pto_count
        const shift: u6 = @intCast(@min(pto_count, 10));
        return base_pto << shift;
    }
};

pub const SentPacket = struct {
    packet_number: u64 = 0,
    time_sent_ns: u64 = 0,
    bytes_sent: usize = 0,
    ack_eliciting: bool = true,
    in_flight: bool = true,
};

pub const MAX_TRACKED_PACKETS: usize = 64;

pub const SentPacketTracker = struct {
    slots: [MAX_TRACKED_PACKETS]?SentPacket = [_]?SentPacket{null} ** MAX_TRACKED_PACKETS,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    bytes_in_flight: usize = 0,
    largest_acked: ?u64 = null,

    pub fn onPacketSent(self: *SentPacketTracker, pkt: SentPacket) void {
        if (self.count == MAX_TRACKED_PACKETS) {
            // 队列已满，淘汰最老的一个
            if (self.slots[self.head]) |old| {
                if (old.in_flight) {
                    self.bytes_in_flight -|= old.bytes_sent;
                }
            }
            self.slots[self.head] = null;
            self.head = (self.head + 1) % MAX_TRACKED_PACKETS;
            self.count -= 1;
        }

        self.slots[self.tail] = pkt;
        if (pkt.in_flight) {
            self.bytes_in_flight += pkt.bytes_sent;
        }
        self.tail = (self.tail + 1) % MAX_TRACKED_PACKETS;
        self.count += 1;
    }

    pub const AckProcessResult = struct {
        acked_packets: u32 = 0,
        acked_bytes: usize = 0,
        lost_packets: u32 = 0,
        lost_bytes: usize = 0,
        rtt_sample: ?u64 = null,
    };

    /// 处理 ACK 帧确认与丢包判定 (RFC 9002 §5, §6)
    pub fn onAckReceived(
        self: *SentPacketTracker,
        largest_acked_pn: u64,
        first_ack_range: u64,
        ack_delay_ns: u64,
        now_ns: u64,
        smoothed_rtt: u64,
    ) AckProcessResult {
        _ = ack_delay_ns;
        var res = AckProcessResult{};
        if (self.count == 0) return res;

        if (self.largest_acked == null or largest_acked_pn > self.largest_acked.?) {
            self.largest_acked = largest_acked_pn;
        }

        // 被当前 ACK 连续确认的区间下界
        const acked_lower: u64 = if (largest_acked_pn >= first_ack_range)
            largest_acked_pn - first_ack_range
        else
            0;

        // 时间乱序损失判定时间阈值：time_threshold = 9/8 * max(smoothed_rtt, 1ms)
        const time_threshold = (smoothed_rtt * K_TIME_THRESHOLD_NUMERATOR) / K_TIME_THRESHOLD_DENOMINATOR;

        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const idx = (self.head + i) % MAX_TRACKED_PACKETS;
            if (self.slots[idx]) |pkt| {
                if (pkt.packet_number >= acked_lower and pkt.packet_number <= largest_acked_pn) {
                    // 1. 报文落在确认区间内 -> 确认成功
                    res.acked_packets += 1;
                    res.acked_bytes += pkt.bytes_sent;
                    if (pkt.in_flight) {
                        self.bytes_in_flight -|= pkt.bytes_sent;
                    }

                    if (pkt.packet_number == largest_acked_pn and now_ns >= pkt.time_sent_ns) {
                        res.rtt_sample = now_ns - pkt.time_sent_ns;
                    }
                    self.slots[idx] = null;
                } else if (pkt.packet_number < acked_lower) {
                    // 2. 报文落后于确认区间 -> 检查是否丢包
                    const pn_gap = largest_acked_pn - pkt.packet_number;
                    const time_elapsed = if (now_ns > pkt.time_sent_ns) now_ns - pkt.time_sent_ns else 0;

                    // 包号乱序 >= 3 或 时间乱序 >= time_threshold -> 判定丢失
                    const is_lost = (pn_gap >= K_PACKET_THRESHOLD) or (time_elapsed >= time_threshold);

                    if (is_lost) {
                        res.lost_packets += 1;
                        res.lost_bytes += pkt.bytes_sent;
                        if (pkt.in_flight) {
                            self.bytes_in_flight -|= pkt.bytes_sent;
                        }
                        self.slots[idx] = null;
                    }
                }
                // 若 pkt.packet_number > largest_acked_pn，仍在途发包，保持跟踪
            }
        }

        // 整理环头部的空槽
        while (self.count > 0 and self.slots[self.head] == null) {
            self.head = (self.head + 1) % MAX_TRACKED_PACKETS;
            self.count -= 1;
        }

        return res;
    }
};

test "RttEstimator initialization, update and PTO computation" {
    const testing = std.testing;
    var rtt = RttEstimator{};

    try testing.expect(rtt.first_sample);
    rtt.update(40_000_000, 2_000_000); // 40ms latest_rtt

    try testing.expect(!rtt.first_sample);
    try testing.expectEqual(@as(u64, 40_000_000), rtt.smoothed_rtt);
    try testing.expectEqual(@as(u64, 20_000_000), rtt.rttvar);
    try testing.expectEqual(@as(u64, 40_000_000), rtt.min_rtt);

    // 计算 PTO
    const pto0 = rtt.computePto(0);
    // base = 40ms + max(80ms, 1ms) + 25ms = 145ms
    try testing.expectEqual(@as(u64, 145_000_000), pto0);

    // 指数退避 PTO (pto_count = 1) -> 290ms
    const pto1 = rtt.computePto(1);
    try testing.expectEqual(@as(u64, 290_000_000), pto1);
}

test "SentPacketTracker sent, ack, and packet threshold loss detection" {
    const testing = std.testing;
    var tracker = SentPacketTracker{};

    // 发送 PN 0, 1, 2, 3, 4
    for (0..5) |pn| {
        tracker.onPacketSent(.{
            .packet_number = pn,
            .time_sent_ns = 1_000_000 + pn * 10_000,
            .bytes_sent = 1200,
            .in_flight = true,
        });
    }

    try testing.expectEqual(@as(usize, 5), tracker.count);
    try testing.expectEqual(@as(usize, 5 * 1200), tracker.bytes_in_flight);

    // 收到针对 PN=4 的 ACK (first_ack_range=0)，且 PN 0, 1 乱序达到 4 - 0 = 4, 4 - 1 = 3 >= kPacketThreshold(3)
    const res = tracker.onAckReceived(4, 0, 1000, 1_100_000, 50_000_000);

    // PN 4 被确认，PN 0, 1 被判定为丢失
    try testing.expectEqual(@as(u32, 1), res.acked_packets);
    try testing.expect(res.lost_packets >= 2);
}

