// engine/native/recovery.zig
// RFC 9002 QUIC 丢包检测与 RTT 估算器
//
// 职责：
//   - RTT 采样与平滑（min_rtt, smoothed_rtt, rttvar，RFC 9002 §5.3）
//   - PTO 探测超时计算（RFC 9002 §5.2.1）与指数退避
//   - 已发送报文账本（SentPacketTracker，零动态分配定长循环缓冲区）
//   - 丢包判定：包号乱序阈值 (kPacketThreshold=3) 与时间乱序阈值 (kTimeThreshold=9/8)

const std = @import("std");
const frame = @import("frame.zig");
const retransmit = @import("retransmit.zig");

pub const AckIntervals = struct {
    ranges: [frame.MAX_ACK_RANGES + 1]retransmit.AckRange = undefined,
    len: usize = 0,

    pub fn slice(self: *const AckIntervals) []const retransmit.AckRange {
        return self.ranges[0..self.len];
    }
};

/// Decode and validate every interval before mutating recovery state. This does
/// not prove that the packet numbers were sent; callers must check that too.
pub fn decodeAckRanges(ack: frame.Frame.AckFrame) !AckIntervals {
    if (ack.first_ack_range > ack.largest_acknowledged or ack.range_count > frame.MAX_ACK_RANGES) return error.InvalidAckRange;
    var result = AckIntervals{};
    var low = ack.largest_acknowledged - ack.first_ack_range;
    result.ranges[0] = .{ .low = low, .high = ack.largest_acknowledged };
    result.len = 1;
    var i: usize = 0;
    while (i < ack.range_count) : (i += 1) {
        const range = ack.ranges[i];
        if (low < 2 or range.gap > low - 2) return error.InvalidAckRange;
        const high = low - range.gap - 2;
        if (range.range_length > high) return error.InvalidAckRange;
        low = high - range.range_length;
        result.ranges[result.len] = .{ .low = low, .high = high };
        result.len += 1;
    }
    return result;
}

/// History for one packet-number space, including ACK-only packets. Sends
/// must be committed in ascending PN order. Gaps are kept to reject ACKs of
/// packet numbers that were allocated but never submitted to the transport.
pub const SentNumberHistory = struct {
    const max_gaps = 64;
    largest: ?u64 = null,
    gaps: [max_gaps]retransmit.AckRange = undefined,
    gap_count: usize = 0,

    /// Must be called before submitting a packet, so a capacity error cannot
    /// occur after the transport has already sent it.
    pub fn canRecord(self: *const SentNumberHistory, pn: u64) !void {
        const next = if (self.largest) |largest| blk: {
            if (pn <= largest) return error.NonMonotonicPacketNumber;
            break :blk largest + 1;
        } else 0;
        if (pn > (1 << 62) - 1) return error.InvalidPacketNumber;
        if (pn > next and self.gap_count == max_gaps) return error.SentNumberHistoryFull;
    }

    /// Commit only after a complete datagram was accepted by the transport.
    pub fn record(self: *SentNumberHistory, pn: u64) !void {
        try self.canRecord(pn);
        const next = if (self.largest) |largest| largest + 1 else 0;
        if (pn > next) {
            self.gaps[self.gap_count] = .{ .low = next, .high = pn - 1 };
            self.gap_count += 1;
        }
        self.largest = pn;
    }

    pub fn validateAck(self: *const SentNumberHistory, ranges: []const retransmit.AckRange) !void {
        const largest = self.largest orelse return error.AckOfUnsentPacket;
        for (ranges) |range| {
            if (range.low > range.high or range.high > largest) return error.AckOfUnsentPacket;
            for (self.gaps[0..self.gap_count]) |gap| {
                if (range.low <= gap.high and gap.low <= range.high) return error.AckOfUnsentPacket;
            }
        }
    }
};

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
        acked_pns: [MAX_TRACKED_PACKETS]u64 = undefined,
        acked_pn_count: usize = 0,
        lost_packets: u32 = 0,
        lost_bytes: usize = 0,
        lost_pns: [MAX_TRACKED_PACKETS]u64 = undefined,
        lost_pn_count: usize = 0,
        largest_lost_sent_time_ns: ?u64 = null,
        rtt_sample: ?u64 = null,

        pub fn ackedPnSlice(self: *const AckProcessResult) []const u64 {
            return self.acked_pns[0..self.acked_pn_count];
        }

        pub fn lostPnSlice(self: *const AckProcessResult) []const u64 {
            return self.lost_pns[0..self.lost_pn_count];
        }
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
        return self.onAckFrame(.{ .largest_acknowledged = largest_acked_pn, .ack_delay = 0, .first_ack_range = first_ack_range }, now_ns, smoothed_rtt);
    }

    pub fn onAckFrame(self: *SentPacketTracker, ack: frame.Frame.AckFrame, now_ns: u64, smoothed_rtt: u64) AckProcessResult {
        var res = AckProcessResult{};
        if (self.count == 0) return res;
        const intervals = decodeAckRanges(ack) catch return res;

        if (self.largest_acked == null or ack.largest_acknowledged > self.largest_acked.?) {
            self.largest_acked = ack.largest_acknowledged;
        }

        // 时间乱序损失判定时间阈值：time_threshold = 9/8 * max(smoothed_rtt, 1ms)
        const time_threshold = (smoothed_rtt * K_TIME_THRESHOLD_NUMERATOR) / K_TIME_THRESHOLD_DENOMINATOR;

        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const idx = (self.head + i) % MAX_TRACKED_PACKETS;
            if (self.slots[idx]) |pkt| {
                var acknowledged = false;
                for (intervals.slice()) |interval| {
                    if (pkt.packet_number >= interval.low and pkt.packet_number <= interval.high) {
                        acknowledged = true;
                        break;
                    }
                }
                if (acknowledged) {
                    // 1. 报文落在确认区间内 -> 确认成功
                    res.acked_packets += 1;
                    res.acked_bytes += pkt.bytes_sent;
                    res.acked_pns[res.acked_pn_count] = pkt.packet_number;
                    res.acked_pn_count += 1;
                    if (pkt.in_flight) {
                        self.bytes_in_flight -|= pkt.bytes_sent;
                    }

                    if (pkt.packet_number == ack.largest_acknowledged and pkt.ack_eliciting and now_ns >= pkt.time_sent_ns) {
                        res.rtt_sample = now_ns - pkt.time_sent_ns;
                    }
                    self.slots[idx] = null;
                } else if (pkt.packet_number < ack.largest_acknowledged) {
                    // 2. 报文落后于确认区间 -> 检查是否丢包
                    const pn_gap = ack.largest_acknowledged - pkt.packet_number;
                    const time_elapsed = if (now_ns > pkt.time_sent_ns) now_ns - pkt.time_sent_ns else 0;

                    // 包号乱序 >= 3 或 时间乱序 >= time_threshold -> 判定丢失
                    const is_lost = (pn_gap >= K_PACKET_THRESHOLD) or (time_elapsed >= time_threshold);

                    if (is_lost) {
                        res.lost_packets += 1;
                        res.lost_bytes += pkt.bytes_sent;
                        res.lost_pns[res.lost_pn_count] = pkt.packet_number;
                        res.lost_pn_count += 1;
                        if (res.largest_lost_sent_time_ns == null or pkt.time_sent_ns > res.largest_lost_sent_time_ns.?) {
                            res.largest_lost_sent_time_ns = pkt.time_sent_ns;
                        }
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

test "ACK ranges confirm discontiguous packets and report actual lost send time" {
    const testing = std.testing;
    var tracker = SentPacketTracker{};
    for (0..8) |pn| {
        tracker.onPacketSent(.{
            .packet_number = pn,
            .time_sent_ns = 100 + pn * 10,
            .bytes_sent = 100,
        });
    }
    var ack = frame.Frame.AckFrame{ .largest_acknowledged = 7, .ack_delay = 0, .first_ack_range = 0, .range_count = 1 };
    ack.ranges[0] = .{ .gap = 0, .range_length = 1 }; // PN 7 and PN 4..5
    const result = tracker.onAckFrame(ack, 200, 1000);
    try testing.expectEqual(@as(u32, 3), result.acked_packets);
    try testing.expectEqual(@as(u32, 4), result.lost_packets); // PN 0..3
    try testing.expectEqual(@as(?u64, 130), result.largest_lost_sent_time_ns);
    try testing.expectEqual(@as(?u64, 30), result.rtt_sample);
    try testing.expectEqual(@as(usize, 100), tracker.bytes_in_flight); // PN 6

    ack.first_ack_range = 8;
    const before = tracker.bytes_in_flight;
    const invalid = tracker.onAckFrame(ack, 300, 1000);
    try testing.expectEqual(@as(u32, 0), invalid.acked_packets);
    try testing.expectEqual(before, tracker.bytes_in_flight);
}

test "ACK interval decoding validates all ranges before returning" {
    var ack = frame.Frame.AckFrame{ .largest_acknowledged = 10, .ack_delay = 0, .first_ack_range = 1, .range_count = 2 };
    ack.ranges[0] = .{ .gap = 1, .range_length = 2 };
    ack.ranges[1] = .{ .gap = 0, .range_length = 1 };
    const intervals = try decodeAckRanges(ack);
    try std.testing.expectEqual(@as(usize, 3), intervals.len);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 9, .high = 10 }, intervals.slice()[0]);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 4, .high = 6 }, intervals.slice()[1]);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 1, .high = 2 }, intervals.slice()[2]);
    ack.ranges[1].gap = 4;
    try std.testing.expectError(error.InvalidAckRange, decodeAckRanges(ack));
}

test "sent-number history rejects ACK of uncommitted and skipped packets" {
    var history = SentNumberHistory{};
    try history.canRecord(0);
    try std.testing.expectError(error.AckOfUnsentPacket, history.validateAck(&.{.{ .low = 0, .high = 0 }}));
    try history.record(0);
    try history.record(2); // PN 1 was allocated but never sent.
    try history.validateAck(&.{ .{ .low = 2, .high = 2 }, .{ .low = 0, .high = 0 } });
    try std.testing.expectError(error.AckOfUnsentPacket, history.validateAck(&.{.{ .low = 0, .high = 2 }}));
    try std.testing.expectError(error.AckOfUnsentPacket, history.validateAck(&.{.{ .low = 3, .high = 3 }}));
    try std.testing.expectError(error.NonMonotonicPacketNumber, history.record(1));
    // Preflight a batch against a copy; a rejected batch leaves history intact.
    var trial = history;
    try trial.record(3);
    try trial.record(5);
    try std.testing.expectError(error.AckOfUnsentPacket, history.validateAck(&.{.{ .low = 3, .high = 3 }}));
    history = trial;
    try std.testing.expectError(error.AckOfUnsentPacket, history.validateAck(&.{.{ .low = 3, .high = 5 }}));
    try history.validateAck(&.{ .{ .low = 3, .high = 3 }, .{ .low = 5, .high = 5 } });
}

test "sent-number history refuses a gap before bounded storage is exhausted" {
    var history = SentNumberHistory{};
    for (0..64) |i| try history.record(@as(u64, @intCast(i)) * 2 + 1);
    try std.testing.expectError(error.SentNumberHistoryFull, history.canRecord(129));
    try history.record(128);
    try std.testing.expectError(error.AckOfUnsentPacket, history.validateAck(&.{.{ .low = 126, .high = 128 }}));
}

