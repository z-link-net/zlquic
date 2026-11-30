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
    if (ack.first_ack_range > ack.largest_acknowledged or ack.ranges.len > frame.MAX_ACK_RANGES) return error.InvalidAckRange;
    var result = AckIntervals{};
    var low = ack.largest_acknowledged - ack.first_ack_range;
    result.ranges[0] = .{ .low = low, .high = ack.largest_acknowledged };
    result.len = 1;
    for (ack.ranges) |range| {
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

    /// 轻量待发包号预检器：仅跟踪 largest 与 gap_count，彻底免除复制整张 gaps 数组（1024 字节）
    pub const Preflight = struct {
        largest: ?u64,
        gap_count: usize,

        pub fn init(history: *const SentNumberHistory) Preflight {
            return .{
                .largest = history.largest,
                .gap_count = history.gap_count,
            };
        }

        pub fn record(self: *Preflight, pn: u64) !void {
            const next = if (self.largest) |largest| blk: {
                if (pn <= largest) return error.NonMonotonicPacketNumber;
                break :blk largest + 1;
            } else 0;
            if (pn > (1 << 62) - 1) return error.InvalidPacketNumber;
            if (pn > next) {
                if (self.gap_count >= max_gaps) return error.SentNumberHistoryFull;
                self.gap_count += 1;
            }
            self.largest = pn;
        }
    };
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

    /// RFC 9002 §5.3：handshake_confirmed=false（握手确认前，Initial/Handshake
    /// 空间的 ACK）必须忽略 peer ack_delay；否则对端尚未建立的定时器补偿会
    /// 系统性压低早期 RTT 样本，污染后续 smoothed_rtt/PTO。
    pub fn update(self: *RttEstimator, latest_rtt_ns: u64, ack_delay_ns: u64, handshake_confirmed: bool) void {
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

        // 经 ack_delay 修正的往返时间（仅握手确认后生效）
        var adjusted_rtt = latest_rtt_ns;
        const effective_delay = if (handshake_confirmed) @min(ack_delay_ns, MAX_ACK_DELAY_NS) else 0;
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

    /// 计算 PTO 超时时长（纳秒）：PTO = smoothed_rtt + max(4*rttvar, kGranularity) [+ max_ack_delay]
    /// RFC 9002 §5.3/A.2.2：max_ack_delay 分量仅对握手确认后（Application space）的
    /// 包生效；对 Initial/Handshake 空间的包加上它会让早期 PTO 比客户端预期多 25ms。
    pub fn computePto(self: *const RttEstimator, pto_count: u32, include_max_ack_delay: bool) u64 {
        const var4 = @max(self.rttvar * 4, K_GRANULARITY_NS);
        const extra = if (include_max_ack_delay) MAX_ACK_DELAY_NS else 0;
        const base_pto = self.smoothed_rtt + var4 + extra;
        // 指数退避：base_pto * 2^pto_count
        const shift: u6 = @intCast(@min(pto_count, 10));
        return base_pto << shift;
    }
};

pub const SentPacket = struct {
    pto_probe: bool = false,
    delivery: ?@import("congestion.zig").DeliverySnapshot = null,
    packet_number: u64 = 0,
    time_sent_ns: u64 = 0,
    bytes_sent: usize = 0,
    ack_eliciting: bool = true,
    in_flight: bool = true,
};

pub const MAX_TRACKED_PACKETS: usize = @import("build_options").native_tracked_packets;

pub const SentPacketTracker = struct {
    bytes_in_flight: usize = 0,
    // count tracks occupied slots. span also includes holes from sparse ACKs.
    count: usize = 0,
    span: usize = 0,
    head: usize = 0,
    largest_acked: ?u64 = null,
    loss_time: ?u64 = null,
    slots: [MAX_TRACKED_PACKETS]?SentPacket = [_]?SentPacket{null} ** MAX_TRACKED_PACKETS,
    retired_probes: [MAX_TRACKED_PACKETS]?SentPacket = [_]?SentPacket{null} ** MAX_TRACKED_PACKETS,
    retired_probes_count: usize = 0,

    pub fn onPacketSent(self: *SentPacketTracker, pkt: SentPacket) !void {
        if (self.count == MAX_TRACKED_PACKETS) return error.TrackerFull;
        if (self.span == MAX_TRACKED_PACKETS) self.compactSlots();

        self.slots[self.slotIndex(self.span)] = pkt;
        self.span += 1;
        if (pkt.in_flight) {
            self.bytes_in_flight += pkt.bytes_sent;
        }
        self.count += 1;
    }

    fn slotIndex(self: *const SentPacketTracker, offset: usize) usize {
        return (self.head + offset) % MAX_TRACKED_PACKETS;
    }

    fn trimHead(self: *SentPacketTracker) void {
        while (self.span > 0 and self.slots[self.head] == null) {
            self.head = self.slotIndex(1);
            self.span -= 1;
        }
    }

    fn compactSlots(self: *SentPacketTracker) void {
        var write: usize = 0;
        for (0..self.span) |read| {
            const src = self.slotIndex(read);
            const packet = self.slots[src] orelse continue;
            if (read != write) {
                self.slots[self.slotIndex(write)] = packet;
                self.slots[src] = null;
            }
            write += 1;
        }
        self.span = write;
    }

    /// Retire only redundant PTO metadata, never an original data packet.
    /// The sent-number history still validates late ACKs. This is not loss.
    pub fn retireProbe(self: *SentPacketTracker) ?u64 {
        for (0..self.span) |i| {
            const idx = self.slotIndex(i);
            const pkt = self.slots[idx] orelse continue;
            if (!pkt.pto_probe) continue;
            var retired: ?*?SentPacket = null;
            for (&self.retired_probes) |*slot| if (slot.* == null) {
                retired = slot;
                break;
            };
            const target = retired orelse return null;
            target.* = pkt; // Still in flight; do not release congestion credit.
            self.retired_probes_count += 1;
            self.slots[idx] = null;
            self.count -= 1;
            self.trimHead();
            return pkt.packet_number;
        }
        return null;
    }

    pub const AckProcessResult = struct {
        acked_packets: u32 = 0,
        acked_bytes: usize = 0,
        delivered_bytes: usize = 0,
        delivery: ?@import("congestion.zig").DeliverySnapshot = null,
        lost_packets: u32 = 0,
        lost_bytes: usize = 0,
        lost_pns: [MAX_TRACKED_PACKETS]u64 = undefined,
        lost_pn_count: usize = 0,
        largest_lost_sent_time_ns: ?u64 = null,
        rtt_sample: ?u64 = null,

        pub fn lostPnSlice(self: *const AckProcessResult) []const u64 {
            return self.lost_pns[0..self.lost_pn_count];
        }
    };

    pub fn ackRttSample(self: *const SentPacketTracker, ack: frame.Frame.AckFrame, now_ns: u64) ?u64 {
        if (self.count == 0) return null;
        var i: usize = self.span;
        while (i > 0) {
            i -= 1;
            const idx = self.slotIndex(i);
            if (self.slots[idx]) |pkt| {
                if (pkt.packet_number == ack.largest_acknowledged and pkt.ack_eliciting and now_ns >= pkt.time_sent_ns)
                    return now_ns - pkt.time_sent_ns;
            }
        }
        return null;
    }

    /// 处理 ACK 帧确认与丢包判定 (RFC 9002 §5, §6)
    pub fn onAckReceived(
        self: *SentPacketTracker,
        largest_acked_pn: u64,
        first_ack_range: u64,
        ack_delay_ns: u64,
        now_ns: u64,
        smoothed_rtt: u64,
        latest_rtt: u64,
    ) AckProcessResult {
        _ = ack_delay_ns;
        return self.onAckFrame(.{ .largest_acknowledged = largest_acked_pn, .ack_delay = 0, .first_ack_range = first_ack_range }, now_ns, smoothed_rtt, latest_rtt);
    }

    pub fn onAckFrame(self: *SentPacketTracker, ack: frame.Frame.AckFrame, now_ns: u64, smoothed_rtt: u64, latest_rtt: u64) AckProcessResult {
        if (self.count == 0 and self.retired_probes_count == 0) return .{};
        const intervals = decodeAckRanges(ack) catch return .{};
        return self.onAckFrameWithIntervals(ack, intervals.slice(), now_ns, smoothed_rtt, latest_rtt);
    }

    pub fn onAckFrameWithIntervals(
        self: *SentPacketTracker,
        ack: frame.Frame.AckFrame,
        intervals: []const retransmit.AckRange,
        now_ns: u64,
        smoothed_rtt: u64,
        latest_rtt: u64,
    ) AckProcessResult {
        var res = AckProcessResult{};
        if (self.count == 0 and self.retired_probes_count == 0) return res;

        if (self.largest_acked == null or ack.largest_acknowledged > self.largest_acked.?) {
            self.largest_acked = ack.largest_acknowledged;
        }

        if (self.retired_probes_count > 0) {
            for (&self.retired_probes) |*slot| {
                const pkt = slot.* orelse continue;
                for (intervals) |interval| {
                    if (pkt.packet_number >= interval.low and pkt.packet_number <= interval.high) {
                        self.bytes_in_flight -|= pkt.bytes_sent;
                        res.acked_packets += 1;
                        res.acked_bytes += pkt.bytes_sent;
                        res.delivered_bytes += pkt.bytes_sent;
                        if (pkt.delivery) |snapshot| {
                            if (res.delivery == null or snapshot.delivered > res.delivery.?.delivered or
                                (snapshot.delivered == res.delivery.?.delivered and snapshot.sent_time_ns > res.delivery.?.sent_time_ns)) res.delivery = snapshot;
                        }
                        slot.* = null;
                        self.retired_probes_count -= 1;
                        break;
                    }
                }
            }
        }
        var i: usize = 0;
        while (i < self.span) : (i += 1) {
            const idx = self.slotIndex(i);
            if (self.slots[idx]) |pkt| {
                if (pkt.packet_number > ack.largest_acknowledged) break;
                var acknowledged = false;
                for (intervals) |interval| {
                    if (pkt.packet_number >= interval.low and pkt.packet_number <= interval.high) {
                        acknowledged = true;
                        break;
                    }
                }
                if (acknowledged) {
                    // 1. 报文落在确认区间内 -> 确认成功
                    if (pkt.in_flight) {
                        res.delivered_bytes += pkt.bytes_sent;
                        if (pkt.delivery) |snapshot| {
                            if (res.delivery == null or snapshot.delivered > res.delivery.?.delivered or
                                (snapshot.delivered == res.delivery.?.delivered and snapshot.sent_time_ns > res.delivery.?.sent_time_ns)) res.delivery = snapshot;
                        }
                    }
                    res.acked_packets += 1;
                    res.acked_bytes += pkt.bytes_sent;
                    if (pkt.in_flight) {
                        self.bytes_in_flight -|= pkt.bytes_sent;
                    }

                    if (pkt.packet_number == ack.largest_acknowledged and pkt.ack_eliciting and now_ns >= pkt.time_sent_ns) {
                        res.rtt_sample = now_ns - pkt.time_sent_ns;
                    }
                    self.slots[idx] = null;
                    self.count -= 1;
                }
                // 若 pkt.packet_number > largest_acked_pn，仍在途发包，保持跟踪
            }
        }

        self.detectLostInto(now_ns, smoothed_rtt, latest_rtt, &res);
        return res;
    }

    /// RFC 9002 §6.1.2: only packets at or below the largest acknowledged
    /// packet are eligible. Future loss deadlines must survive without more ACKs.
    pub fn detectLost(self: *SentPacketTracker, now_ns: u64, smoothed_rtt: u64, latest_rtt: u64) AckProcessResult {
        var res = AckProcessResult{};
        self.detectLostInto(now_ns, smoothed_rtt, latest_rtt, &res);
        return res;
    }

    fn detectLostInto(self: *SentPacketTracker, now_ns: u64, smoothed_rtt: u64, latest_rtt: u64, res: *AckProcessResult) void {
        self.loss_time = null;
        const rtt = @max(smoothed_rtt, latest_rtt);
        const delay = @max(rtt +| (rtt / K_TIME_THRESHOLD_DENOMINATOR), std.time.ns_per_ms);
        if (self.largest_acked) |largest| {
            var i: usize = 0;
            while (i < self.span) : (i += 1) {
                const idx = self.slotIndex(i);
                const pkt = self.slots[idx] orelse continue;
                if (pkt.packet_number > largest) break;
                const deadline = pkt.time_sent_ns +| delay;
                if (largest - pkt.packet_number >= K_PACKET_THRESHOLD or deadline <= now_ns) {
                    res.lost_packets += 1;
                    res.lost_bytes += pkt.bytes_sent;
                    res.lost_pns[res.lost_pn_count] = pkt.packet_number;
                    res.lost_pn_count += 1;
                    res.largest_lost_sent_time_ns = @max(res.largest_lost_sent_time_ns orelse 0, pkt.time_sent_ns);
                    if (pkt.in_flight) self.bytes_in_flight -|= pkt.bytes_sent;
                    self.slots[idx] = null;
                    self.count -= 1;
                } else {
                    self.loss_time = @min(self.loss_time orelse std.math.maxInt(u64), deadline);
                }
            }
            if (self.retired_probes_count > 0) {
                for (&self.retired_probes) |*slot| {
                    const pkt = slot.* orelse continue;
                    if (pkt.packet_number > largest) continue;
                    const deadline = pkt.time_sent_ns +| delay;
                    if (largest - pkt.packet_number >= K_PACKET_THRESHOLD or deadline <= now_ns) {
                        res.lost_packets += 1;
                        res.lost_bytes += pkt.bytes_sent;
                        res.largest_lost_sent_time_ns = @max(res.largest_lost_sent_time_ns orelse 0, pkt.time_sent_ns);
                        self.bytes_in_flight -|= pkt.bytes_sent;
                        slot.* = null;
                        self.retired_probes_count -= 1;
                        if (self.retired_probes_count == 0) break;
                    } else self.loss_time = @min(self.loss_time orelse std.math.maxInt(u64), deadline);
                }
            }
        }
        self.trimHead();
    }
};

test "recovery: RttEstimator initialization, update and PTO computation" {
    const testing = std.testing;
    var rtt = RttEstimator{};

    try testing.expect(rtt.first_sample);
    rtt.update(40_000_000, 2_000_000, true); // 40ms latest_rtt

    try testing.expect(!rtt.first_sample);
    try testing.expectEqual(@as(u64, 40_000_000), rtt.smoothed_rtt);
    try testing.expectEqual(@as(u64, 20_000_000), rtt.rttvar);
    try testing.expectEqual(@as(u64, 40_000_000), rtt.min_rtt);

    // 计算 PTO
    const pto0 = rtt.computePto(0, true);
    // base = 40ms + max(80ms, 1ms) + 25ms = 145ms
    try testing.expectEqual(@as(u64, 145_000_000), pto0);

    // 指数退避 PTO (pto_count = 1) -> 290ms
    const pto1 = rtt.computePto(1, true);
    try testing.expectEqual(@as(u64, 290_000_000), pto1);

    // 握手确认前不含 max_ack_delay：145 - 25 = 120ms
    const pto_hs = rtt.computePto(0, false);
    try testing.expectEqual(@as(u64, 120_000_000), pto_hs);
}

test "recovery: RttEstimator ignores ack_delay before handshake confirmed (RFC 9002 5.3)" {
    const testing = std.testing;
    var rtt = RttEstimator{};
    rtt.update(40_000_000, 0, true); // 首样本：min_rtt = 40ms

    // 握手确认前：100ms 样本携带 20ms 对端 delay，必须不校正
    rtt.update(100_000_000, 20_000_000, false);
    try testing.expectEqual(@as(u64, 40_000_000), rtt.min_rtt);
    const smoothed_no_delay = rtt.smoothed_rtt;

    // 同量条件下握手确认后：应扣除 20ms 后参与平滑，smoothed_rtt 更小
    var rtt2 = RttEstimator{};
    rtt2.update(40_000_000, 0, true);
    rtt2.update(100_000_000, 20_000_000, true);
    try testing.expect(smoothed_no_delay > rtt2.smoothed_rtt);
    try testing.expectEqual(@as(u64, 100_000_000), rtt2.latest_rtt); // latest_rtt 存原始样本，不被 delay 修改
}

test "recovery: SentPacketTracker sent, ack, and packet threshold loss detection" {
    const testing = std.testing;
    var tracker = SentPacketTracker{};

    // 发送 PN 0, 1, 2, 3, 4
    for (0..5) |pn| {
        try tracker.onPacketSent(.{
            .packet_number = pn,
            .time_sent_ns = 1_000_000 + pn * 10_000,
            .bytes_sent = 1200,
            .in_flight = true,
        });
    }

    try testing.expectEqual(@as(usize, 5), tracker.count);
    try testing.expectEqual(@as(usize, 5 * 1200), tracker.bytes_in_flight);

    // 收到针对 PN=4 的 ACK (first_ack_range=0)，且 PN 0, 1 乱序达到 4 - 0 = 4, 4 - 1 = 3 >= kPacketThreshold(3)
    const res = tracker.onAckReceived(4, 0, 1000, 1_100_000, 50_000_000, 0);

    // PN 4 被确认，PN 0, 1 被判定为丢失
    try testing.expectEqual(@as(u32, 1), res.acked_packets);
    try testing.expect(res.lost_packets >= 2);
}

test "recovery: ACK ranges confirm discontiguous packets and report actual lost send time" {
    const testing = std.testing;
    var tracker = SentPacketTracker{};
    for (0..8) |pn| {
        try tracker.onPacketSent(.{
            .packet_number = pn,
            .time_sent_ns = 100 + pn * 10,
            .bytes_sent = 100,
        });
    }
    var ack_ranges1 = [_]frame.AckRange{.{ .gap = 0, .range_length = 1 }};
    var ack = frame.Frame.AckFrame{ .largest_acknowledged = 7, .ack_delay = 0, .first_ack_range = 0, .ranges = &ack_ranges1 };
    const result = tracker.onAckFrame(ack, 200, 1000, 0);
    try testing.expectEqual(@as(u32, 3), result.acked_packets);
    try testing.expectEqual(@as(u32, 4), result.lost_packets); // PN 0..3
    try testing.expectEqual(@as(?u64, 130), result.largest_lost_sent_time_ns);
    try testing.expectEqual(@as(?u64, 30), result.rtt_sample);
    try testing.expectEqual(@as(usize, 100), tracker.bytes_in_flight); // PN 6

    ack.first_ack_range = 8;
    const before = tracker.bytes_in_flight;
    const invalid = tracker.onAckFrame(ack, 300, 1000, 0);
    try testing.expectEqual(@as(u32, 0), invalid.acked_packets);
    try testing.expectEqual(before, tracker.bytes_in_flight);
}

test "recovery: ACK interval decoding validates all ranges before returning" {
    var ack_ranges = [_]frame.AckRange{
        .{ .gap = 1, .range_length = 2 },
        .{ .gap = 0, .range_length = 1 },
    };
    const ack = frame.Frame.AckFrame{ .largest_acknowledged = 10, .ack_delay = 0, .first_ack_range = 1, .ranges = &ack_ranges };
    const intervals = try decodeAckRanges(ack);
    try std.testing.expectEqual(@as(usize, 3), intervals.len);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 9, .high = 10 }, intervals.slice()[0]);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 4, .high = 6 }, intervals.slice()[1]);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 1, .high = 2 }, intervals.slice()[2]);
    ack_ranges[1].gap = 4;
    try std.testing.expectError(error.InvalidAckRange, decodeAckRanges(ack));
}

test "recovery: sent-number history rejects ACK of uncommitted and skipped packets" {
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

test "recovery: sent-number history preflight matches record semantics without copying gaps" {
    var history = SentNumberHistory{};
    try history.record(0);
    try history.record(2);

    var pf = SentNumberHistory.Preflight.init(&history);
    try pf.record(3);
    try pf.record(5);
    try std.testing.expectError(error.NonMonotonicPacketNumber, pf.record(4));

    // 预检不污染原始 history 账本
    try history.validateAck(&.{ .{ .low = 2, .high = 2 }, .{ .low = 0, .high = 0 } });
    try std.testing.expectError(error.AckOfUnsentPacket, history.validateAck(&.{.{ .low = 3, .high = 3 }}));
}

test "recovery: sent-number history refuses a gap before bounded storage is exhausted" {
    var history = SentNumberHistory{};
    for (0..64) |i| try history.record(@as(u64, @intCast(i)) * 2 + 1);
    try std.testing.expectError(error.SentNumberHistoryFull, history.canRecord(129));
    try history.record(128);
    try std.testing.expectError(error.AckOfUnsentPacket, history.validateAck(&.{.{ .low = 126, .high = 128 }}));
}

test "recovery: rx packet-number ranges merge and round-trip through ACK codec" {
    var rx = frame.RxPacketRanges{};
    // 乱序/重复插入：期望合并为 [0,2] [5,6] [10,10]
    for ([_]u64{ 0, 5, 10, 1, 6, 2, 5, 10 }) |pn| rx.insert(pn);
    try std.testing.expectEqual(@as(usize, 3), rx.len);
    try std.testing.expectEqual(@as(u64, 10), rx.largest().?);

    var buf: [64]u8 = undefined;
    const n = try rx.writeAck(&buf, 0);
    var iter = frame.FrameIterator.init(buf[0..n]);
    const decoded = switch (try iter.next() orelse return error.TestUnexpectedError) {
        .ack => |af| af,
        else => return error.TestUnexpectedError,
    };
    const intervals = try decodeAckRanges(decoded);
    try std.testing.expectEqual(@as(usize, 3), intervals.len);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 10, .high = 10 }, intervals.slice()[0]);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 5, .high = 6 }, intervals.slice()[1]);
    try std.testing.expectEqualDeep(retransmit.AckRange{ .low = 0, .high = 2 }, intervals.slice()[2]);

    // 相邻区间应合并：补齐 3,4 后 [0,2] 与 [5,6] 连成 [0,6]
    rx.insert(3);
    rx.insert(4);
    try std.testing.expectEqual(@as(usize, 2), rx.len);

    // 缓冲退化：仅给 16 字节（< 单帧完整 ACK）也不应失败，最低位区间被丢弃
    var tiny: [24]u8 = undefined;
    const tn = try rx.writeAck(&tiny, 0);
    try std.testing.expect(tn > 0);
    var iter2 = frame.FrameIterator.init(tiny[0..tn]);
    _ = try iter2.next();
}

test "recovery: time threshold uses latest RTT and one millisecond granularity" {
    const testing = std.testing;
    const ack = frame.Frame.AckFrame{ .largest_acknowledged = 1, .ack_delay = 0, .first_ack_range = 0 };
    var rising = SentPacketTracker{};
    try rising.onPacketSent(.{ .packet_number = 0, .time_sent_ns = 0, .bytes_sent = 1 });
    try rising.onPacketSent(.{ .packet_number = 1, .time_sent_ns = 10_000_000, .bytes_sent = 1 });
    const result = rising.onAckFrame(ack, 15_000_000, 4_000_000, 20_000_000);
    try testing.expectEqual(@as(u32, 0), result.lost_packets);
    const later = rising.onAckFrame(ack, 22_500_000, 4_000_000, 20_000_000);
    try testing.expectEqual(@as(u32, 1), later.lost_packets);

    var minimum = SentPacketTracker{};
    try minimum.onPacketSent(.{ .packet_number = 0, .time_sent_ns = 0, .bytes_sent = 1 });
    try minimum.onPacketSent(.{ .packet_number = 1, .time_sent_ns = 1, .bytes_sent = 1 });
    try testing.expectEqual(@as(u32, 0), minimum.onAckFrame(ack, 999_999, 1, 1).lost_packets);
    try testing.expectEqual(@as(u32, 1), minimum.onAckFrame(ack, 1_000_000, 1, 1).lost_packets);
}

test "recovery: loss timer expires without another ACK and excludes newer packet numbers" {
    const testing = std.testing;
    var tracker = SentPacketTracker{};
    try tracker.onPacketSent(.{ .packet_number = 0, .time_sent_ns = 0, .bytes_sent = 100 });
    try tracker.onPacketSent(.{ .packet_number = 1, .time_sent_ns = 1_000_000, .bytes_sent = 100 });
    try tracker.onPacketSent(.{ .packet_number = 2, .time_sent_ns = 0, .bytes_sent = 100 });
    const ack = tracker.onAckReceived(1, 0, 0, 2_000_000, 8_000_000, 8_000_000);
    try testing.expectEqual(@as(u32, 0), ack.lost_packets);
    try testing.expectEqual(@as(?u64, 9_000_000), tracker.loss_time);
    const early = tracker.detectLost(8_999_999, 8_000_000, 8_000_000);
    try testing.expectEqual(@as(u32, 0), early.lost_packets);
    const expired = tracker.detectLost(9_000_000, 8_000_000, 8_000_000);
    try testing.expectEqualSlices(u64, &.{0}, expired.lostPnSlice());
    try testing.expectEqual(@as(usize, 100), tracker.bytes_in_flight);
    try testing.expectEqual(@as(?u64, null), tracker.loss_time);
    try testing.expectEqual(@as(u32, 0), tracker.detectLost(99_000_000, 8_000_000, 8_000_000).lost_packets);
}

test "recovery: loss timer uses highest ACK across reordered ACK frames" {
    const testing = std.testing;
    var tracker = SentPacketTracker{};
    try tracker.onPacketSent(.{ .packet_number = 1, .time_sent_ns = 0, .bytes_sent = 100 });
    try tracker.onPacketSent(.{ .packet_number = 3, .time_sent_ns = 0, .bytes_sent = 100 });
    _ = tracker.onAckReceived(3, 0, 0, 1_000_000, 8_000_000, 8_000_000);
    _ = tracker.onAckReceived(0, 0, 0, 2_000_000, 8_000_000, 8_000_000);
    try testing.expectEqual(@as(?u64, 9_000_000), tracker.loss_time);
    try testing.expectEqualSlices(u64, &.{1}, tracker.detectLost(9_000_000, 8_000_000, 8_000_000).lostPnSlice());
}

test "recovery: tracker full preserves outstanding packets and permits reuse after ACK" {
    var tracker = SentPacketTracker{};
    for (0..MAX_TRACKED_PACKETS) |i| try tracker.onPacketSent(.{ .packet_number = i, .bytes_sent = 1200 });
    try std.testing.expectError(error.TrackerFull, tracker.onPacketSent(.{ .packet_number = MAX_TRACKED_PACKETS, .bytes_sent = 1200 }));
    try std.testing.expectEqual(@as(usize, MAX_TRACKED_PACKETS * 1200), tracker.bytes_in_flight);
    try std.testing.expectEqual(@as(u64, 0), tracker.slots[tracker.head].?.packet_number);
    _ = tracker.onAckReceived(0, 0, 0, 1, 1, 1);
    try tracker.onPacketSent(.{ .packet_number = MAX_TRACKED_PACKETS, .bytes_sent = 1200 });
    try std.testing.expectEqual(@as(usize, MAX_TRACKED_PACKETS * 1200), tracker.bytes_in_flight);
}

test "recovery: sparse ACK reuses an interior slot with the older packet still in flight" {
    var tracker = SentPacketTracker{};
    for (0..MAX_TRACKED_PACKETS) |pn| {
        try tracker.onPacketSent(.{ .packet_number = pn, .time_sent_ns = 1, .bytes_sent = 1200 });
    }
    const hole = MAX_TRACKED_PACKETS - 2;
    const ack = frame.Frame.AckFrame{ .largest_acknowledged = hole, .ack_delay = 0, .first_ack_range = 0 };
    // Keep the two preceding packet numbers in flight using the real loss rules.
    const result = tracker.onAckFrame(ack, 2, std.time.ns_per_s, 0);
    try std.testing.expectEqual(@as(u32, 1), result.acked_packets);
    try std.testing.expectEqual(@as(usize, 3), tracker.count);

    // Directly force a wrap while the oldest entry and interior gap remain.
    // The previous loss decision advanced the head, so fill that space first.
    for (MAX_TRACKED_PACKETS..2 * MAX_TRACKED_PACKETS - 3) |pn| {
        try tracker.onPacketSent(.{ .packet_number = pn, .time_sent_ns = 2, .bytes_sent = 1200 });
    }
    try std.testing.expectEqual(@as(usize, MAX_TRACKED_PACKETS), tracker.count);
    try std.testing.expectEqual(@as(u64, hole - 2), tracker.slots[tracker.head].?.packet_number);
    try std.testing.expectEqual(@as(usize, MAX_TRACKED_PACKETS * 1200), tracker.bytes_in_flight);
}

test "recovery: late ACK credits a retired probe without live packets" {
    var tracker = SentPacketTracker{};
    try tracker.onPacketSent(.{ .packet_number = 7, .time_sent_ns = 1, .bytes_sent = 1200, .pto_probe = true });
    try std.testing.expectEqual(@as(?u64, 7), tracker.retireProbe());
    const result = tracker.onAckFrame(.{ .largest_acknowledged = 7, .ack_delay = 0, .first_ack_range = 0 }, 2, 1, 1);
    try std.testing.expectEqual(@as(usize, 1200), result.acked_bytes);
    try std.testing.expectEqual(@as(usize, 0), tracker.bytes_in_flight);
}
