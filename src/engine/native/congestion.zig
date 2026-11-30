// engine/native/congestion.zig
// RFC 9002 QUIC 拥塞控制（BBRv1 / BBRv2 / BBRv3 / CUBIC RFC 8312 / NewReno RFC 9002 与 Pacing）
//
// 职责：
//   - 慢启动 (Slow Start)、拥塞避免 (Congestion Avoidance)、恢复 (Recovery) 三态管理
//   - BBRv1 (draft-cardwell-iccrg-bbr-congestion-control)：BtlBw/MinRTT 瓶颈模型，
//     Startup/Drain/ProbeBW/ProbeRTT 四阶段，基于 BDP 计算 cwnd 与起搏速率，
//     不以丢包作为拥塞信号盲目折半窗口
//   - BBRv2：在 v1 模型上叠加 per-round 丢包率阈值 (2%) 信号、inflight_hi 上界
//     与独立 recover 收敛阶段（Startup 退出阈值收紧为连续 2 轮增长 <3%），
//     与 zlink TCP BBR2 (zlink/src/cc/bbr2.zig) 同口径
//   - BBRv3 (draft-cardwell-bbr-congestion-control)：ProbeBW 改 6 相位增益循环，
//     丢包时把在途量定为 inflight_hi 探测上界但不离开 ProbeBW（drain-to-target），
//     ProbeRTT 窗口取 min(4 个数据报, BDP) 适配浅 BDP 路径
//   - CUBIC (RFC 8312) 凹凸三次函数与 TCP 友好区自适应窗口调节
//   - NewReno (RFC 9002) 稳态保守窗口调节
//   - 拥塞窗口 (cwnd) 与慢启动阈值 (ssthresh) 精准推进与乘法减半
//   - 带宽利用与发包起搏间隔 (Pacing Interval) 计算

const std = @import("std");
pub const QuicConfig = @import("../../config.zig").QuicConfig;

pub const CongestionState = enum {
    slow_start,
    congestion_avoidance,
    recovery,
};

/// BBR 家族阶段状态机（对齐 draft-cardwell / BBRv2 实现）
pub const BbrMode = enum {
    /// 启动：2.885x 增益指数探测带宽
    startup,
    /// 排空：1/2.885 增益排空 Startup 期在瓶颈队列积压的数据
    drain,
    /// 带宽巡航：v1/v2 为 8 相位、v3 为 6 相位 pacing gain 周期轮换
    probe_bw,
    /// RTT 探测：每 10s 压低 cwnd 持续 200ms 测真实 RTprop
    probe_rtt,
    /// 恢复（仅 BBRv2）：命中丢包率阈值后 PRR 式收敛一个 RTT 轮再回 ProbeBW
    recover,
};

/// BBR 家族版本选择（由 algo 推导）
pub const BbrVersion = enum { v1, v2, v3 };

/// BBR 增益与控制常量（v1 与 zlink TCP BBR 同口径；v2 对齐 zlink Bbr2Constants）
const BbrConst = struct {
    pub const HIGH_GAIN: f64 = 2.885390081777927; // 2/ln2
    pub const DRAIN_GAIN: f64 = 0.34657359027997264; // 1/HIGH_GAIN
    pub const PROBE_BW_GAINS: [8]f64 = .{ 1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0 };
    /// BBRv3 draft：6 相位 {UP, DOWN, cruise×4}
    pub const PROBE_BW_GAINS_V3: [6]f64 = .{ 1.25, 0.75, 1.0, 1.0, 1.0, 1.0 };
    pub const CWND_GAIN: f64 = 2.0;
    pub const RECOVER_CWND_GAIN_V2: f64 = 1.73;
    pub const MIN_CWND_DATAGRAMS: usize = 4; // v1/v3 ProbeRTT 上限
    pub const MIN_CWND_DATAGRAMS_V2: usize = 2; // v2 保底/ProbeRTT 窗口
    pub const PROBE_RTT_INTERVAL_NS: u64 = 10 * std.time.ns_per_s;
    pub const PROBE_RTT_DURATION_NS: u64 = 200 * std.time.ns_per_ms;
    pub const STARTUP_GROWTH_TARGET: f64 = 1.25; // v1/v3
    pub const STARTUP_ROUNDS_THRESHOLD: u8 = 3; // v1/v3
    /// BBRv2 Startup 退出：连续 2 轮带宽增长 <3%（比 v1 更保守，对齐 zlink）
    pub const V2_STARTUP_GROWTH_TARGET: f64 = 1.03;
    pub const V2_STARTUP_ROUNDS_THRESHOLD: u8 = 2;
    /// BBRv2 丢包率阈值 2%（per-mille 定点）
    pub const V2_LOSS_THRESH_PERMILLE: u32 = 20;
    pub const MIN_RTT_FLOOR_NS: u64 = 50 * std.time.ns_per_us;
    pub const BTLBW_FILTER_LEN: usize = 10;
    pub const MIN_PHASE_DURATION_NS: u64 = 1 * std.time.ns_per_ms;
};

/// Connection-wide delivery snapshots use actual committed sends, across PN spaces.
pub var app_limited_signals: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

pub const DeliverySnapshot = struct {
    delivered: u64,
    delivered_time_ns: u64,
    first_sent_time_ns: u64,
    sent_time_ns: u64,
    app_limited: bool,
};

pub const DeliverySampler = struct {
    delivered: u64 = 0,
    delivered_time_ns: u64 = 0,
    first_sent_time_ns: u64 = 0,
    initialized: bool = false,
    app_limited_until: ?u64 = null,

    pub fn sent(self: *DeliverySampler, now: u64, flight: usize, bytes: usize, app_limited: bool) DeliverySnapshot {
        if (!self.initialized or flight == 0) {
            self.initialized = true;
            self.delivered_time_ns = now;
            self.first_sent_time_ns = now;
        }
        if (app_limited) self.app_limited_until = self.delivered +| @as(u64, @intCast(flight)) +| @as(u64, @intCast(bytes));
        return .{ .delivered = self.delivered, .delivered_time_ns = self.delivered_time_ns, .first_sent_time_ns = self.first_sent_time_ns, .sent_time_ns = now, .app_limited = self.app_limited_until != null };
    }

    pub const Sample = struct { rate: u64, app_limited: bool };
    pub fn acked(self: *DeliverySampler, bytes: usize, snapshot: ?DeliverySnapshot, now: u64) ?Sample {
        self.delivered +|= @as(u64, @intCast(bytes));
        self.delivered_time_ns = now;
        if (self.app_limited_until) |limit| {
            if (self.delivered > limit) self.app_limited_until = null;
        }
        const pkt = snapshot orelse return null;
        if (now < pkt.delivered_time_ns or pkt.sent_time_ns < pkt.first_sent_time_ns or self.delivered < pkt.delivered) return null;
        const interval = @max(now - pkt.delivered_time_ns, pkt.sent_time_ns - pkt.first_sent_time_ns);
        if (interval == 0) return null;
        self.first_sent_time_ns = @max(self.first_sent_time_ns, pkt.sent_time_ns);
        const rate = @as(u128, self.delivered - pkt.delivered) * std.time.ns_per_s / interval;
        return .{ .rate = @intCast(@min(rate, std.math.maxInt(u64))), .app_limited = pkt.app_limited };
    }
};

/// 统一拥塞控制器（支持 BBRv1 / CUBIC RFC 8312 / NewReno RFC 9002）
pub const CongestionController = struct {
    delivery: DeliverySampler = .{},
    algo: QuicConfig.CongestionControl = .cubic,
    max_datagram_size: usize = 1200,
    congestion_window: usize = 12000, // 初始 10 个数据报 (RFC 9002 §7.2)
    min_window: usize = 2400, // 2 个数据报
    ssthresh: usize = std.math.maxInt(usize),
    state: CongestionState = .slow_start,
    recovery_start_time_ns: u64 = 0,
    recovery_started: bool = false,

    // CUBIC 状态量 (RFC 8312)
    epoch_start_time_ns: u64 = 0,
    w_max: usize = 0,
    w_last_max: usize = 0,
    k_sec: f64 = 0.0,
    w_max_pkts: f64 = 10.0,
    c: f64 = 0.4, // RFC 8312 §5.1 C = 0.4
    beta: f64 = 0.7, // RFC 8312 §4.5 beta = 0.7
    fast_convergence: bool = true,

    // ---- BBR 家族模型状态量（v1/v2/v3 共用）----
    bbr_mode: BbrMode = .startup,
    bbr_pacing_gain: f64 = BbrConst.HIGH_GAIN,
    bbr_cwnd_gain: f64 = BbrConst.HIGH_GAIN,
    /// 瓶颈带宽滤波器：10 个交付轮次的最大速率（bytes/sec）
    bbr_btlbw_rounds: [BbrConst.BTLBW_FILTER_LEN]u64 = [_]u64{0} ** BbrConst.BTLBW_FILTER_LEN,
    bbr_btlbw_values: [BbrConst.BTLBW_FILTER_LEN]u64 = [_]u64{0} ** BbrConst.BTLBW_FILTER_LEN,
    bbr_btlbw_count: usize = 0,
    bbr_min_rtt_ns: u64 = 0,
    bbr_min_rtt_stamp_ns: u64 = 0,
    bbr_round: u64 = 0,
    bbr_round_end_delivered: u64 = 0,
    bbr_sample_round: ?bool = null,
    bbr_sample_app_limited: bool = false,
    bbr_round_acked: usize = 0,
    bbr_startup_last_bw: u64 = 0,
    bbr_startup_slow_rounds: u8 = 0,
    bbr_filled_pipe: bool = false,
    bbr_probe_phase: usize = 0,
    bbr_probe_phase_stamp_ns: u64 = 0,
    bbr_probe_rtt_stamp_ns: u64 = 0,
    bbr_pacing_rate_bps: u64 = 0,
    /// v2/v3：探测上界（0 表示无上界）。v2 在 recover 定界，v3 在 ProbeBW
    /// 丢包时定界，ProbeRTT 结束后清空重新探测。
    bbr_inflight_hi: usize = 0,
    /// v2：per-round 丢包率统计（per-mille，EWMA 15/16 平滑，对齐 zlink）
    bbr_round_delivered_pkts: usize = 0,
    bbr_round_lost_pkts: usize = 0,
    bbr_loss_rate_permille: u32 = 0,
    /// v2：recover 至少经历一个完整 RTT 轮
    bbr_recover_round_seen: bool = false,

    pub fn isBbrFamily(algo: QuicConfig.CongestionControl) bool {
        return switch (algo) {
            .bbr, .bbr2, .bbr3 => true,
            .cubic, .reno => false,
        };
    }

    fn bbrVersionOf(algo: QuicConfig.CongestionControl) BbrVersion {
        return switch (algo) {
            .bbr => .v1,
            .bbr2 => .v2,
            .bbr3 => .v3,
            .cubic, .reno => .v1,
        };
    }

    inline fn bbrVersion(self: *const CongestionController) BbrVersion {
        return bbrVersionOf(self.algo);
    }

    inline fn bbrMinCwnd(self: *const CongestionController) usize {
        const pkts: usize = if (self.bbrVersion() == .v2) BbrConst.MIN_CWND_DATAGRAMS_V2 else BbrConst.MIN_CWND_DATAGRAMS;
        return pkts * self.max_datagram_size;
    }

    fn bbrProbeGains(self: *const CongestionController) []const f64 {
        return switch (self.bbrVersion()) {
            .v3 => &BbrConst.PROBE_BW_GAINS_V3,
            .v1, .v2 => &BbrConst.PROBE_BW_GAINS,
        };
    }

    /// 是否处于"主动抬高在途量探测带宽"阶段——v2/v3 仅在此时把丢包视为真拥塞
    fn bbrInProbingForBw(self: *const CongestionController) bool {
        return switch (self.bbr_mode) {
            .startup => !self.bbr_filled_pipe,
            .probe_bw => self.bbr_probe_phase == 0, // 仅 UP 相位在抬高
            .drain, .probe_rtt, .recover => false,
        };
    }

    pub fn init(algo: QuicConfig.CongestionControl, max_datagram_size: usize) CongestionController {
        const initial_window = @max(2 * max_datagram_size, @min(10 * max_datagram_size, 14720));
        const min_window = 2 * max_datagram_size;
        return .{
            .algo = algo,
            .max_datagram_size = max_datagram_size,
            .congestion_window = initial_window,
            .min_window = min_window,
            .ssthresh = std.math.maxInt(usize),
            .state = .slow_start,
            .w_max = initial_window,
            .w_max_pkts = @as(f64, @floatFromInt(initial_window / max_datagram_size)),
            // BBR 初始起搏速率：假定 1ms 交付初始窗口（与 TCP BBR 同口径），
            // 首个真实 RTT 采样后立即被 BtlBw*gain 替换。
            .bbr_pacing_rate_bps = if (isBbrFamily(algo)) initial_window * 1000 else 0,
        };
    }

    /// 发送权限判定：当前飞行字节数是否低于拥塞窗口
    pub inline fn canSend(self: *const CongestionController, bytes_in_flight: usize) bool {
        return bytes_in_flight < self.congestion_window;
    }

    pub fn onPacketAckedWithDelivery(self: *CongestionController, bytes: usize, now: u64, smoothed_rtt: u64, latest_rtt: u64, snapshot: ?DeliverySnapshot) void {
        if (snapshot) |pkt| {
            self.bbr_sample_round = pkt.delivered >= self.bbr_round_end_delivered;
            if (self.bbr_sample_round.?) self.bbr_round_end_delivered = self.delivery.delivered +| @as(u64, @intCast(bytes));
            self.bbr_sample_app_limited = pkt.app_limited;
        }
        defer {
            self.bbr_sample_round = null;
            self.bbr_sample_app_limited = false;
        }
        if (self.delivery.acked(bytes, snapshot, now)) |sample| {
            if (isBbrFamily(self.algo) and (!sample.app_limited or sample.rate >= self.bbrGetBtlBw())) self.bbrUpdateBtlBw(sample.rate);
        }
        self.onPacketAcked(bytes, now, if (isBbrFamily(self.algo)) latest_rtt else smoothed_rtt);
    }

    /// 收到报文确认推进拥塞窗口
    pub fn onPacketAcked(self: *CongestionController, acked_bytes: usize, now_ns: u64, smoothed_rtt_ns: u64) void {
        if (isBbrFamily(self.algo)) {
            self.bbrOnPacketAcked(acked_bytes, now_ns, smoothed_rtt_ns);
            return;
        }

        switch (self.state) {
            .slow_start => {
                self.congestion_window += acked_bytes;
                if (self.congestion_window >= self.ssthresh) {
                    self.state = .congestion_avoidance;
                    self.epoch_start_time_ns = now_ns;
                }
            },
            .congestion_avoidance => {
                switch (self.algo) {
                    .cubic => {
                        if (self.epoch_start_time_ns == 0) {
                            self.epoch_start_time_ns = now_ns;
                        }

                        // RFC 8312 §4.1: W_cubic(t) = C*(t - K)^3 + W_max
                        const dt_s: f64 = @as(f64, @floatFromInt(now_ns -| self.epoch_start_time_ns)) / 1e9;
                        const diff = dt_s - self.k_sec;
                        const w_cubic_pkts = self.c * (diff * diff * diff) + self.w_max_pkts;

                        // RFC 8312 §4.2: TCP-Friendly 区域保障
                        const rtt_s = @max(0.001, @as(f64, @floatFromInt(smoothed_rtt_ns)) / 1e9);
                        const w_est_pkts = self.w_max_pkts * self.beta + (0.529 * dt_s / rtt_s);

                        const target_pkts = @max(w_cubic_pkts, w_est_pkts);
                        const target_bytes: usize = @intFromFloat(@max(
                            @as(f64, @floatFromInt(self.min_window)),
                            target_pkts * @as(f64, @floatFromInt(self.max_datagram_size)),
                        ));

                        if (target_bytes > self.congestion_window) {
                            const cwnd_f = @as(f64, @floatFromInt(self.congestion_window));
                            const inc_f = (@as(f64, @floatFromInt(target_bytes - self.congestion_window)) * @as(f64, @floatFromInt(acked_bytes))) / cwnd_f;
                            self.congestion_window += @max(1, @as(usize, @intFromFloat(inc_f)));
                        } else {
                            const inc = (self.max_datagram_size * acked_bytes) / self.congestion_window;
                            self.congestion_window += @max(1, inc);
                        }
                    },
                    .reno => {
                        // RFC 9002 NewReno 每经过一个完整 RTT 增加约一个满载报文大小
                        const inc = (self.max_datagram_size * acked_bytes) / self.congestion_window;
                        self.congestion_window += @max(1, inc);
                    },
                    .bbr, .bbr2, .bbr3 => unreachable,
                }
            },
            .recovery => {
                // 恢复期内暂不扩大窗口，直接转入拥塞避免
                self.state = .congestion_avoidance;
                self.epoch_start_time_ns = now_ns;
            },
        }
    }

    /// 检测到丢包或 ECN-CE 触发拥塞事件。
    /// bytes_in_flight 为事件时刻在途字节（BBRv2/v3 定界用），
    /// lost_bytes 为本次判定丢失的字节总量（v2 per-round 丢包率统计用）。
    pub fn onCongestionEvent(
        self: *CongestionController,
        now_ns: u64,
        largest_lost_sent_time_ns: u64,
        bytes_in_flight: usize,
        lost_bytes: usize,
    ) void {
        if (self.recovery_started and largest_lost_sent_time_ns <= self.recovery_start_time_ns) {
            // 丢失的报文是在进入当前恢复期之前发送的，避免反复减半
            return;
        }

        self.recovery_start_time_ns = now_ns;
        self.recovery_started = true;
        self.epoch_start_time_ns = 0;

        switch (self.algo) {
            .cubic => {
                // RFC 8312 §4.6 Fast Convergence
                if (self.fast_convergence and self.congestion_window < self.w_last_max) {
                    self.w_last_max = self.congestion_window;
                    self.w_max = (self.congestion_window * 17) / 20; // 0.85
                } else {
                    self.w_last_max = self.congestion_window;
                    self.w_max = self.congestion_window;
                }

                const pkts = @as(f64, @floatFromInt(self.w_max / self.max_datagram_size));
                self.w_max_pkts = @max(1.0, pkts);
                self.k_sec = std.math.cbrt((self.w_max_pkts * (1.0 - self.beta)) / self.c);

                const ssthresh_f = @as(f64, @floatFromInt(self.congestion_window)) * self.beta;
                self.ssthresh = @max(@as(usize, @intFromFloat(ssthresh_f)), self.min_window);
                self.congestion_window = self.ssthresh;
                self.state = .recovery;
            },
            .reno => {
                // RFC 9002 §7.3: ssthresh = max(cwnd / 2, min_window)
                self.ssthresh = @max(self.congestion_window / 2, self.min_window);
                self.congestion_window = self.ssthresh;
                self.state = .recovery;
            },
            .bbr => {
                // BBRv1 不把丢包当拥塞信号折半窗口；仅 Startup 期丢包说明队列
                // 已溢出，立即结束 Startup 进入 Drain（与 TCP BBR 同口径）。
                self.ssthresh = self.congestion_window;
                if (!self.bbr_filled_pipe) {
                    self.bbr_filled_pipe = true;
                    self.bbrEnterDrain();
                }
            },
            .bbr2 => self.bbr2OnCongestion(now_ns, bytes_in_flight, lost_bytes),
            .bbr3 => self.bbr3OnCongestion(now_ns, bytes_in_flight),
        }
    }

    /// 计算起搏间隔（Pacing Interval，纳秒）：
    ///   - BBR：datagram_size / pacing_rate（pacing_rate = BtlBw * pacing_gain）
    ///   - CUBIC/Reno：smoothed_rtt * datagram_size / cwnd
    pub fn computePacingInterval(self: *const CongestionController, smoothed_rtt_ns: u64) u64 {
        if (isBbrFamily(self.algo) and self.bbr_pacing_rate_bps > 0) {
            const num: u64 = @as(u64, @intCast(self.max_datagram_size)) * std.time.ns_per_s;
            return num / @as(u64, @intCast(self.bbr_pacing_rate_bps));
        }
        if (self.congestion_window == 0) return 0;
        return (smoothed_rtt_ns * @as(u64, @intCast(self.max_datagram_size))) / @as(u64, @intCast(self.congestion_window));
    }

    // ========================================================================
    // BBR 家族实现（v1/v2/v3 共用 BtlBw/MinRTT 模型，按 bbrVersion() 分化）
    // ========================================================================

    fn bbrOnPacketAcked(self: *CongestionController, acked_bytes: usize, now_ns: u64, rtt_ns: u64) void {
        if (acked_bytes == 0 and rtt_ns == 0) return;
        const sample_rtt = @max(rtt_ns, BbrConst.MIN_RTT_FLOOR_NS);

        // 1. MinRTT 滤波器（10s 窗口物理最小时延）
        if (sample_rtt > 0) {
            if (self.bbr_min_rtt_stamp_ns == 0 or sample_rtt < self.bbr_min_rtt_ns) {
                self.bbr_min_rtt_ns = sample_rtt;
                self.bbr_min_rtt_stamp_ns = now_ns;
            }
        }

        // 3. RTT 轮次统计：累计确认达一个 cwnd 计为一轮
        //    v2 额外累计 per-round 交付包数（丢包率分母，对齐 zlink BBR2）
        if (self.bbrVersion() == .v2 and acked_bytes > 0 and self.max_datagram_size > 0) {
            self.bbr_round_delivered_pkts += acked_bytes / self.max_datagram_size;
        }
        self.bbr_round_acked += acked_bytes;
        var round_ended = false;
        if (self.bbr_sample_round orelse (self.congestion_window > 0 and self.bbr_round_acked >= self.congestion_window)) {
            self.bbr_round += 1;
            self.bbr_round_acked = 0;
            round_ended = true;
            if (self.bbrVersion() == .v2) self.bbrSealRoundSignals();
        }

        // 4. 状态机流转
        self.bbrUpdateState(now_ns, round_ended);

        // 5. 刷新目标 cwnd 与 pacing rate
        self.bbrUpdateTargetRates(acked_bytes, now_ns);
    }

    fn bbrUpdateBtlBw(self: *CongestionController, rate_bps: u64) void {
        if (rate_bps == 0) return;
        // 同一交付轮次取最大值
        for (0..self.bbr_btlbw_count) |i| {
            if (self.bbr_btlbw_rounds[i] == self.bbr_round) {
                if (rate_bps > self.bbr_btlbw_values[i]) self.bbr_btlbw_values[i] = rate_bps;
                return;
            }
        }
        if (self.bbr_btlbw_count < BbrConst.BTLBW_FILTER_LEN) {
            self.bbr_btlbw_rounds[self.bbr_btlbw_count] = self.bbr_round;
            self.bbr_btlbw_values[self.bbr_btlbw_count] = rate_bps;
            self.bbr_btlbw_count += 1;
            return;
        }
        // 窗口已满：淘汰最老轮次
        var oldest_idx: usize = 0;
        for (1..self.bbr_btlbw_count) |i| {
            if (self.bbr_btlbw_rounds[i] < self.bbr_btlbw_rounds[oldest_idx]) oldest_idx = i;
        }
        self.bbr_btlbw_rounds[oldest_idx] = self.bbr_round;
        self.bbr_btlbw_values[oldest_idx] = rate_bps;
    }

    fn bbrGetBtlBw(self: *const CongestionController) u64 {
        var max_bw: u64 = 0;
        for (0..self.bbr_btlbw_count) |i| {
            if (self.bbr_btlbw_values[i] > max_bw) max_bw = self.bbr_btlbw_values[i];
        }
        return max_bw;
    }

    fn bbrUpdateState(self: *CongestionController, now_ns: u64, round_ended: bool) void {
        // ProbeRTT 到期优先（任意阶段每 10s 进入一次）
        if (self.bbr_mode != .probe_rtt and
            self.bbr_min_rtt_stamp_ns != 0 and
            now_ns >= self.bbr_min_rtt_stamp_ns + BbrConst.PROBE_RTT_INTERVAL_NS)
        {
            self.bbrEnterProbeRtt(now_ns);
            return;
        }

        switch (self.bbr_mode) {
            .startup => if (round_ended) {
                if (!self.bbr_sample_app_limited) self.bbrCheckStartupFullPipe();
            },
            .drain => if (round_ended) {
                self.bbrEnterProbeBw(now_ns);
            },
            .probe_bw => {
                if (round_ended and now_ns >= self.bbr_probe_phase_stamp_ns +
                    @max(self.bbr_min_rtt_ns, BbrConst.MIN_PHASE_DURATION_NS))
                {
                    const gains = self.bbrProbeGains();
                    self.bbr_probe_phase = (self.bbr_probe_phase + 1) % gains.len;
                    self.bbr_probe_phase_stamp_ns = now_ns;
                    self.bbr_pacing_gain = gains[self.bbr_probe_phase];
                    self.bbr_cwnd_gain = BbrConst.CWND_GAIN;
                }
            },
            .recover => {
                // 仅 BBRv2：recover 至少收敛一个完整 RTT 轮（PRR 排空），
                // 下一轮结束后退出并回 ProbeBW（对齐 zlink exitRecover）。
                if (round_ended) {
                    if (self.bbr_recover_round_seen) {
                        self.bbrExitRecover(now_ns);
                    } else {
                        self.bbr_recover_round_seen = true;
                    }
                }
            },
            .probe_rtt => {
                if (now_ns >= self.bbr_probe_rtt_stamp_ns + BbrConst.PROBE_RTT_DURATION_NS) {
                    self.bbr_min_rtt_stamp_ns = now_ns;
                    // v2/v3：ProbeRTT 后丢弃丢包定界，重新自由探测
                    if (self.bbrVersion() != .v1) self.bbr_inflight_hi = 0;
                    if (self.bbr_filled_pipe) {
                        self.bbrEnterProbeBw(now_ns);
                    } else {
                        self.bbrEnterStartup();
                    }
                }
            },
        }

        self.state = switch (self.bbr_mode) {
            .startup => .slow_start,
            .drain, .probe_bw, .probe_rtt, .recover => .congestion_avoidance,
        };
    }

    fn bbrEnterStartup(self: *CongestionController) void {
        self.bbr_mode = .startup;
        self.bbr_pacing_gain = BbrConst.HIGH_GAIN;
        self.bbr_cwnd_gain = BbrConst.HIGH_GAIN;
        self.state = .slow_start;
    }

    fn bbrEnterDrain(self: *CongestionController) void {
        self.bbr_mode = .drain;
        self.bbr_pacing_gain = BbrConst.DRAIN_GAIN;
        self.bbr_cwnd_gain = BbrConst.HIGH_GAIN;
    }

    fn bbrEnterProbeBw(self: *CongestionController, now_ns: u64) void {
        self.bbr_mode = .probe_bw;
        self.bbr_probe_phase = 0;
        self.bbr_probe_phase_stamp_ns = now_ns;
        self.bbr_pacing_gain = self.bbrProbeGains()[0];
        self.bbr_cwnd_gain = BbrConst.CWND_GAIN;
    }

    fn bbrEnterProbeRtt(self: *CongestionController, now_ns: u64) void {
        self.bbr_mode = .probe_rtt;
        self.bbr_pacing_gain = 1.0;
        self.bbr_cwnd_gain = 1.0;
        self.bbr_probe_rtt_stamp_ns = now_ns;
        // 排空队列测量 RTprop：v1=4 包、v2=2 包、v3=min(4 包, BDP)
        self.congestion_window = self.bbrProbeRttCwnd();
    }

    /// BBRv2：进入 recover 收敛阶段（dup-ack 语义，仅主动探测带宽时触发）。
    /// pacing 降到 1.0、cwnd 增益 1.73，把当前在途量记为探测上界 inflight_hi，
    /// cwnd 夹到该上界——PRR 式收敛，不做 Reno 式盲目折半、不塌陷。
    fn bbrEnterRecover(self: *CongestionController, bytes_in_flight: usize) void {
        if (self.bbr_mode == .recover) return;
        self.bbr_mode = .recover;
        self.bbr_recover_round_seen = false;
        self.bbr_pacing_gain = 1.0;
        self.bbr_cwnd_gain = BbrConst.RECOVER_CWND_GAIN_V2;
        const floor = BbrConst.MIN_CWND_DATAGRAMS_V2 * self.max_datagram_size;
        self.bbr_inflight_hi = @max(bytes_in_flight, floor);
        self.congestion_window = @max(floor, @min(self.congestion_window, self.bbr_inflight_hi));
    }

    /// BBRv2：退出 recover——上界放开到 max(inflight_hi, BDP)，回 ProbeBW。
    fn bbrExitRecover(self: *CongestionController, now_ns: u64) void {
        self.bbr_recover_round_seen = false;
        const btlbw = self.bbrGetBtlBw();
        const min_rtt = @max(self.bbr_min_rtt_ns, BbrConst.MIN_RTT_FLOOR_NS);
        if (btlbw > 0 and min_rtt > 0) {
            const bdp: usize = @intCast(
                @as(u128, btlbw) * @as(u128, min_rtt) / std.time.ns_per_s,
            );
            self.bbr_inflight_hi = @max(self.bbr_inflight_hi, bdp);
        }
        self.bbrEnterProbeBw(now_ns);
    }

    /// v2 per-round 丢包率结算：EWMA 15/16 平滑（per-mille 定点，对齐 zlink）。
    fn bbrSealRoundSignals(self: *CongestionController) void {
        const denom = self.bbr_round_delivered_pkts + self.bbr_round_lost_pkts;
        if (denom > 0) {
            const inst: u32 = @intCast(@min(
                @as(u64, self.bbr_round_lost_pkts) * 1000 / @as(u64, denom),
                1000,
            ));
            self.bbr_loss_rate_permille = (self.bbr_loss_rate_permille * 15 + inst) / 16;
        }
        self.bbr_round_delivered_pkts = 0;
        self.bbr_round_lost_pkts = 0;
    }

    /// BBRv2 丢包事件：累计本轮丢失包数；仅在主动探测带宽（Startup 未填满
    /// 或 ProbeBW 的 UP 相位）时视为真拥塞，进入 recover。
    fn bbr2OnCongestion(
        self: *CongestionController,
        now_ns: u64,
        bytes_in_flight: usize,
        lost_bytes: usize,
    ) void {
        _ = now_ns;
        if (self.max_datagram_size > 0) {
            self.bbr_round_lost_pkts += lost_bytes / self.max_datagram_size;
        }
        if (!self.bbrInProbingForBw()) return;
        // Startup 期命中丢包：管道已满，结束 Startup（不进 Drain，直接 recover）
        if (!self.bbr_filled_pipe) self.bbr_filled_pipe = true;
        self.bbrEnterRecover(bytes_in_flight);
        // 同步 ssthresh 到有效探测上界（诊断/可观测性用途，对齐 BBRv1 第 295 行）
        self.ssthresh = @max(self.bbr_inflight_hi, self.min_window);
    }

    /// BBRv3 丢包事件（drain-to-target）：把当前在途量收紧为探测上界
    /// inflight_hi，留在 ProbeBW 并降到 cruise（pacing/cwnd 增益 1.0）向
    /// target 排空，不切换大状态、不折半窗口；Startup 期仍走 filled→Drain。
    fn bbr3OnCongestion(self: *CongestionController, now_ns: u64, bytes_in_flight: usize) void {
        _ = now_ns;
        if (!self.bbr_filled_pipe) {
            self.bbr_filled_pipe = true;
            self.bbrEnterDrain();
            self.ssthresh = @max(self.congestion_window, self.min_window);
            return;
        }

        switch (self.bbr_mode) {
            .probe_bw => {
                if (bytes_in_flight > 0) {
                    // inflight_hi = min(旧上界, 当前在途)；为 0 时直接定界
                    self.bbr_inflight_hi = if (self.bbr_inflight_hi == 0)
                        bytes_in_flight
                    else
                        @min(self.bbr_inflight_hi, bytes_in_flight);
                }
                // 跳到 6 相位循环 {UP, DOWN, cruise×4} 的第一个 cruise 相位
                self.bbr_probe_phase = 2;
                self.bbr_pacing_gain = 1.0;
                self.bbr_cwnd_gain = 1.0;
                self.ssthresh = @max(self.bbr_inflight_hi, self.min_window);
            },
            .drain => {
                // 已在排空：仅收紧上界，不打断 Drain 增益
                if (bytes_in_flight > 0) {
                    self.bbr_inflight_hi = if (self.bbr_inflight_hi == 0)
                        bytes_in_flight
                    else
                        @min(self.bbr_inflight_hi, bytes_in_flight);
                }
                self.ssthresh = @max(self.bbr_inflight_hi, self.min_window);
            },
            // ProbeRTT/recover（v3 无 recover）等阶段不扰动
            .probe_rtt, .recover, .startup => {},
        }
    }

    /// ProbeRTT 目标窗口：v1=4 个数据报；v2=2 个；v3=min(4 个, BDP)，
    /// 浅 BDP 路径下避免 ProbeRTT 窗口超过实际 BDP。
    fn bbrProbeRttCwnd(self: *const CongestionController) usize {
        const mss = self.max_datagram_size;
        if (self.bbrVersion() == .v2) return BbrConst.MIN_CWND_DATAGRAMS_V2 * mss;
        const cap = BbrConst.MIN_CWND_DATAGRAMS * mss;
        if (self.bbrVersion() == .v1) return cap;
        // v3
        const btlbw = self.bbrGetBtlBw();
        if (btlbw == 0 or self.bbr_min_rtt_ns == 0) return cap;
        const bdp_f = @as(f64, @floatFromInt(btlbw)) *
            @as(f64, @floatFromInt(@max(self.bbr_min_rtt_ns, BbrConst.MIN_RTT_FLOOR_NS))) /
            @as(f64, @floatFromInt(std.time.ns_per_s));
        const bdp: usize = @intFromFloat(@max(@as(f64, @floatFromInt(mss)), bdp_f));
        return @min(cap, bdp);
    }

    fn bbrCheckStartupFullPipe(self: *CongestionController) void {
        if (self.bbr_filled_pipe) return;
        const cur_bw = self.bbrGetBtlBw();
        if (cur_bw == 0) return;

        // v2 更保守：连续 2 轮增长 <3% 即判满；v1/v3：连续 3 轮 <25%
        const growth_target = if (self.bbrVersion() == .v2)
            BbrConst.V2_STARTUP_GROWTH_TARGET
        else
            BbrConst.STARTUP_GROWTH_TARGET;
        const rounds_threshold: u8 = if (self.bbrVersion() == .v2)
            BbrConst.V2_STARTUP_ROUNDS_THRESHOLD
        else
            BbrConst.STARTUP_ROUNDS_THRESHOLD;

        const target = @as(u64, @intFromFloat(@as(f64, @floatFromInt(self.bbr_startup_last_bw)) * growth_target));
        if (cur_bw >= target) {
            self.bbr_startup_last_bw = cur_bw;
            self.bbr_startup_slow_rounds = 0;
            return;
        }
        self.bbr_startup_slow_rounds += 1;
        if (self.bbr_startup_slow_rounds >= rounds_threshold) {
            self.bbr_filled_pipe = true;
            self.bbrEnterDrain();
        }
    }

    fn bbrUpdateTargetRates(self: *CongestionController, acked_bytes: usize, now_ns: u64) void {
        _ = now_ns;
        const ver = self.bbrVersion();
        const btlbw = self.bbrGetBtlBw();
        const min_rtt = @max(self.bbr_min_rtt_ns, BbrConst.MIN_RTT_FLOOR_NS);
        const min_cwnd = self.bbrMinCwnd();

        // Pacing Rate = BtlBw * pacing_gain（Startup 高增益指数提速，Drain 排空）
        if (btlbw > 0) {
            const rate_f = @as(f64, @floatFromInt(btlbw)) * self.bbr_pacing_gain;
            self.bbr_pacing_rate_bps = @max(@as(u64, @intFromFloat(rate_f)), 1000);
        }

        // ProbeRTT 期间 cwnd 固定为最小窗口，不做模型更新
        if (self.bbr_mode == .probe_rtt) {
            self.congestion_window = self.bbrProbeRttCwnd();
            return;
        }

        if (!self.bbr_filled_pipe) {
            // Startup：Linux BBR 口径——按确认字节做慢启动式增长（每轮翻倍），
            // 同时不被低置信度的早期 BDP 采样压回。
            self.congestion_window = @max(self.congestion_window, min_cwnd);
            self.congestion_window += acked_bytes;
            return;
        }

        if (btlbw == 0 or self.bbr_min_rtt_ns == 0) return;

        // BDP = BtlBw * MinRTT；Target CWND = BDP * cwnd_gain
        const bdp_128: u128 = @as(u128, btlbw) * @as(u128, min_rtt) / std.time.ns_per_s;
        const bdp: u64 = @intCast(@min(bdp_128, std.math.maxInt(u64)));
        const target_cwnd_f = @as(f64, @floatFromInt(bdp)) * self.bbr_cwnd_gain;
        var target_cwnd: usize = @intFromFloat(@max(
            @as(f64, @floatFromInt(min_cwnd)),
            target_cwnd_f,
        ));
        // v2/v3：非 Startup 阶段受 inflight_hi 探测上界约束（丢包后不再冲高）
        if (ver != .v1 and self.bbr_inflight_hi != 0 and self.bbr_mode != .startup) {
            target_cwnd = @max(min_cwnd, @min(target_cwnd, self.bbr_inflight_hi));
        }
        self.congestion_window = target_cwnd;
    }
};

/// 兼容别名结构体
pub const NewReno = struct {
    pub fn init(max_datagram_size: usize) CongestionController {
        return CongestionController.init(.reno, max_datagram_size);
    }
};

test "congestion: NewReno mode slow start, congestion avoidance, loss recovery and pacing" {
    const testing = std.testing;
    var cc = CongestionController.init(.reno, 1200);

    try testing.expectEqual(@as(usize, 12000), cc.congestion_window);
    try testing.expectEqual(CongestionState.slow_start, cc.state);
    try testing.expect(cc.canSend(10000));
    try testing.expect(!cc.canSend(13000));

    // 1. 慢启动增长
    cc.onPacketAcked(1200, 1_000_000, 10_000_000);
    try testing.expectEqual(@as(usize, 13200), cc.congestion_window);

    // 2. 丢包触发拥塞事件 (Reno 窗口减半: 13200 / 2 = 6600)
    cc.onCongestionEvent(10_000, 5_000, 0, 0);
    try testing.expectEqual(CongestionState.recovery, cc.state);
    try testing.expectEqual(@as(usize, 6600), cc.congestion_window);
    try testing.expectEqual(@as(usize, 6600), cc.ssthresh);

    // 3. 恢复期收到 ACK -> 转入拥塞避免
    cc.onPacketAcked(1200, 15_000, 10_000_000);
    try testing.expectEqual(CongestionState.congestion_avoidance, cc.state);

    // 4. 起搏间隔计算
    const pacing = cc.computePacingInterval(50_000_000); // RTT = 50ms
    try testing.expect(pacing > 0 and pacing < 50_000_000);
}

test "congestion: Cubic mode slow start, loss recovery, cubic window calculation and pacing" {
    const testing = std.testing;
    var cc = CongestionController.init(.cubic, 1200);

    try testing.expectEqual(@as(usize, 12000), cc.congestion_window);
    try testing.expectEqual(CongestionState.slow_start, cc.state);
    try testing.expect(cc.canSend(10000));

    // 1. 慢启动
    cc.onPacketAcked(1200, 1_000_000, 10_000_000);
    try testing.expectEqual(@as(usize, 13200), cc.congestion_window);

    // 2. 拥塞丢包事件 (W_max = 13200, ssthresh = 13200 * 0.7 = 9240)
    cc.onCongestionEvent(2_000_000_000, 1_500_000_000, 0, 0);
    try testing.expectEqual(CongestionState.recovery, cc.state);
    try testing.expectEqual(@as(usize, 9240), cc.congestion_window);
    try testing.expectEqual(@as(usize, 9240), cc.ssthresh);
    try testing.expect(cc.k_sec > 0.0);

    // 3. 收到 ACK -> 拥塞避免
    cc.onPacketAcked(1200, 2_100_000_000, 10_000_000);
    try testing.expectEqual(CongestionState.congestion_avoidance, cc.state);

    // 4. 经过 1 秒后推进窗口
    cc.onPacketAcked(1200, 3_100_000_000, 10_000_000);
    try testing.expect(cc.congestion_window >= 9240);

    // 5. 起搏间隔
    const pacing = cc.computePacingInterval(20_000_000);
    try testing.expect(pacing > 0);
}

test "congestion: congestion recovery uses lost packet send time" {
    const testing = std.testing;
    var cc = CongestionController.init(.reno, 1200);
    cc.onCongestionEvent(100, 0, 0, 0);
    try testing.expectEqual(@as(usize, 6000), cc.congestion_window);
    cc.onCongestionEvent(200, 50, 0, 0); // packet sent before recovery started
    try testing.expectEqual(@as(usize, 6000), cc.congestion_window);
    cc.onCongestionEvent(300, 150, 0, 0); // newly sent packet can start a new recovery period
    try testing.expectEqual(@as(usize, 3000), cc.congestion_window);
}

test "congestion: BBR startup grows cwnd per ACK and ignores loss window halving" {
    const testing = std.testing;
    var cc = CongestionController.init(.bbr, 1200);

    try testing.expectEqual(BbrMode.startup, cc.bbr_mode);
    try testing.expectEqual(@as(usize, 12000), cc.congestion_window);
    try testing.expect(cc.bbr_pacing_rate_bps > 0);

    // RTT=1ms，每 ACK 确认一个 1200B 报文：Startup 按确认字节增长
    var now: u64 = 1_000_000;
    const cwnd_before = cc.congestion_window;
    testBbrAck(&cc, 1200, now, 1_000_000);
    try testing.expect(cc.congestion_window > cwnd_before);
    try testing.expect(cc.bbrGetBtlBw() > 0); // 1200B/1ms = 1.2 GB/s 量级

    // Startup 期丢包不折半窗口，而是直接进入 Drain
    cc.onCongestionEvent(now + 1_000, now, 12000, 1200);
    try testing.expect(BbrMode.drain == cc.bbr_mode);
    try testing.expect(cc.congestion_window > 12000 / 2);

    // Drain 后再收一轮 ACK（确认量达一个 cwnd 触发轮次结束）-> ProbeBW
    var acked: usize = 0;
    while (acked < cc.congestion_window) : (acked += 1200) {
        now += 1_000_000;
        testBbrAck(&cc, 1200, now, 1_000_000);
    }
    try testing.expectEqual(BbrMode.probe_bw, cc.bbr_mode);

    // ProbeBW：cwnd 由 BDP*gain 决定（2ms RTT 量级下 BDP≈1200，2x 增益 ≈2400，保底 4800）
    try testing.expect(cc.congestion_window >= 4 * 1200);

    // 起搏间隔由 BtlBw*gain 推导，必定为正且小于一个 RTT
    const pacing = cc.computePacingInterval(1_000_000);
    try testing.expect(pacing > 0);
    try testing.expect(pacing < 1_000_000);
}

test "congestion: BBR ProbeRTT entered after 10 seconds caps cwnd at 4 datagrams" {
    const testing = std.testing;
    var cc = CongestionController.init(.bbr, 1200);
    var now: u64 = 1_000_000;

    // 先灌满若干轮，建立 BtlBw/MinRTT 样本并进入 ProbeBW
    cc.onCongestionEvent(now, now - 1, 12000, 1200); // Startup 丢包 -> Drain
    now += 1_000_000;
    var acked: usize = 0;
    while (acked < cc.congestion_window) : (acked += 1200) {
        testBbrAck(&cc, 1200, now, 1_000_000);
        now += 1_000_000;
    }
    try testing.expectEqual(BbrMode.probe_bw, cc.bbr_mode);

    // 时间推进 10s 以上后下一个 ACK 触发 ProbeRTT
    now += 11 * std.time.ns_per_s;
    testBbrAck(&cc, 1200, now, 1_000_000);
    try testing.expectEqual(BbrMode.probe_rtt, cc.bbr_mode);
    try testing.expectEqual(@as(usize, 4 * 1200), cc.congestion_window);

    // 持续 200ms 后退出，恢复 ProbeBW
    now += 250 * std.time.ns_per_ms;
    var acked2: usize = 0;
    while (acked2 < cc.congestion_window) : (acked2 += 1200) {
        testBbrAck(&cc, 1200, now, 1_000_000);
        now += 1_000_000;
    }
    try testing.expectEqual(BbrMode.probe_bw, cc.bbr_mode);
}

test "congestion: BBRv2 startup loss enters recover without halving, then recovers to ProbeBW" {
    const testing = std.testing;
    var cc = CongestionController.init(.bbr2, 1200);
    var now: u64 = 1_000_000;

    // 建立首个 BtlBw/MinRTT 样本
    testBbrAck(&cc, 1200, now, 1_000_000);
    try testing.expectEqual(BbrMode.startup, cc.bbr_mode);

    const cwnd_before_loss = cc.congestion_window;
    // Startup 期（主动探测带宽）丢包：进入 recover 而非折半
    cc.onCongestionEvent(now + 1_000, now, 10_000, 2400);
    try testing.expectEqual(BbrMode.recover, cc.bbr_mode);
    try testing.expect(cc.bbr_filled_pipe);
    try testing.expectEqual(@as(usize, 10_000), cc.bbr_inflight_hi);
    // ssthresh 应同步到探测上界（不再是 maxInt 哨兵）
    try testing.expectEqual(@as(usize, 10_000), cc.ssthresh);
    try testing.expect(cc.congestion_window >= 2 * 1200); // 不塌陷到保底以下
    try testing.expect(cc.congestion_window <= cwnd_before_loss); // 仅夹到上界，无乘法折半
    // pacing 降到 1.0、cwnd 增益 1.73
    try testing.expectApproxEqAbs(@as(f64, 1.0), cc.bbr_pacing_gain, 1e-9);
    try testing.expectApproxEqAbs(BbrConst.RECOVER_CWND_GAIN_V2, cc.bbr_cwnd_gain, 1e-9);

    // recover 中巡航相位的丢包不再重复触发（非主动探测阶段）
    cc.onCongestionEvent(now + 2_000, now + 1_500, 9_000, 1200);
    try testing.expectEqual(BbrMode.recover, cc.bbr_mode);

    // 喂满两个 RTT 轮（第一轮标记 seen，第二轮退出）-> ProbeBW
    var round: u8 = 0;
    while (round < 2) : (round += 1) {
        var acked: usize = 0;
        while (acked < cc.congestion_window) : (acked += 1200) {
            now += 1_000_000;
            testBbrAck(&cc, 1200, now, 1_000_000);
            if (cc.bbr_mode == .probe_bw) break;
        }
    }
    try testing.expectEqual(BbrMode.probe_bw, cc.bbr_mode);
}

test "congestion: BBRv2 per-round loss rate is EWMA smoothed in permille" {
    const testing = std.testing;
    var cc = CongestionController.init(.bbr2, 1200);
    var now: u64 = 1_000_000;

    // 一个轮次内：交付 98 包、丢失 2 包 -> 瞬时 20‰，超过 2% 阈值
    var i: usize = 0;
    while (i < 98) : (i += 1) {
        testBbrAck(&cc, 1200, now, 1_000_000);
        now += 1_000;
    }
    cc.onCongestionEvent(now, now - 1, 120000, 2 * 1200);
    // 再 ACK 到 cwnd 边界触发本轮结算
    var guard: usize = 0;
    while (cc.bbr_round_delivered_pkts + cc.bbr_round_lost_pkts > 0 and guard < 100_000) : (guard += 1) {
        testBbrAck(&cc, 1200, now, 1_000_000);
        now += 1_000;
    }
    try testing.expect(cc.bbr_loss_rate_permille > 0);
    try testing.expect(cc.bbr_loss_rate_permille <= 1000);
    try testing.expect(cc.bbr_round_lost_pkts == 0); // 轮结束计数器清零
}

test "congestion: BBRv3 loss in ProbeBW stays in ProbeBW with inflight_hi bound and cruise gain" {
    const testing = std.testing;
    var cc = CongestionController.init(.bbr3, 1200);
    var now: u64 = 1_000_000;

    // Startup 丢包 -> Drain
    cc.onCongestionEvent(now, now - 1, 12000, 1200);
    try testing.expectEqual(BbrMode.drain, cc.bbr_mode);

    // 喂一轮 ACK -> ProbeBW
    now += 1_000_000;
    var acked: usize = 0;
    while (acked < cc.congestion_window) : (acked += 1200) {
        testBbrAck(&cc, 1200, now, 1_000_000);
        now += 1_000_000;
    }
    try testing.expectEqual(BbrMode.probe_bw, cc.bbr_mode);

    // ProbeBW 期丢包：不离开 ProbeBW，定界 inflight_hi 并降到 cruise
    const cwnd_before = cc.congestion_window;
    cc.onCongestionEvent(now, now - 1, 9000, 1200);
    try testing.expectEqual(BbrMode.probe_bw, cc.bbr_mode);
    try testing.expectEqual(@as(usize, 9000), cc.bbr_inflight_hi);
    try testing.expectEqual(@as(usize, 9000), cc.ssthresh); // ssthresh 同步到 inflight_hi
    try testing.expectEqual(@as(usize, 2), cc.bbr_probe_phase);
    try testing.expectApproxEqAbs(@as(f64, 1.0), cc.bbr_pacing_gain, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 1.0), cc.bbr_cwnd_gain, 1e-9);
    // 下一次目标速率刷新后 cwnd 受 inflight_hi 上夹（不发生折半式塌陷）
    testBbrAck(&cc, 1200, now, 1_000_000);
    try testing.expect(cc.congestion_window <= 9000);
    try testing.expect(cc.congestion_window >= 2 * 1200);
    try testing.expect(cc.congestion_window <= cwnd_before);

    // 再次丢包且在途更低：inflight_hi 单调收紧（丢失包为本轮恢复期之后新发）
    cc.onCongestionEvent(now + 1_000, now + 500, 8000, 1200);
    try testing.expectEqual(@as(usize, 8000), cc.bbr_inflight_hi);
    try testing.expectEqual(@as(usize, 8000), cc.ssthresh); // 单调收紧后 ssthresh 同步
}

test "congestion: BBRv3 ProbeRTT cwnd is min(4 datagrams, BDP)" {
    const testing = std.testing;
    var cc = CongestionController.init(.bbr3, 1200);
    var now: u64 = 10_000_000;

    // RTT=10ms、每 ACK 1200B 的浅 BDP 路径：BDP ≈ 1200B（1 个包）
    cc.onCongestionEvent(now, now - 1, 12000, 1200); // -> Drain
    now += 1_000_000;
    var acked: usize = 0;
    while (acked < cc.congestion_window) : (acked += 1200) {
        testBbrAck(&cc, 1200, now, 10_000_000);
        now += 10_000_000;
    }
    try testing.expectEqual(BbrMode.probe_bw, cc.bbr_mode);

    now += 11 * std.time.ns_per_s;
    testBbrAck(&cc, 1200, now, 10_000_000);
    try testing.expectEqual(BbrMode.probe_rtt, cc.bbr_mode);
    // BDP≈1200B < 4800B -> ProbeRTT 窗口取 BDP（夹到至少 1 个数据报）
    try testing.expect(cc.congestion_window >= 1200);
    try testing.expect(cc.congestion_window < 4 * 1200);
}

fn testBbrAck(cc: *CongestionController, bytes: usize, now: u64, rtt: u64) void {
    const sent_time = now -| rtt;
    const snapshot = cc.delivery.sent(sent_time, 0, bytes, false);
    if (cc.delivery.acked(bytes, snapshot, now)) |sample| cc.bbrUpdateBtlBw(sample.rate);
    cc.onPacketAcked(bytes, now, rtt);
}

test "congestion: delivery sampler bounds compressed delayed ACK by send interval" {
    var sampler = DeliverySampler{};
    _ = sampler.sent(0, 0, 1200, false);
    const second = sampler.sent(10_000_000, 1200, 1200, false);
    const sample = sampler.acked(2400, second, 20_000_000).?;
    try std.testing.expectEqual(@as(u64, 120_000), sample.rate);
    // Following compressed ACK cannot claim bytes/its tiny inter-ACK interval.
    const third = sampler.sent(20_000_000, 1200, 1200, false);
    const fourth = sampler.sent(30_000_000, 2400, 1200, false);
    _ = sampler.acked(1200, third, 30_000_000);
    const compressed = sampler.acked(1200, fourth, 30_000_001).?;
    try std.testing.expect(compressed.rate <= 240_000);
}

test "congestion: delivery sampling ignores lower application limited bandwidth and legacy ACK estimates" {
    var cc = CongestionController.init(.bbr, 1200);
    const full = cc.delivery.sent(0, 0, 1200, false);
    cc.onPacketAckedWithDelivery(1200, 1_000_000, 1_000_000, 1_000_000, full);
    const bandwidth = cc.bbrGetBtlBw();
    const limited = cc.delivery.sent(2_000_000, 0, 1200, true);
    cc.onPacketAckedWithDelivery(1200, 102_000_000, 100_000_000, 100_000_000, limited);
    try std.testing.expectEqual(bandwidth, cc.bbrGetBtlBw());
    cc.onPacketAcked(120000, 103_000_000, 1);
    try std.testing.expectEqual(bandwidth, cc.bbrGetBtlBw());
}

test "congestion: delivery sampler reordered ACKs and invalid clocks are bounded" {
    var sampler = DeliverySampler{};
    const old = sampler.sent(10, 0, 1200, false);
    const newer = sampler.sent(20, 1200, 1200, false);
    _ = sampler.acked(1200, newer, 100);
    const reordered = sampler.acked(1200, old, 200).?;
    try std.testing.expectEqual(@as(u64, 2400 * std.time.ns_per_s / 190), reordered.rate);
    try std.testing.expect(sampler.acked(1, newer, 5) == null);
    try std.testing.expect(sampler.acked(1, null, 201) == null);
}

test "congestion: delivery rounds use global delivered snapshots across packet number spaces" {
    var cc = CongestionController.init(.bbr, 1200);
    // Initial and Handshake both start at PN zero, but share delivery accounting.
    const initial = cc.delivery.sent(0, 0, 1200, false);
    const handshake = cc.delivery.sent(1_000_000, 1200, 1200, false);
    cc.onPacketAckedWithDelivery(1200, 10_000_000, 10_000_000, 10_000_000, handshake);
    const round = cc.bbr_round;
    cc.onPacketAckedWithDelivery(1200, 11_000_000, 11_000_000, 11_000_000, initial);
    try std.testing.expectEqual(round, cc.bbr_round);
    const app = cc.delivery.sent(12_000_000, 0, 1200, false);
    cc.onPacketAckedWithDelivery(1200, 22_000_000, 10_000_000, 10_000_000, app);
    try std.testing.expectEqual(round + 1, cc.bbr_round);
    try std.testing.expectEqual(@as(u64, 3600), cc.delivery.delivered);
}

test "congestion: delivery ACK retains CUBIC smoothed RTT and BBR latest RTT semantics" {
    var legacy = CongestionController.init(.cubic, 1200);
    legacy.state = .congestion_avoidance;
    legacy.epoch_start_time_ns = 1;
    legacy.c = 0;
    var delivery = legacy;
    var wrong_latest = legacy;
    legacy.onPacketAcked(1200, 100_000_001, 100_000_000);
    delivery.onPacketAckedWithDelivery(1200, 100_000_001, 100_000_000, 1_000_000, null);
    wrong_latest.onPacketAcked(1200, 100_000_001, 1_000_000);
    try std.testing.expectEqual(legacy.congestion_window, delivery.congestion_window);
    try std.testing.expect(wrong_latest.congestion_window != delivery.congestion_window);
    var bbr = CongestionController.init(.bbr, 1200);
    bbr.onPacketAckedWithDelivery(1200, 100_000_001, 100_000_000, 1_000_000, null);
    try std.testing.expectEqual(@as(u64, 1_000_000), bbr.bbr_min_rtt_ns);
}
