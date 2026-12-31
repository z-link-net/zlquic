//! zlquic 运行时配置。
const std = @import("std");

pub const QuicConfig = struct {
    // 流控制
    max_streams_bidi: u64 = 262144,
    max_streams_uni: u64 = 262144,
    initial_max_stream_data_bidi_local: u64 = 16 * 1024 * 1024,
    initial_max_stream_data_bidi_remote: u64 = 16 * 1024 * 1024,
    initial_max_stream_data_uni: u64 = 16 * 1024 * 1024,
    initial_max_data: u64 = 1024 * 1024 * 1024, // 1GB

    // 连接参数
    max_connections: usize = 65536,
    /// 未完成地址验证（未收到可解密的 Handshake 包）的连接上限，超限时驱逐最旧的未验证连接。
    max_unvalidated_connections: usize = 512,
    /// 本端在 transport parameters 中宣告的 max_idle_timeout（RFC 9000 §18.2），
    /// 经 engine.applyConfig 接线到 params.max_idle_timeout。实际断开时间取
    /// min(本端宣告, 对端宣告)，0 表示不宣告（不启用空闲超时）。
    idle_timeout_ms: u64 = 30000,
    keep_alive_interval_ms: ?u64 = null,
    /// RFC 9000 §10.4：握手在多大时间内必须完成，超时视为失败。
    /// 通过 ngtcp2_settings.handshake_timeout 接线到状态机。
    handshake_timeout_ms: u64 = 3000,
    /// RFC 9002 §6.2.1：初始 RTT 猜测（ngtcp2_settings.initial_rtt），
    /// 数据中心/100G 局域网环境下设为 2ms，PTO < 6ms 快速重传，消除秒级抖动停顿。
    initial_rtt_ms: u64 = 2,

    // 拥塞控制
    /// ngtcp2 支持的拥塞控制算法；通过 ngtcp2_settings.cc_algo 接线。
    ///
    /// ngtcp2 1.25 的 settings 只暴露算法选择：初始/最大/最小拥塞窗口由 RFC 9002
    /// §7.2 按 datagram 数固定推导，pacing 恒定开启且无可配阈值。原先的
    /// initial/max/min_congestion_window、congestion_window_growth_threshold、
    /// enable_pacing、pacing_max_datagram_size 均无任何旋钮可接，属"配置写了但
    /// 协议栈完全不看"的哑火字段，故删除而不是假装接线。
    congestion_control: CongestionControl = .cubic,
    /// 单次 driveConnectionTx 最大发送数据报数（P0-2: 原硬编码 128 提升为可配）
    max_tx_burst: usize = 256,

    // 起搏（pacing）
    /// native 引擎是否启用 send pacing。关闭后仅受 cwnd 门控，允许整批突发发送；
    /// ngtcp2 引擎的 pacing 由库内部恒定开启，不受该字段影响。
    enable_pacing: bool = true,
    /// 单次 pacing 门控打开后允许连续发送的 tracked 应用数据报数（>=1）。
    /// 1 保持逐包起搏；增大可放宽为小突发，降低小响应路径上的 pacing 唤醒开销。
    pacing_burst_packets: u16 = 1,

    // ACK 参数
    ack_delay_exponent: u8 = 3,
    max_ack_delay_ms: u64 = 1,
    /// 接收侧 ACK 抽取阈值：native 每收到 N 个 ack-eliciting 报文回一次 ACK
    /// （乱序/PING/FIN 仍立即确认）；ngtcp2 映射为 ack_thresh。
    ack_frequency: u8 = 2,

    // 连接 ID
    /// 本端愿意记住的对端 CID 数量（RFC 9000 §18.2，最小 2）：接线到 params。
    active_connection_id_limit: u8 = 2,

    // MTU / PMTU
    /// 初始路径 MTU：接线到 settings.max_tx_udp_payload_size（本端发送上限）。
    initial_ptu: u16 = 1472,
    /// 本端愿意接收的最大 UDP 载荷：接线到 params.max_udp_payload_size
    /// （RFC 9000 §18.2），对端据此限制它发往本端的报文大小，因此它必须等于
    /// **整条 RX 通道真实能容纳的单报文上限**（NIC jumbo 配置 + umem chunk +
    /// 应用接收缓冲区三者最小值），而不是链路层的理论 MTU。默认与 initial_ptu
    /// 一致：原 9000 从未被任何代码读取，直接按 9000 宣告会让对端发出被丢弃的
    /// 超大报文（宣告能力 > 实际能力）。上调前请先确认接收缓冲区尺寸。
    max_ptu: u16 = 1472,
    /// 路径 MTU 探测开关：接线到 settings.no_pmtud（取反）+ pmtud_probes。
    /// 默认关闭：开启后 ngtcp2 会发出更大探测包，需配合链路实际 MTU 评估后再放开。
    enable_pmtud: bool = false,

    // P3-15：Stateless Reset（RFC 9000 §10.3）与 Connection Migration（§9）
    /// 启用 Stateless Reset：本端发放 token 写入 TP，并对无法关联的报文回注
    /// 无状态重置（engine.reset_registry + buildStatelessReset）。
    enable_stateless_reset: bool = true,
    /// 启用连接迁移（RFC 9000 §9）：接线到 params.disable_active_migration（取反）。
    enable_connection_migration: bool = true,

    /// 本端发放 CID 的长度上限（RFC 9000 §5.1.1 允许 1..=20）：接线到
    /// get_new_connection_id 回调。此前该字段无人读取、回调里硬编码 8，
    /// 故默认值保持 8 以不改变现网报文格式。
    max_connection_id_length: u8 = 8,

    /// 当前 Worker 标识（0..=255），用于在服务端签发的 Connection ID 首字节编码本核编号，
    /// 实现与 1-RTT 短包头 DCID 的 O(1) Worker 亲和性，避免跨核转发与误拆连接。
    /// 注意：它是 **App 进程内的局部序号**（zlwebserver 按 `for (0..worker_count)` 填入），
    /// 多 App 部署下跨进程不唯一，因此只可用于首字节亲和位，**不能**当作 CID 的唯一性来源
    /// ——CID 尾部必须自带全局唯一（native 引擎见 generateServerScid 的随机尾）。
    worker_id: u8 = 0,

    /// 数据面收发与 H3 alt-svc/响应模板的端口基准，必须与实际监听端口一致。
    /// （TLS 证书路径不在 zlquic 配置内：加密与握手由 zlcore 注入的 provider 负责）
    local_port: u16 = 4433,

    /// 拥塞控制算法枚举。
    /// cubic/reno/bbr 对齐 ngtcp2_cc_algo；bbr2/bbr3 为自研 native 引擎独有
    /// （ngtcp2 库无对应实现，选 hybrid 引擎时回退到其 BBRv1）。
    pub const CongestionControl = enum {
        cubic,
        reno,
        bbr,
        /// BBRv2：丢包率/ECN 阈值 + inflight_hi/lo 上界 + recover 收敛
        bbr2,
        /// BBRv3 (draft-cardwell-bbr-congestion-control)：6 相位增益循环、
        /// 丢包定界 inflight_hi 但不离开 ProbeBW、ProbeRTT 窗口 min(4包, BDP)
        bbr3,

        /// 大小写不敏感解析；无法识别回退 cubic
        pub fn parse(s: []const u8) CongestionControl {
            if (std.ascii.eqlIgnoreCase(s, "bbr3")) return .bbr3;
            if (std.ascii.eqlIgnoreCase(s, "bbr2")) return .bbr2;
            if (std.ascii.eqlIgnoreCase(s, "bbr") or std.ascii.eqlIgnoreCase(s, "bbr1")) return .bbr;
            if (std.ascii.eqlIgnoreCase(s, "reno") or std.ascii.eqlIgnoreCase(s, "newreno")) return .reno;
            return .cubic;
        }

        pub fn name(self: CongestionControl) []const u8 {
            return @tagName(self);
        }
    };

    pub fn validate(self: *const QuicConfig) !void {
        // ngtcp2_duration 是 u64 纳秒，RFC 9000 §18.2 规定 max_idle_timeout 上限
        // 2^62-1；ms→ns 换算前先夹住，避免溢出成小值导致超时形同虚设。
        if (self.idle_timeout_ms >= (1 << 62) / std.time.ns_per_ms) {
            return error.InvalidConfig;
        }
        // RFC 9000 §18.2：max_ack_delay 不得超过 2^21-1 ms
        if (self.max_ack_delay_ms >= (1 << 21)) {
            return error.InvalidConfig;
        }
        // RFC 9002 §6.1.1：Initial RTT 猜测必须 > 0；0 会让 PTO 计算退化
        if (self.initial_rtt_ms == 0 or self.handshake_timeout_ms == 0) {
            return error.InvalidConfig;
        }
        // RFC 9000 §18.2：max_ack_delay 不得超过 2^21-1 ms；ack_frequency 至少 1
        if (self.ack_frequency == 0) return error.InvalidConfig;
        if (self.pacing_burst_packets == 0) return error.InvalidConfig;
        // MTU 边界（RFC 9000 §14.1 首包最小 1200；理论最大 65527）
        if (self.initial_ptu < 1200 or self.max_ptu < self.initial_ptu or self.max_ptu > 65527) {
            return error.InvalidConfig;
        }
        if (self.max_unvalidated_connections == 0) return error.InvalidConfig;
        // RFC 9000 §5.1.1：本端发放的 CID 长度必须在 1..=20 之间；
        // 0 会让 ngtcp2 无法生成可用 CID，>20 违反协议上限。
        if (self.max_connection_id_length == 0 or self.max_connection_id_length > 20) {
            return error.InvalidConfig;
        }
        // RFC 9000 §18.2：active_connection_id_limit 最小为 2
        if (self.active_connection_id_limit < 2) {
            return error.InvalidConfig;
        }
        if (self.ack_delay_exponent > 8) {
            return error.InvalidConfig;
        }
    }
};

test "config: QuicConfig validate default passes" {
    const cfg = QuicConfig{};
    try cfg.validate();
}

test "config: QuicConfig validate invalid idle timeout (0 不宣告，允许；超上限拒绝)" {
    var cfg = QuicConfig{};
    cfg.idle_timeout_ms = 0; // 显式关闭空闲超时是合法配置
    try cfg.validate();
    cfg = QuicConfig{};
    cfg.idle_timeout_ms = std.math.maxInt(u64); // ngtcp2 要求 < 2^62，超限须拦住
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "config: QuicConfig validate CID 长度边界（1..=20，RFC 9000 §5.1.1）" {
    var cfg = QuicConfig{};
    cfg.max_connection_id_length = 0;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
    cfg = QuicConfig{};
    cfg.max_connection_id_length = 21;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
    cfg = QuicConfig{};
    cfg.max_connection_id_length = 20;
    try cfg.validate();
}

test "config: QuicConfig validate active connection id limit" {
    var cfg = QuicConfig{};
    cfg.active_connection_id_limit = 1;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "config: QuicConfig validate ack delay exponent" {
    var cfg = QuicConfig{};
    cfg.ack_delay_exponent = 9;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "config: QuicConfig validate rejects zero handshake/initial_rtt/ack_frequency" {
    var cfg = QuicConfig{};
    cfg.handshake_timeout_ms = 0;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
    cfg = QuicConfig{};
    cfg.initial_rtt_ms = 0;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
    cfg = QuicConfig{};
    cfg.ack_frequency = 0;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "config: QuicConfig validate MTU 边界（>=1200 且 max >= initial 且 <=65527）" {
    var cfg = QuicConfig{};
    cfg.initial_ptu = 1199;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
    cfg = QuicConfig{};
    cfg.initial_ptu = 9000; // max_ptu 仍 9000，但 initial > max → 触发另一分支
    cfg.max_ptu = 8000;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
    cfg = QuicConfig{};
    cfg.max_ptu = 65528;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "config: QuicConfig validate max_ack_delay 与 ack_delay_exponent 边界" {
    var cfg = QuicConfig{};
    // RFC 9000 §18.2：max_ack_delay 不得超过 2^21-1 ms
    cfg.max_ack_delay_ms = (1 << 21);
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}
