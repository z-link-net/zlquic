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
    idle_timeout_ms: u64 = 30000,
    max_idle_timeout_ms: u64 = 120000,
    keep_alive_interval_ms: ?u64 = null,
    /// RFC 9000 §10.4：握手在多大时间内必须完成，超时视为失败。
    /// 通过 ngtcp2_settings.handshake_timeout 接线到状态机。
    handshake_timeout_ms: u64 = 3000,
    /// RFC 9002 §6.2.1：初始 RTT 猜测（ngtcp2_settings.initial_rtt），
    /// 数据中心/100G 局域网环境下设为 2ms，PTO < 6ms 快速重传，消除秒级抖动停顿。
    initial_rtt_ms: u64 = 2,

    // 拥塞控制
    /// ngtcp2 支持的拥塞控制算法；通过 ngtcp2_settings.cc_algo 接线。
    congestion_control: CongestionControl = .cubic,
    initial_congestion_window: u64 = 32 * 1472,
    max_congestion_window: u64 = 4096 * 1472,
    min_congestion_window: u64 = 4 * 1472,
    congestion_window_growth_threshold: u64 = 8 * 1472,
    enable_pacing: bool = true,
    pacing_max_datagram_size: u16 = 1500,
    /// 单次 driveConnectionTx 最大发送数据报数（P0-2: 原硬编码 128 提升为可配）
    max_tx_burst: usize = 256,

    // ACK 参数
    ack_delay_exponent: u8 = 3,
    max_ack_delay_ms: u64 = 1,
    ack_frequency: u8 = 2,

    // 连接 ID
    active_connection_id_limit: u8 = 2,
    max_connection_id_length: u8 = 20,

    // MTU
    initial_ptu: u16 = 1472,
    max_ptu: u16 = 9000,

    // P3-15: Stateless Reset (RFC 9000 §10.3) & Connection Migration (§9)
    /// 启用 Stateless Reset Token 生成与验证
    enable_stateless_reset: bool = true,
    /// Stateless Reset Token 长度（RFC 9000 §10.3: 固定 16 字节）
    stateless_reset_token_len: u8 = 16,
    /// 启用连接迁移支持（RFC 9000 §9）
    enable_connection_migration: bool = true,
    /// 迁移验证（PATH_CHALLENGE/RESPONSE）超时 ms
    migration_validation_timeout_ms: u64 = 5000,

    // 扩展支持
    max_datagram_frame_size: u64 = 1500, // RFC 9221

    // TLS 配置（服务器模式）
    cert_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    local_port: u16 = 4433,

    /// 拥塞控制算法枚举（对齐 ngtcp2_cc_algo）
    pub const CongestionControl = enum {
        cubic,
        reno,
        bbr,
    };

    pub fn validate(self: *const QuicConfig) !void {
        if (self.idle_timeout_ms > self.max_idle_timeout_ms) {
            return error.InvalidConfig;
        }
        if (self.initial_congestion_window < self.min_congestion_window) {
            return error.InvalidConfig;
        }
        // RFC 9002 §6.1.1：Initial RTT 猜测必须 > 0；0 会让 PTO 计算退化
        if (self.initial_rtt_ms == 0 or self.handshake_timeout_ms == 0) {
            return error.InvalidConfig;
        }
        // RFC 9000 §18.2：max_ack_delay 不得超过 2^21-1 ms；ack_frequency 至少 1
        if (self.ack_frequency == 0) return error.InvalidConfig;
        // MTU 边界（RFC 9000 §14.1 首包最小 1200；理论最大 65527）
        if (self.initial_ptu < 1200 or self.max_ptu < self.initial_ptu or self.max_ptu > 65527) {
            return error.InvalidConfig;
        }
        // 拥塞窗口单调：min <= initial <= max（若违反，CC 会立即振荡）
        if (self.min_congestion_window > self.initial_congestion_window or
            self.initial_congestion_window > self.max_congestion_window) {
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

test "QuicConfig validate default passes" {
    const cfg = QuicConfig{};
    try cfg.validate();
}

test "QuicConfig validate invalid idle timeout" {
    var cfg = QuicConfig{};
    cfg.idle_timeout_ms = 130000;
    cfg.max_idle_timeout_ms = 120000;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "QuicConfig validate invalid congestion window" {
    var cfg = QuicConfig{};
    cfg.initial_congestion_window = 1000;
    cfg.min_congestion_window = 2400;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "QuicConfig validate active connection id limit" {
    var cfg = QuicConfig{};
    cfg.active_connection_id_limit = 1;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "QuicConfig validate ack delay exponent" {
    var cfg = QuicConfig{};
    cfg.ack_delay_exponent = 9;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "QuicConfig validate rejects zero handshake/initial_rtt/ack_frequency" {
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

test "QuicConfig validate MTU 边界（>=1200 且 max >= initial 且 <=65527）" {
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

test "QuicConfig validate congestion window 单调（min <= initial <= max）" {
    var cfg = QuicConfig{};
    cfg.initial_congestion_window = 20000;
    cfg.max_congestion_window = 10000;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}
