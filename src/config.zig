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

    // 拥塞控制
    initial_congestion_window: u64 = 10 * 1200,
    max_congestion_window: u64 = 1024 * 1200,
    min_congestion_window: u64 = 2 * 1200,
    congestion_window_growth_threshold: u64 = 4 * 1200,
    enable_pacing: bool = true,
    pacing_max_datagram_size: u16 = 1500,

    // ACK 参数
    ack_delay_exponent: u8 = 3,
    max_ack_delay_ms: u64 = 25,
    ack_frequency: u8 = 2,

    // 连接 ID
    active_connection_id_limit: u8 = 2,
    max_connection_id_length: u8 = 20,

    // MTU
    initial_ptu: u16 = 1200,
    max_ptu: u16 = 9000,

    // 扩展支持
    max_datagram_frame_size: u64 = 1500, // RFC 9221

    // TLS 配置（服务器模式）
    cert_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    local_port: u16 = 4433,

    pub fn validate(self: *const QuicConfig) !void {
        if (self.idle_timeout_ms > self.max_idle_timeout_ms) {
            return error.InvalidConfig;
        }
        if (self.initial_congestion_window < self.min_congestion_window) {
            return error.InvalidConfig;
        }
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
