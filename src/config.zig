const std = @import("std");

pub const QuicConfig = struct {
    max_streams_bidi: u64 = 100,
    max_streams_uni: u64 = 100,
    idle_timeout_ms: u64 = 30000,
    initial_congestion_window: u64 = 10 * 1200,
    enable_pacing: bool = true,
};
