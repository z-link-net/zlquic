// native_engine.zig
// DEPRECATED: 纯 Zig QUIC 引擎骨架（不依赖 ngtcp2）
//
// ⚠️  此文件为架构骨架（skeleton），所有核心方法均为空实现或 stub。
// 生产路径使用 ngtcp2 适配器（engine/ngtcp2/engine.zig），不要使用本文件。
// ngtcp2 1.25.0 已修复旧版 bug，纯 Zig 实现优先级降低，此文件仅保留接口参考。
// 如需启用，需完整实现帧解析/编码、加密、传输、握手等全部 Provider VTable 方法。
//
// 原始设计原则（供未来参考）：
//   - 接口与 ngtcp2 引擎对齐（可互换）
//   - 状态机直接映射 RFC 9000 §5 六态
//   - 加密、传输、握手通过 Provider VTable 注入
//   - 帧解析/编码完全自主实现

const std = @import("std");
const connection = @import("quic/connection.zig");
const stream_mod = @import("quic/stream.zig");
const crypto_provider = @import("crypto_provider.zig");
const tls_provider = @import("tls_provider.zig");
const transport = @import("transport.zig");
const trait = @import("engine/trait.zig");
const errors = @import("errors.zig");

/// QUIC 帧类型（RFC 9000 §17.2, §17.3, §19）
pub const FrameType = enum(u64) {
    // 管理帧（RFC 9000 §19）
    padding = 0x00,
    ping = 0x01,
    ack = 0x02,
    reset_stream = 0x04,
    stop_sending = 0x05,
    crypto = 0x06,
    new_token = 0x07,
    // 流帧（RFC 9000 §19.8）
    stream = 0x08, // 0x08-0x0f
    max_data = 0x10,
    max_stream_data = 0x11,
    max_streams = 0x12,
    data_blocked = 0x14,
    stream_data_blocked = 0x15,
    streams_blocked = 0x16,
    // 连接迁移帧（RFC 9000 §19.17-19.18）
    new_connection_id = 0x18,
    retire_connection_id = 0x19,
    path_challenge = 0x1a,
    path_response = 0x1b,
    connection_close = 0x1c,
    connection_close_app = 0x1d,
    handshake_done = 0x1e,
};

/// QUIC 长包头类型（RFC 9000 §17.2）
pub const LongPacketType = enum(u2) {
    initial = 0,
    zero_rtt = 1,
    handshake = 2,
    retry = 3,
};

/// 纯 Zig QUIC 引擎骨架
pub const NativeEngine = struct {
    allocator: std.mem.Allocator,
    crypto: crypto_provider.CryptoProvider,
    tls: tls_provider.TlsHandshakeProvider,
    transport_provider: ?transport.TransportProvider = null,
    connections: connection.ConnectionTable,
    /// 当前时间戳（纳秒）
    now_ns: i128 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        crypto: crypto_provider.CryptoProvider,
        tls: tls_provider.TlsHandshakeProvider,
    ) !NativeEngine {
        return .{
            .allocator = allocator,
            .crypto = crypto,
            .tls = tls,
            .connections = connection.ConnectionTable.init(allocator),
        };
    }

    pub fn deinit(self: *NativeEngine) void {
        self.connections.deinit();
    }

    /// 报文接收入口（RFC 9000 §17）
    /// @deprecated 此骨架实现未完成，请使用 ngtcp2 后端（zlquic/src/engine/ngtcp2/）。
    /// TODO: 实现完整的 QUIC 报文解析路径
    pub fn onPacketIngest(self: *NativeEngine, data: []const u8, addr: trait.RemoteAddr) !void {
        _ = self;
        _ = data;
        _ = addr;
        // 骨架：实际实现需要：
        // 1. 解析包头（短/长包头）
        // 2. 提取 DCID → 查找连接
        // 3. 解密报文（Initial/HANDSHAKE/1-RTT 密钥）
        // 4. 处理帧（ACK, CRYPTO, STREAM, etc.）
        // 5. 触发发送路径
    }

    /// 驱动连接发送路径
    /// @deprecated 此骨架实现未完成，请使用 ngtcp2 后端（zlquic/src/engine/ngtcp2/）。
    /// TODO: 实现完整的数据报封装和发送
    pub fn driveConnectionTx(self: *NativeEngine, conn: *connection.Connection) !usize {
        _ = self;
        _ = conn;
        // 骨架：实际实现需要：
        // 1. 检查流量控制（连接级 + 流级）
        // 2. 检查放大限制（AmplificationLimit）
        // 3. 封装 STREAM/CRYPTO/ACK 帧
        // 4. 加密并添加包头保护
        // 5. 调用 transport.sendToAddr
        return 0;
    }

    /// 处理超时事件
    /// @deprecated 此骨架实现未完成，请使用 ngtcp2 后端（zlquic/src/engine/ngtcp2/）。
    /// TODO: 实现 PTO/Idle/Closing/Draining 超时处理
    pub fn handleExpiries(self: *NativeEngine) void {
        _ = self;
        // 骨架：实际实现需要遍历连接表检查各定时器
    }
};

// ============================================================================
// 单元测试
// ============================================================================

test "FrameType values" {
    try std.testing.expectEqual(@as(u64, 0x00), @intFromEnum(FrameType.padding));
    try std.testing.expectEqual(@as(u64, 0x02), @intFromEnum(FrameType.ack));
    try std.testing.expectEqual(@as(u64, 0x1a), @intFromEnum(FrameType.path_challenge));
    try std.testing.expectEqual(@as(u64, 0x1b), @intFromEnum(FrameType.path_response));
}

test "LongPacketType values" {
    try std.testing.expectEqual(@as(u2, 0), @intFromEnum(LongPacketType.initial));
    try std.testing.expectEqual(@as(u2, 1), @intFromEnum(LongPacketType.zero_rtt));
    try std.testing.expectEqual(@as(u2, 2), @intFromEnum(LongPacketType.handshake));
    try std.testing.expectEqual(@as(u2, 3), @intFromEnum(LongPacketType.retry));
}
