// errors.zig
// QUIC 错误码统一枚举（RFC 9000 §20.1 + RFC 9114 §8.1）
//
// 将分散在各模块中的 ad-hoc error 定义统一到一个公共枚举，
// 方便日志输出、指标统计和上层错误处理。

const std = @import("std");

pub const QuicError = enum(u64) {
    // --- 传输层错误（RFC 9000 §20.1）---
    no_error = 0x0,
    internal_error = 0x1,
    connection_refused = 0x2,
    flow_control_error = 0x3,
    stream_limit_error = 0x4,
    final_size_error = 0x6,
    frame_encoding_error = 0x7,
    transport_parameter_error = 0x8,
    connection_id_limit_error = 0x9,
    protocol_violation = 0xa,
    invalid_token = 0xb,
    application_error = 0xc,
    crypto_buffer_exceeded = 0xd,
    key_update_error = 0xe,
    aead_limit_reached = 0xf,
    no_viable_path = 0x10,

    // --- CRYPTO 错误（RFC 9001 §4.8，0x0100-0x01FF）---
    // CRYPTO 错误的底层值是 TLS alert code + 0x0100
    // 实际 alert code 范围 0x0100-0x01FF，这里仅定义一个泛型
    crypto_error_tls_alert = 0x01FF, // 占位值，实际使用 alert_code | 0x0100

    // --- HTTP/3 错误（RFC 9114 §8.1，0x0100-0x0110）---
    // HTTP/3 错误码在 APPLICATION_CLOSE 帧中传输
    h3_no_error = 0x100, // RFC 9114: H3_NO_ERROR
    h3_general_protocol_error = 0x101,
    h3_internal_error = 0x0102,
    h3_stream_creation_error = 0x0103,
    h3_closed_critical_stream = 0x0104,
    h3_frame_unexpected = 0x0105,
    h3_frame_error = 0x0106,
    h3_excessive_load = 0x0107,
    h3_id_error = 0x0108,
    h3_settings_error = 0x0109,
    h3_missing_settings = 0x010a,
    h3_request_rejected = 0x010b,
    h3_request_cancelled = 0x010c,
    h3_request_incomplete = 0x010d,
    h3_message_error = 0x010e,
    h3_connect_error = 0x010f,
    h3_version_fallback = 0x0110,

    // --- QPACK 错误（RFC 9204 §4.1.1，0x0200-0x020F）---
    qpack_decompression_failed = 0x0200,
    qpack_encoder_stream_error = 0x0201,
    qpack_decoder_stream_error = 0x0202,

    /// 将错误码转为可读字符串
    pub fn description(self: QuicError) []const u8 {
        return switch (self) {
            .no_error => "No error",
            .internal_error => "Internal error",
            .connection_refused => "Connection refused",
            .flow_control_error => "Flow control error",
            .stream_limit_error => "Stream limit error",
            .final_size_error => "Final size error",
            .frame_encoding_error => "Frame encoding error",
            .transport_parameter_error => "Transport parameter error",
            .connection_id_limit_error => "Connection ID limit error",
            .protocol_violation => "Protocol violation",
            .invalid_token => "Invalid token",
            .application_error => "Application error",
            .crypto_buffer_exceeded => "CRYPTO buffer exceeded",
            .key_update_error => "Key update error",
            .aead_limit_reached => "AEAD limit reached",
            .no_viable_path => "No viable path",
            .crypto_error_tls_alert => "CRYPTO error (TLS alert)",
            .h3_no_error => "HTTP/3 no error",
            .h3_general_protocol_error => "HTTP/3 general protocol error",
            .h3_internal_error => "HTTP/3 internal error",
            .h3_stream_creation_error => "HTTP/3 stream creation error",
            .h3_closed_critical_stream => "HTTP/3 closed critical stream",
            .h3_frame_unexpected => "HTTP/3 frame unexpected",
            .h3_frame_error => "HTTP/3 frame error",
            .h3_excessive_load => "HTTP/3 excessive load",
            .h3_id_error => "HTTP/3 ID error",
            .h3_settings_error => "HTTP/3 settings error",
            .h3_missing_settings => "HTTP/3 missing settings",
            .h3_request_rejected => "HTTP/3 request rejected",
            .h3_request_cancelled => "HTTP/3 request cancelled",
            .h3_request_incomplete => "HTTP/3 request incomplete",
            .h3_message_error => "HTTP/3 message error",
            .h3_connect_error => "HTTP/3 connect error",
            .h3_version_fallback => "HTTP/3 version fallback",
            .qpack_decompression_failed => "QPACK decompression failed",
            .qpack_encoder_stream_error => "QPACK encoder stream error",
            .qpack_decoder_stream_error => "QPACK decoder stream error",
        };
    }
};

/// P2-9: 合并原 error.zig 的 Zig error set，消除同名歧义
/// 用于 catch 路径的错误处理（与 QuicError enum 互补）
pub const QuicErrorSet = error{
    HandshakeFailed,
    ConnectionClosed,
    StreamLimitExceeded,
    InvalidPacket,
    ProtocolViolation,
    InternalError,
    Ngtcp2InitFailed,
    CryptoInitFailed,
    WouldBlock,
    OutOfMemory,
    BadFd,
    ConnectionResetByPeer,
    NotSupported,
};

/// Initial 报文放大限制状态（RFC 9000 §8.1）
/// 服务端在收到客户端完成握手前，发送的数据不能超过接收数据的 3 倍
pub const AmplificationLimit = struct {
    /// 接收到的字节数
    bytes_recv: u64 = 0,
    /// 已发送的字节数
    bytes_sent: u64 = 0,
    /// 放大倍数限制（RFC 9000 §8.1: 3 倍）
    const AMPLIFICATION_FACTOR: u64 = 3;

    /// 检查是否允许发送更多数据
    pub fn canSend(self: *const AmplificationLimit, additional_bytes: u64) bool {
        return self.bytes_sent + additional_bytes <= self.bytes_recv * AMPLIFICATION_FACTOR;
    }

    /// 记录接收到的字节数
    pub fn recordRecv(self: *AmplificationLimit, n: u64) void {
        self.bytes_recv += n;
    }

    /// 记录已发送的字节数
    pub fn recordSend(self: *AmplificationLimit, n: u64) void {
        self.bytes_sent += n;
    }

    /// 返回剩余可发送字节数
    pub fn remainingSendBudget(self: *const AmplificationLimit) u64 {
        const budget = self.bytes_recv * AMPLIFICATION_FACTOR;
        return if (budget > self.bytes_sent) budget - self.bytes_sent else 0;
    }

    /// 检查是否触发放大限制并输出告警日志
    pub fn checkAndWarn(self: *const AmplificationLimit) bool {
        if (self.bytes_sent >= self.bytes_recv * AMPLIFICATION_FACTOR) {
            std.log.warn("[AMPLIFICATION] Anti-amplification limit reached: sent={} bytes, recv={} bytes, budget exhausted", .{
                self.bytes_sent, self.bytes_recv,
            });
            return true; // 限制生效
        }
        return false;
    }
};

// ============================================================================
// 单元测试
// ============================================================================

test "QuicError description" {
    try std.testing.expectEqualStrings("No error", QuicError.no_error.description());
    try std.testing.expectEqualStrings("Protocol violation", QuicError.protocol_violation.description());
    try std.testing.expectEqualStrings("QPACK decompression failed", QuicError.qpack_decompression_failed.description());
}

test "AmplificationLimit basic" {
    var lim = AmplificationLimit{};
    lim.recordRecv(1000);
    try std.testing.expect(lim.canSend(2999)); // 3*1000 = 3000, 2999 < 3000
    try std.testing.expect(!lim.canSend(3001)); // 3001 > 3000
    lim.recordSend(3000);
    try std.testing.expectEqual(@as(u64, 0), lim.remainingSendBudget());
}

test "AmplificationLimit checkAndWarn" {
    var lim = AmplificationLimit{};
    lim.recordRecv(100);
    lim.recordSend(300);
    try std.testing.expect(lim.checkAndWarn()); // 300 >= 300, 限制生效
    lim.recordRecv(100); // recv = 200, budget = 600
    try std.testing.expect(!lim.checkAndWarn()); // 300 < 600, 限制不生效
}
