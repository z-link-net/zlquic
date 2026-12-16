//! zlquic 原生引擎库根模块。
const std = @import("std");
pub const swallowed = @import("swallowed.zig");
const build_options = @import("build_options");

// 加密提供者接口（由 zlcore 实现，注入到 zlquic）
pub const crypto_provider = @import("crypto_provider.zig");

// 传输提供者接口（由 zlcore 实现，注入到 zlquic）
pub const transport_provider = @import("transport_provider.zig");

// TLS 握手提供者接口（由 zlcore 实现，注入到 zlquic）
pub const tls_provider = @import("tls_provider.zig");

// 引擎能力标志（与 lib.zig 对称）：供下游按编译期能力门控，而不是自己再声明一份引擎选项。
// 默认 native 模式：不导出也不链接 ngtcp2；仅显式 -Dengine=both 时编入 ngtcp2 声明面。
pub const has_native_engine = true;
pub const has_ngtcp2_engine = std.mem.eql(u8, build_options.engine_type, "both");

pub const engine = struct {
    pub const trait = @import("engine/trait.zig");
    pub const native = @import("engine/native/engine.zig");
    pub const connection = @import("engine/native/connection.zig");
    pub const retransmit = @import("engine/native/retransmit.zig");
    pub const recovery = @import("engine/native/recovery.zig");
    pub const congestion = @import("engine/native/congestion.zig");
    pub const h3_adapter = @import("engine/native/h3_adapter.zig");
    pub const transport_params = @import("engine/native/transport_params.zig");
    pub const ngtcp2 = if (has_ngtcp2_engine) @import("engine/ngtcp2/engine.zig") else struct {};
    pub const crypto = if (has_ngtcp2_engine) @import("engine/ngtcp2/crypto.zig") else struct {};
};

pub const quic = struct {
    pub const connection = @import("quic/connection.zig");
    pub const stream = @import("quic/stream.zig");
};

pub const http3 = struct {
    pub const server = @import("http3/server.zig");
    pub const client = @import("http3/client.zig");
    pub const upstream_client = @import("http3/upstream_client.zig");
    pub const qpack = @import("http3/qpack.zig");
    pub const qpack_dyn = @import("http3/qpack_dyn.zig");
    pub const huffman = @import("http3/huffman.zig");
};

pub const transport = @import("transport.zig");
pub const client_tls = @import("client_tls.zig");
pub const client_peer_verify = @import("client_peer_verify.zig");
pub const mldsa_cert = @import("mldsa_cert.zig");
pub const config = @import("config.zig");
pub const errors = @import("errors.zig");
pub const QuicError = errors.QuicError;
pub const logging = @import("logging.zig");

test {
    std.testing.refAllDecls(@This());
    _ = @import("config.zig");
    _ = @import("mldsa_cert.zig");
    _ = @import("crypto_provider.zig");
    _ = @import("engine/trait.zig");
    _ = @import("engine/native/engine.zig");
    _ = @import("engine/native/connection.zig");
    _ = @import("engine/native/recovery.zig");
    _ = @import("engine/native/retransmit.zig");
    _ = @import("engine/native/congestion.zig");
    _ = @import("engine/native/h3_adapter.zig");
    _ = @import("engine/native/fuzz_test.zig");
    _ = @import("engine/native/transport_params.zig");
    _ = @import("engine/native/packet.zig");
    _ = @import("engine/native/frame.zig");
    _ = @import("engine/native/crypto.zig");
    _ = @import("engine/native/key_update.zig");
    _ = @import("quic/stream.zig");
    _ = @import("quic/connection.zig");
    _ = @import("http3/qpack.zig");
    _ = @import("http3/server.zig");
    _ = @import("http3/client.zig");
    _ = @import("http3/huffman.zig");
    _ = @import("http3/qpack_dyn.zig");
    _ = @import("tls_provider.zig");
    _ = @import("errors.zig");
    _ = @import("logging.zig");
}
