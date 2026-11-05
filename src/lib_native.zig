const std = @import("std");

// 加密提供者接口（由 zlcore 实现，注入到 zlquic）
pub const crypto_provider = @import("crypto_provider.zig");

// 传输提供者接口（由 zlcore 实现，注入到 zlquic）
pub const transport_provider = @import("transport_provider.zig");

// TLS 握手提供者接口（由 zlcore 实现，注入到 zlquic）
pub const tls_provider = @import("tls_provider.zig");

pub const engine = struct {
    pub const trait = @import("engine/trait.zig");
    pub const native = @import("engine/native/engine.zig");
    pub const connection = @import("engine/native/connection.zig");
    pub const recovery = @import("engine/native/recovery.zig");
    pub const congestion = @import("engine/native/congestion.zig");
    pub const h3_adapter = @import("engine/native/h3_adapter.zig");
};

pub const quic = struct {
    pub const connection = @import("quic/connection.zig");
    pub const stream = @import("quic/stream.zig");
};

pub const http3 = struct {
    pub const server = @import("http3/server.zig");
    pub const client = @import("http3/client.zig");
    pub const qpack = @import("http3/qpack.zig");
    pub const qpack_dyn = @import("http3/qpack_dyn.zig");
    pub const huffman = @import("http3/huffman.zig");
};

pub const transport = @import("transport.zig");
pub const config = @import("config.zig");
pub const errors = @import("errors.zig");
pub const QuicError = errors.QuicError;
pub const logging = @import("logging.zig");

test {
    std.testing.refAllDecls(@This());
    _ = @import("config.zig");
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
