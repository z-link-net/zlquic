const std = @import("std");

// 加密提供者接口（由 zlcore 实现，注入到 zlquic）
pub const crypto_provider = @import("crypto_provider.zig");

// 传输提供者接口（由 zlcore 实现，注入到 zlquic）
pub const transport_provider = @import("transport_provider.zig");

// TLS 握手提供者接口（由 zlcore 实现，注入到 zlquic）
pub const tls_provider = @import("tls_provider.zig");

pub const engine = struct {
    pub const trait = @import("engine/trait.zig");
    pub const ngtcp2 = @import("engine/ngtcp2/engine.zig");
    pub const crypto = @import("engine/ngtcp2/crypto.zig");
};

pub const quic = struct {
    pub const connection = @import("quic/connection.zig");
    pub const connection_table = @import("quic/connection_table.zig");
    pub const stream = @import("quic/stream.zig");
};

pub const http3 = struct {
    pub const server = @import("http3/server.zig");
    pub const client = @import("http3/client.zig");
    pub const qpack = @import("http3/qpack.zig");
    pub const huffman = @import("http3/huffman.zig");
};

pub const transport = @import("transport.zig");
pub const config = @import("config.zig");
pub const @"error" = @import("error.zig");

test {
    std.testing.refAllDecls(@This());
    _ = @import("config.zig");
    _ = @import("crypto_provider.zig");
    _ = @import("engine/trait.zig");
    _ = @import("engine/ngtcp2/crypto.zig");
    _ = @import("engine/ngtcp2/engine.zig");
    _ = @import("quic/stream.zig");
    _ = @import("quic/connection.zig");
    _ = @import("quic/connection_table.zig");
    _ = @import("http3/qpack.zig");
    _ = @import("http3/server.zig");
    _ = @import("http3/client.zig");
    _ = @import("http3/huffman.zig");
    _ = @import("tls_provider.zig");
}
