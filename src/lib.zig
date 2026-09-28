const std = @import("std");

pub const engine = struct {
    pub const trait = @import("engine/trait.zig");
    pub const ngtcp2 = @import("engine/ngtcp2/engine.zig");
    pub const crypto = @import("engine/ngtcp2/crypto.zig");
};

pub const quic = struct {
    pub const connection = @import("quic/connection.zig");
    pub const stream = @import("quic/stream.zig");
};

pub const http3 = struct {
    pub const server = @import("http3/server.zig");
    pub const client = @import("http3/client.zig");
    pub const qpack = @import("http3/qpack.zig");
};

pub const transport = @import("transport.zig");
pub const config = @import("config.zig");
pub const @"error" = @import("error.zig");

test {
    std.testing.refAllDecls(@This());
    _ = @import("engine/ngtcp2/crypto.zig");
    _ = @import("engine/ngtcp2/engine.zig");
    _ = @import("quic/stream.zig");
    _ = @import("quic/connection.zig");
    _ = @import("http3/qpack.zig");
    _ = @import("http3/server.zig");
}

