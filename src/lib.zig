//! zlquic 库根模块。
const std = @import("std");
pub const swallowed = @import("swallowed.zig");
const build_options = @import("build_options");

// 加密提供者接口（由 zlcore 实现，注入到 zlquic）
pub const crypto_provider = @import("crypto_provider.zig");

// 传输提供者接口（由 zlcore 实现，注入到 zlquic）
pub const transport_provider = @import("transport_provider.zig");

// TLS 握手提供者接口（由 zlcore 实现，注入到 zlquic）
pub const tls_provider = @import("tls_provider.zig");

// 引擎能力标志（与 lib_native.zig 对称）：hybrid/both 模式导出并链接 ngtcp2。
pub const has_native_engine = true;
pub const has_ngtcp2_engine = true;

pub const engine = struct {
    pub const trait = @import("engine/trait.zig");
    pub const native = @import("engine/native/engine.zig");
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
// 已删除的死模块（无任何调用方，保留只会给出"功能已实现"的错觉）：
//   retry_buffer.zig   —— Retry 报文缓冲：Retry 由 ngtcp2 内部处理
//   zero_rtt.zig       —— 0-RTT：zlquic 无 early data 路径，ngtcp2 侧也未开启
//   native_engine.zig  —— 自研引擎骨架：实际引擎只有 ngtcp2 一条实现
//   connection_table.zig —— 连接路由表：engine 用自身 ConnectionMap，未引用此表

test {
    std.testing.refAllDecls(@This());
    _ = @import("config.zig");
    _ = @import("mldsa_cert.zig");
    _ = @import("crypto_provider.zig");
    _ = @import("engine/trait.zig");
    _ = @import("engine/native/engine.zig");
    _ = @import("engine/native/retransmit.zig");
    if (std.mem.eql(u8, build_options.engine_type, "hybrid") or std.mem.eql(u8, build_options.engine_type, "both")) {
        _ = @import("engine/ngtcp2/crypto.zig");
        _ = @import("engine/ngtcp2/engine.zig");
    }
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
