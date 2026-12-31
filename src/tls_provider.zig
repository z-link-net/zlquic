//! QUIC TLS 握手提供者接口。
// QUIC TLS 握手提供者接口（TlsHandshakeProvider）
//
// 职责边界：
//   - 本接口由 zlquic 定义，zlcore 负责实现并注入（与 CryptoProvider 同构）
//   - zlquic 不实现 TLS 握手逻辑，所有握手消息构建/解析通过此接口分发
//   - QUIC TLS 1.3 握手消息承载于 CRYPTO 帧（无 TLS 记录层、无 ChangeCipherSpec），
//     ngtcp2 负责报文保护，本接口只需产出原始握手消息与密钥材料
//
// 依赖方向：
//   zlcore ──引用──▶ zlquic（zlcore 作为上层，注入 TlsHandshakeProvider 实现）
//   zlquic 不反向依赖 zlcore

const std = @import("std");
const crypto_provider = @import("crypto_provider.zig");

/// TLS 1.3 协商结果对应的 QUIC 数据面套件（RFC 9001 §5 / RFC 8446 §4.2.11 三选一）。
/// 由 TlsHandshakeProvider 协商产生，通过 ServerFlight/AppSecrets 传递给 zlquic 引擎；
/// 引擎据此选择 AEAD 算法 + HKDF 哈希 + 密钥长度，装配 ngtcp2 crypto_ctx。
///
/// 每个套件的密钥材料尺寸（RFC 9001 §5.1 Table）：
///   aes_128_gcm          → key=16, iv=12, hp=16, hash=SHA-256（secret 长 32）
///   aes_256_gcm          → key=32, iv=12, hp=32, hash=SHA-384（secret 长 48）
///   chacha20_poly1305    → key=32, iv=12, hp=32, hash=SHA-256（secret 长 32）
pub const CipherSuite = enum(u8) {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,

    pub fn aeadAlgorithm(self: CipherSuite) crypto_provider.AeadAlgorithm {
        return switch (self) {
            .aes_128_gcm => .aes_128_gcm,
            .aes_256_gcm => .aes_256_gcm,
            .chacha20_poly1305 => .chacha20_poly1305,
        };
    }
    pub fn keyLen(self: CipherSuite) usize {
        return switch (self) {
            .aes_128_gcm => 16,
            .aes_256_gcm, .chacha20_poly1305 => 32,
        };
    }
    pub fn hpKeyLen(self: CipherSuite) usize {
        return self.keyLen();
    }
    pub fn hashAlgorithm(self: CipherSuite) crypto_provider.HashAlgorithm {
        return switch (self) {
            .aes_128_gcm, .chacha20_poly1305 => .sha256,
            .aes_256_gcm => .sha384,
        };
    }
    /// HKDF 输出秘密材料长度（"quic ku" 派生输入长度 = Hash.length，RFC 9001 §6.1）
    pub fn secretLen(self: CipherSuite) usize {
        return switch (self) {
            .aes_128_gcm, .chacha20_poly1305 => 32,
            .aes_256_gcm => 48,
        };
    }
};

/// 一次握手的结果：ServerHello（INITIAL 级）+ 握手飞行（HANDSHAKE 级）+ 密钥材料
pub const ServerFlight = struct {
    /// ServerHello 原始握手消息（0x02 ...），提交到 INITIAL 级 CRYPTO 流
    server_hello: []const u8,
    /// EE + Cert + CV + Finished 原始握手消息拼接，提交到 HANDSHAKE 级 CRYPTO 流
    handshake_flight: []const u8,

    /// 协商得到的 AEAD 套件（决定下方密钥/IV/HP 的有效字节数）
    cipher_suite: CipherSuite = .aes_128_gcm,

    /// 服务端握手流量密钥（s hs traffic）→ "quic key"/"quic iv"/"quic hp"
    /// 数组容量按最长套件（AES-256/ChaCha20）预留；实际有效长度由 cipher_suite.keyLen()/hpKeyLen() 决定
    hs_tx_key: [32]u8 = [_]u8{0} ** 32,
    hs_tx_iv: [12]u8 = [_]u8{0} ** 12,
    hs_tx_hp: [32]u8 = [_]u8{0} ** 32,
    /// 客户端握手流量密钥（c hs traffic）
    hs_rx_key: [32]u8 = [_]u8{0} ** 32,
    hs_rx_iv: [12]u8 = [_]u8{0} ** 12,
    hs_rx_hp: [32]u8 = [_]u8{0} ** 32,

    /// 携带握手状态的句柄（由 processClientFinished 消费，freeFlight 释放）
    state: ?*anyopaque = null,

    /// 客户端 QUIC 传输参数（来自 ClientHello 的 quic_transport_parameters 扩展 0x0039）
    client_transport_params: ?[]const u8 = null,

    /// 服务端接受 0-RTT 早期数据：提供 0-RTT 接收密钥（从 ClientHello 的 PSK 派生）。
    early_data_accepted: bool = false,
    early_rx_key: [32]u8 = [_]u8{0} ** 32,
    early_rx_iv: [12]u8 = [_]u8{0} ** 12,
    early_rx_hp: [32]u8 = [_]u8{0} ** 32,

    /// 安全清零所有密钥材料，防止内存残留泄露
    pub fn secureClear(self: *ServerFlight) void {
        @memset(&self.hs_tx_key, 0);
        @memset(&self.hs_tx_iv, 0);
        @memset(&self.hs_tx_hp, 0);
        @memset(&self.hs_rx_key, 0);
        @memset(&self.hs_rx_iv, 0);
        @memset(&self.hs_rx_hp, 0);
        @memset(&self.early_rx_key, 0);
        @memset(&self.early_rx_iv, 0);
        @memset(&self.early_rx_hp, 0);
    }
};

/// 客户端 Finished 验证通过后的 1-RTT 密钥材料
pub const AppSecrets = struct {
    /// 协商套件（与 ServerFlight.cipher_suite 保持一致）
    cipher_suite: CipherSuite = .aes_128_gcm,

    /// 服务端应用流量密钥（s ap traffic）；容量 32B 覆盖 AES-256/ChaCha20
    app_tx_key: [32]u8 = [_]u8{0} ** 32,
    app_tx_iv: [12]u8 = [_]u8{0} ** 12,
    app_tx_hp: [32]u8 = [_]u8{0} ** 32,
    /// 应用流量 secret（RFC 9001 §6.1 key-update 输入），容量 48B 覆盖 SHA-384
    app_tx_secret: [48]u8 = [_]u8{0} ** 48,
    /// 客户端应用流量密钥（c ap traffic）
    app_rx_key: [32]u8 = [_]u8{0} ** 32,
    app_rx_iv: [12]u8 = [_]u8{0} ** 12,
    app_rx_hp: [32]u8 = [_]u8{0} ** 32,
    app_rx_secret: [48]u8 = [_]u8{0} ** 48,

    /// 握手完成后签发的 NewSessionTicket 原始握手消息（1-RTT CRYPTO 流，
    /// 由 freeSecrets 释放；不需要时为空切片）。
    new_session_ticket: []const u8 = &.{},

    /// 安全清零所有密钥材料，防止内存残留泄露
    pub fn secureClear(self: *AppSecrets) void {
        @memset(&self.app_tx_key, 0);
        @memset(&self.app_tx_iv, 0);
        @memset(&self.app_tx_hp, 0);
        @memset(&self.app_tx_secret, 0);
        @memset(&self.app_rx_key, 0);
        @memset(&self.app_rx_iv, 0);
        @memset(&self.app_rx_hp, 0);
        @memset(&self.app_rx_secret, 0);
    }
};

/// TLS 握手提供者 — 通过 VTable 实现运行时多态
pub const TlsHandshakeProvider = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// 处理 ClientHello，产出 ServerFlight。
        /// `ch_data` 为 CRYPTO 帧中的原始 ClientHello 握手消息（无 TLS 记录层）。
        /// `transport_params` 为服务端 QUIC 传输参数编码（RFC 9000 §18.2），
        /// 需放入 EncryptedExtensions 的 quic_transport_parameters 扩展（0x0039）。
        /// 成功后需将 server_hello 提交到 INITIAL、handshake_flight 提交到 HANDSHAKE，
        /// 并安装握手密钥。
        processClientHello: *const fn (*anyopaque, allocator: std.mem.Allocator, ch_data: []const u8, transport_params: []const u8) anyerror!ServerFlight,

        /// 处理客户端 Finished（HANDSHAKE 级 CRYPTO 数据），验证后产出 1-RTT 密钥。
        /// `finished_data` 为原始 Finished 握手消息（0x14 ...）。
        /// `state` 为 processClientHello 返回的握手状态句柄。
        processClientFinished: *const fn (*anyopaque, allocator: std.mem.Allocator, state: *anyopaque, finished_data: []const u8) anyerror!AppSecrets,

        /// 释放一次握手产生的缓冲区与状态
        freeFlight: *const fn (*anyopaque, allocator: std.mem.Allocator, flight: *ServerFlight) void,
        /// 释放 1-RTT 密钥缓冲区
        freeSecrets: *const fn (*anyopaque, allocator: std.mem.Allocator, secrets: *AppSecrets) void,
    };

    // ============================================================================
    // 便捷方法
    // ============================================================================

    pub fn processClientHello(self: TlsHandshakeProvider, allocator: std.mem.Allocator, ch_data: []const u8, transport_params: []const u8) !ServerFlight {
        return self.vtable.processClientHello(self.ptr, allocator, ch_data, transport_params);
    }

    pub fn processClientFinished(self: TlsHandshakeProvider, allocator: std.mem.Allocator, state: *anyopaque, finished_data: []const u8) !AppSecrets {
        return self.vtable.processClientFinished(self.ptr, allocator, state, finished_data);
    }

    pub fn freeFlight(self: TlsHandshakeProvider, allocator: std.mem.Allocator, flight: *ServerFlight) void {
        self.vtable.freeFlight(self.ptr, allocator, flight);
    }

    pub fn freeSecrets(self: TlsHandshakeProvider, allocator: std.mem.Allocator, secrets: *AppSecrets) void {
        self.vtable.freeSecrets(self.ptr, allocator, secrets);
    }
};

// ============================================================================
// 单元测试：CipherSuite helper 与 ServerFlight/AppSecrets 默认字段
// ============================================================================

test "tls_provider: CipherSuite helper table matches RFC 9001 §5.1" {
    const Suite = CipherSuite;
    // key/hp 长度
    try std.testing.expectEqual(@as(usize, 16), Suite.aes_128_gcm.keyLen());
    try std.testing.expectEqual(@as(usize, 32), Suite.aes_256_gcm.keyLen());
    try std.testing.expectEqual(@as(usize, 32), Suite.chacha20_poly1305.keyLen());
    try std.testing.expectEqual(Suite.aes_128_gcm.keyLen(), Suite.aes_128_gcm.hpKeyLen());
    try std.testing.expectEqual(Suite.aes_256_gcm.keyLen(), Suite.aes_256_gcm.hpKeyLen());
    // HKDF 哈希
    try std.testing.expectEqual(crypto_provider.HashAlgorithm.sha256, Suite.aes_128_gcm.hashAlgorithm());
    try std.testing.expectEqual(crypto_provider.HashAlgorithm.sha384, Suite.aes_256_gcm.hashAlgorithm());
    try std.testing.expectEqual(crypto_provider.HashAlgorithm.sha256, Suite.chacha20_poly1305.hashAlgorithm());
    // secret 长度（"quic ku" 输入 = Hash.length，RFC 9001 §6.1）
    try std.testing.expectEqual(@as(usize, 32), Suite.aes_128_gcm.secretLen());
    try std.testing.expectEqual(@as(usize, 48), Suite.aes_256_gcm.secretLen());
    try std.testing.expectEqual(@as(usize, 32), Suite.chacha20_poly1305.secretLen());
    // AEAD 算法映射
    try std.testing.expectEqual(crypto_provider.AeadAlgorithm.aes_128_gcm, Suite.aes_128_gcm.aeadAlgorithm());
    try std.testing.expectEqual(crypto_provider.AeadAlgorithm.aes_256_gcm, Suite.aes_256_gcm.aeadAlgorithm());
    try std.testing.expectEqual(crypto_provider.AeadAlgorithm.chacha20_poly1305, Suite.chacha20_poly1305.aeadAlgorithm());
}

test "tls_provider: ServerFlight/AppSecrets default cipher_suite=aes_128_gcm and key/hp array cap 32B" {
    // 允许 v4 老 provider 用字面量缺省 cipher_suite，向后兼容
    const flight = ServerFlight{
        .server_hello = &.{},
        .handshake_flight = &.{},
    };
    try std.testing.expectEqual(CipherSuite.aes_128_gcm, flight.cipher_suite);
    try std.testing.expectEqual(@as(usize, 32), flight.hs_tx_key.len);
    try std.testing.expectEqual(@as(usize, 32), flight.hs_tx_hp.len);

    const secrets = AppSecrets{};
    try std.testing.expectEqual(CipherSuite.aes_128_gcm, secrets.cipher_suite);
    try std.testing.expectEqual(@as(usize, 48), secrets.app_tx_secret.len);
    try std.testing.expectEqual(@as(usize, 48), secrets.app_rx_secret.len);
}
