//! Native QUIC 连接的密钥安装（握手级与 1-RTT 级）。
//!
//! 从 connection.zig 下沉以便密钥生命周期内聚。函数以 `self: anytype` 接收连接，
//! 只访问字段与公开方法，避免与 connection.zig 形成 import 环（沿用
//! connection_handshake.zig 的模式）。

const crypto = @import("crypto.zig");
const key_update = @import("key_update.zig");
const tp = @import("../../tls_provider.zig");

const LevelCrypto = crypto.LevelCrypto;

/// Install client-side Handshake encryption/decryption keys after ServerHello.
pub fn installHandshakeKeys(
    self: anytype,
    rx_key: [16]u8,
    rx_iv: [12]u8,
    rx_hp: [16]u8,
    tx_key: [16]u8,
    tx_iv: [12]u8,
    tx_hp: [16]u8,
) !void {
    self.handshake_space.crypto_keys.deinit(self.crypto_prov);
    var keys = LevelCrypto{};
    errdefer keys.deinit(self.crypto_prov);
    keys.rx_aead = try self.crypto_prov.aeadCreate(.aes_128_gcm, &rx_key, &rx_iv);
    keys.tx_aead = try self.crypto_prov.aeadCreate(.aes_128_gcm, &tx_key, &tx_iv);
    keys.rx_hp = try self.crypto_prov.hpCreate(&rx_hp);
    keys.tx_hp = try self.crypto_prov.hpCreate(&tx_hp);
    keys.rx_iv = rx_iv;
    keys.tx_iv = tx_iv;
    self.handshake_space.crypto_keys = keys;
}

/// Install client-side 1-RTT application keys and transition connection to established.
pub fn installAppKeys(
    self: anytype,
    rx_secret: [32]u8,
    tx_secret: [32]u8,
    rx_key: [16]u8,
    rx_iv: [12]u8,
    rx_hp: [16]u8,
    tx_key: [16]u8,
    tx_iv: [12]u8,
    tx_hp: [16]u8,
) !void {
    var app_sec = tp.AppSecrets{ .cipher_suite = .aes_128_gcm };
    @memcpy(app_sec.app_rx_secret[0..32], &rx_secret);
    @memcpy(app_sec.app_tx_secret[0..32], &tx_secret);
    @memcpy(app_sec.app_rx_key[0..16], &rx_key);
    @memcpy(app_sec.app_tx_key[0..16], &tx_key);
    app_sec.app_rx_iv = rx_iv;
    app_sec.app_tx_iv = tx_iv;
    @memcpy(app_sec.app_rx_hp[0..16], &rx_hp);
    @memcpy(app_sec.app_tx_hp[0..16], &tx_hp);
    if (self.app_key_update) |*ku| ku.deinit();
    self.app_key_update = try key_update.KeyUpdate.init(self.crypto_prov, &app_sec);
    self.gate.state = .established;
    self.flushEarlyPackets();
    if (self.pending_preferred_address) |pa| {
        self.pending_preferred_address = null;
        _ = self.applyPreferredAddress(pa, self.last_activity_ts);
    }
}
