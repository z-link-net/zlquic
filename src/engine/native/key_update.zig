//! RFC 9001 §6 packet key rotation for 1-RTT packets.
//! The owner supplies handshake confirmation, ACK eligibility, packet numbers,
//! and a PTO-based time to retire old receive keys.
const std = @import("std");
const cp = @import("../../crypto_provider.zig");
const tp = @import("../../tls_provider.zig");
const crypto = @import("crypto.zig");
const packet = @import("packet.zig");

const Key = struct {
    secret: [48]u8 = [_]u8{0} ** 48,
    iv: [12]u8 = [_]u8{0} ** 12,
    aead: ?cp.AeadCtx = null,

    fn destroy(self: *Key, prov: cp.CryptoProvider) void {
        if (self.aead) |ctx| prov.aeadDestroy(ctx);
        @memset(&self.secret, 0);
        @memset(&self.iv, 0);
        self.aead = null;
    }

    fn derive(prov: cp.CryptoProvider, suite: tp.CipherSuite, previous: *const Key) !Key {
        var result = Key{};
        errdefer result.destroy(prov);
        const n = suite.secretLen();
        try cp.hkdfExpandLabelWithHash(prov, result.secret[0..n], previous.secret[0..n], "quic ku", "", suite.hashAlgorithm());
        var key: [32]u8 = [_]u8{0} ** 32;
        defer @memset(&key, 0);
        try cp.hkdfExpandLabelWithHash(prov, key[0..suite.keyLen()], result.secret[0..n], "quic key", "", suite.hashAlgorithm());
        try cp.hkdfExpandLabelWithHash(prov, &result.iv, result.secret[0..n], "quic iv", "", suite.hashAlgorithm());
        result.aead = try prov.aeadCreate(suite.aeadAlgorithm(), key[0..suite.keyLen()], &result.iv);
        return result;
    }
};

pub const KeyUpdate = struct {
    prov: cp.CryptoProvider,
    suite: tp.CipherSuite,
    rx: Key = .{},
    next_rx: Key = .{},
    old_rx: ?Key = null,
    tx: Key = .{},
    rx_hp: ?cp.HpCtx = null,
    tx_hp: ?cp.HpCtx = null,
    rx_phase: bool = false,
    tx_phase: bool = false,
    first_current_pn: ?u64 = null,
    largest_current_pn: ?u64 = null,

    /// Installs first-generation traffic keys. HP keys are never rotated.
    pub fn init(prov: cp.CryptoProvider, secrets: *const tp.AppSecrets) !KeyUpdate {
        const suite = secrets.cipher_suite;
        var self = KeyUpdate{ .prov = prov, .suite = suite };
        errdefer self.deinit();
        @memcpy(self.rx.secret[0..suite.secretLen()], secrets.app_rx_secret[0..suite.secretLen()]);
        @memcpy(self.tx.secret[0..suite.secretLen()], secrets.app_tx_secret[0..suite.secretLen()]);
        self.rx.iv = secrets.app_rx_iv;
        self.tx.iv = secrets.app_tx_iv;
        self.rx.aead = try prov.aeadCreate(suite.aeadAlgorithm(), secrets.app_rx_key[0..suite.keyLen()], &self.rx.iv);
        self.tx.aead = try prov.aeadCreate(suite.aeadAlgorithm(), secrets.app_tx_key[0..suite.keyLen()], &self.tx.iv);
        self.rx_hp = try prov.hpCreate(secrets.app_rx_hp[0..suite.hpKeyLen()]);
        self.tx_hp = try prov.hpCreate(secrets.app_tx_hp[0..suite.hpKeyLen()]);
        self.next_rx = try Key.derive(prov, suite, &self.rx);
        return self;
    }

    pub fn deinit(self: *KeyUpdate) void {
        self.rx.destroy(self.prov);
        self.next_rx.destroy(self.prov);
        if (self.old_rx) |*old| old.destroy(self.prov);
        self.old_rx = null;
        self.tx.destroy(self.prov);
        if (self.rx_hp) |hp| self.prov.hpDestroy(hp);
        if (self.tx_hp) |hp| self.prov.hpDestroy(hp);
        self.rx_hp = null;
        self.tx_hp = null;
    }

    /// Caller chooses the retirement time (normally no later than 3 PTO).
    pub fn retireOld(self: *KeyUpdate) void {
        if (self.old_rx) |*old| old.destroy(self.prov);
        self.old_rx = null;
    }

    /// ACK eligibility is established by the connection's sent-packet tracker.
    pub fn initiate(self: *KeyUpdate, handshake_confirmed: bool, current_phase_acked: bool) !void {
        if (!handshake_confirmed or !current_phase_acked or self.rx_phase != self.tx_phase) return error.KeyUpdateNotPermitted;
        const replacement = try Key.derive(self.prov, self.suite, &self.tx);
        self.tx.destroy(self.prov);
        self.tx = replacement;
        self.tx_phase = !self.tx_phase;
    }

    pub fn protect(self: *const KeyUpdate, dcid: packet.ConnectionId, pn: u64, pn_len: u8, plaintext: []const u8, out: []u8) !usize {
        const keys = crypto.LevelCrypto{ .tx_aead = self.tx.aead, .tx_hp = self.tx_hp, .tx_iv = self.tx.iv };
        return crypto.protectShortPacketWithPhase(self.prov, &keys, dcid, pn, pn_len, self.tx_phase, plaintext, out);
    }

    /// Header inspection is speculative; no phase or key change occurs before AEAD authentication.
    /// The input's protected first byte and PN bytes are restored on every error.
    pub fn unprotect(self: *KeyUpdate, wire: []u8, largest_rx_pn: u64, dcid_len: u8, plaintext: []u8) !crypto.UnprotectedPacket {
        const pn_offset = 1 + @as(usize, dcid_len);
        if (wire.len < pn_offset + 4 + 16) return error.BufferTooShort;
        const first = wire[0];
        var protected_pn: [4]u8 = undefined;
        @memcpy(&protected_pn, wire[pn_offset..][0..4]);
        errdefer {
            wire[0] = first;
            @memcpy(wire[pn_offset..][0..4], &protected_pn);
        }
        const hp = try crypto.removeHeaderProtection(self.prov, self.rx_hp orelse return error.KeyNotAvailable, false, wire, pn_offset);
        const phase = (wire[0] & 0x04) != 0;
        const pn = packet.PacketNumber.decode(largest_rx_pn, hp.truncated_pn, hp.pn_len * 8);
        wire[0] = first;
        @memcpy(wire[pn_offset..][0..4], &protected_pn);

        const candidate: *const Key = if (phase == self.rx_phase) &self.rx else blk: {
            if (self.old_rx) |*old| {
                if (self.first_current_pn) |first_pn| {
                    if (pn < first_pn) break :blk old;
                }
            }
            if (self.largest_current_pn) |last| {
                if (pn <= last) return error.KeyUpdateError;
            }
            break :blk &self.next_rx;
        };
        const keys = crypto.LevelCrypto{ .rx_aead = candidate.aead, .rx_hp = self.rx_hp, .rx_iv = candidate.iv };
        const result = try crypto.unprotectPacket(self.prov, &keys, wire, largest_rx_pn, dcid_len, plaintext);
        const decoded_phase = switch (result.header) {
            .short_header => |h| h.key_phase,
            else => return error.InvalidPacketType,
        };
        if (decoded_phase != phase or result.packet_number != pn or (wire[0] & 0x18) != 0) return error.InvalidPacketHeader;

        if (candidate == &self.next_rx) {
            // Prepare all fallible work before changing phases or destroying keys.
            var subsequent = try Key.derive(self.prov, self.suite, &self.next_rx);
            errdefer subsequent.destroy(self.prov);
            var response: ?Key = null;
            if (self.tx_phase != phase) response = try Key.derive(self.prov, self.suite, &self.tx);
            self.retireOld();
            self.old_rx = self.rx;
            self.rx = self.next_rx;
            self.next_rx = subsequent;
            self.rx_phase = phase;
            self.first_current_pn = pn;
            self.largest_current_pn = pn;
            if (response) |new_tx| {
                self.tx.destroy(self.prov);
                self.tx = new_tx;
                self.tx_phase = phase;
            }
        } else if (candidate == &self.rx) {
            if (self.largest_current_pn == null or pn > self.largest_current_pn.?) self.largest_current_pn = pn;
        } else if (self.first_current_pn != null and pn >= self.first_current_pn.?) {
            return error.KeyUpdateError;
        }
        return result;
    }
};

fn testSecrets(prov: cp.CryptoProvider, suite: tp.CipherSuite, server: bool) !tp.AppSecrets {
    var sec = tp.AppSecrets{ .cipher_suite = suite };
    const n = suite.secretLen();
    @memset(sec.app_rx_secret[0..n], if (server) 0x11 else 0x22);
    @memset(sec.app_tx_secret[0..n], if (server) 0x22 else 0x11);
    try cp.hkdfExpandLabelWithHash(prov, sec.app_rx_key[0..suite.keyLen()], sec.app_rx_secret[0..n], "quic key", "", suite.hashAlgorithm());
    try cp.hkdfExpandLabelWithHash(prov, &sec.app_rx_iv, sec.app_rx_secret[0..n], "quic iv", "", suite.hashAlgorithm());
    try cp.hkdfExpandLabelWithHash(prov, sec.app_rx_hp[0..suite.hpKeyLen()], sec.app_rx_secret[0..n], "quic hp", "", suite.hashAlgorithm());
    try cp.hkdfExpandLabelWithHash(prov, sec.app_tx_key[0..suite.keyLen()], sec.app_tx_secret[0..n], "quic key", "", suite.hashAlgorithm());
    try cp.hkdfExpandLabelWithHash(prov, &sec.app_tx_iv, sec.app_tx_secret[0..n], "quic iv", "", suite.hashAlgorithm());
    try cp.hkdfExpandLabelWithHash(prov, sec.app_tx_hp[0..suite.hpKeyLen()], sec.app_tx_secret[0..n], "quic hp", "", suite.hashAlgorithm());
    return sec;
}

test "key_update: 1-RTT update authenticates phase and retains old receive keys" {
    for ([_]tp.CipherSuite{ .aes_128_gcm, .aes_256_gcm }) |suite| {
        var default = cp.DefaultCryptoProvider.init(std.testing.allocator);
        const prov = default.provider();
        var server_sec = try testSecrets(prov, suite, true);
        defer server_sec.secureClear();
        var client_sec = try testSecrets(prov, suite, false);
        defer client_sec.secureClear();
        var server = try KeyUpdate.init(prov, &server_sec);
        defer server.deinit();
        var client = try KeyUpdate.init(prov, &client_sec);
        defer client.deinit();
        const dcid = packet.ConnectionId.init(&[_]u8{ 1, 2, 3, 4 });
        var old_wire: [128]u8 = undefined;
        const old_len = try client.protect(dcid, 1, 2, "old", &old_wire);
        var old_copy: [128]u8 = undefined;
        @memcpy(old_copy[0..old_len], old_wire[0..old_len]);
        try std.testing.expectError(error.KeyUpdateNotPermitted, client.initiate(false, true));
        try std.testing.expectError(error.KeyUpdateNotPermitted, client.initiate(true, false));
        try client.initiate(true, true);
        try std.testing.expect(client.tx_phase);
        var wire: [128]u8 = undefined;
        const len = try client.protect(dcid, 2, 2, "new", &wire);
        var forged: [128]u8 = undefined;
        @memcpy(forged[0..len], wire[0..len]);
        forged[len - 1] ^= 1;
        var plaintext: [128]u8 = undefined;
        try std.testing.expectError(error.AuthenticationFailed, server.unprotect(forged[0..len], 1, dcid.len, &plaintext));
        try std.testing.expectEqualSlices(u8, wire[0 .. len - 1], forged[0 .. len - 1]);
        try std.testing.expect(!server.rx_phase);
        var phase_forged: [128]u8 = undefined;
        @memcpy(phase_forged[0..len], wire[0..len]);
        phase_forged[0] ^= 0x04;
        try std.testing.expectError(error.AuthenticationFailed, server.unprotect(phase_forged[0..len], 1, dcid.len, &plaintext));
        try std.testing.expect(!server.rx_phase);
        const result = try server.unprotect(wire[0..len], 1, dcid.len, &plaintext);
        try std.testing.expectEqualSlices(u8, "new", result.payload);
        try std.testing.expect(server.rx_phase);
        try std.testing.expect(server.tx_phase);
        try std.testing.expect(server.old_rx != null);
        const old_result = try server.unprotect(old_copy[0..old_len], 2, dcid.len, &plaintext);
        try std.testing.expectEqualSlices(u8, "old", old_result.payload);
        try std.testing.expectEqual(@as(u64, 2), server.first_current_pn.?);
        server.retireOld();
        try std.testing.expect(server.old_rx == null);

        const reply_len = try server.protect(dcid, 3, 2, "reply", &wire);
        _ = try client.unprotect(wire[0..reply_len], 2, dcid.len, &plaintext);
        try std.testing.expect(client.rx_phase);
        try client.initiate(true, true);
        const second_len = try client.protect(dcid, 4, 2, "second", &wire);
        const second = try server.unprotect(wire[0..second_len], 2, dcid.len, &plaintext);
        try std.testing.expectEqualSlices(u8, "second", second.payload);
        try std.testing.expect(!server.rx_phase);
    }
}

test "key_update: key derivation follows negotiated hash length" {
    var default = cp.DefaultCryptoProvider.init(std.testing.allocator);
    const prov = default.provider();
    for ([_]tp.CipherSuite{ .aes_128_gcm, .aes_256_gcm, .chacha20_poly1305 }) |suite| {
        var base = Key{};
        @memset(base.secret[0..suite.secretLen()], 0x42);
        var next = try Key.derive(prov, suite, &base);
        defer next.destroy(prov);
        var expected: [48]u8 = [_]u8{0} ** 48;
        try cp.hkdfExpandLabelWithHash(prov, expected[0..suite.secretLen()], base.secret[0..suite.secretLen()], "quic ku", "", suite.hashAlgorithm());
        try std.testing.expectEqualSlices(u8, expected[0..suite.secretLen()], next.secret[0..suite.secretLen()]);
        try std.testing.expect(next.aead != null);
        base.destroy(prov);
    }
}
