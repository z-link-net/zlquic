const std = @import("std");
const Certificate = std.crypto.Certificate;
const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;
const mldsa_cert = @import("mldsa_cert.zig");
const tls_context = " " ** 64 ++ "TLS 1.3, server CertificateVerify\x00";

pub const Policy = struct {
    min_rsa_bits: u16 = 2048,
    allow_rsa: bool = true,
    allow_ecdsa: bool = true,
    allow_ed25519: bool = true,
    allow_mldsa: bool = false,
};

fn readU24(bytes: []const u8) usize {
    return (@as(usize, bytes[0]) << 16) | (@as(usize, bytes[1]) << 8) | bytes[2];
}

pub fn verify(
    io: std.Io,
    allocator: std.mem.Allocator,
    ca_file: ?[]const u8,
    certificate_msg: []const u8,
    certificate_verify: []const u8,
    host: []const u8,
    transcript_hash: [32]u8,
    policy: Policy,
) !void {
    if (host.len == 0 or host.len > 253) return error.InvalidPeerName;
    if (certificate_msg.len < 4) return error.InvalidCertificateMessage;
    const context_len = certificate_msg[0];
    var pos: usize = 1 + context_len;
    if (pos + 3 > certificate_msg.len) return error.InvalidCertificateMessage;
    const list_len = readU24(certificate_msg[pos..][0..3]);
    pos += 3;
    if (pos + list_len != certificate_msg.len) return error.InvalidCertificateMessage;

    var certs: [16][]const u8 = undefined;
    var count: usize = 0;
    while (pos < certificate_msg.len) {
        if (count == certs.len or certificate_msg.len - pos < 3) return error.InvalidCertificateMessage;
        const size = readU24(certificate_msg[pos..][0..3]);
        pos += 3;
        if (size == 0 or size > certificate_msg.len - pos) return error.InvalidCertificateMessage;
        certs[count] = certificate_msg[pos..][0..size];
        count += 1;
        pos += size;
        if (certificate_msg.len - pos < 2) return error.InvalidCertificateMessage;
        const ext_len = std.mem.readInt(u16, certificate_msg[pos..][0..2], .big);
        pos += 2;
        if (ext_len > certificate_msg.len - pos) return error.InvalidCertificateMessage;
        pos += ext_len;
    }
    if (count == 0) return error.InvalidCertificateMessage;

    if (mldsa_cert.parse(certs[0])) |ml| {
        return verifyMlDsa(io, allocator, ca_file, certs[0], ml, certificate_verify, host, transcript_hash, policy);
    } else |_| {}

    const now = std.Io.Clock.real.now(io);
    const now_sec: i64 = @intCast(@divTrunc(now.nanoseconds, 1_000_000_000));
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(allocator);
    if (ca_file) |path| {
        try bundle.addCertsFromFilePath(allocator, io, now, std.Io.Dir.cwd(), path);
    } else {
        try bundle.rescan(allocator, io, now);
    }

    const leaf_cert: Certificate = .{ .buffer = certs[0], .index = 0 };
    const leaf = try leaf_cert.parse();
    try leaf.verifyHostName(host);
    try enforcePolicy(leaf, policy);
    var index: usize = 0;
    while (index + 1 < count) : (index += 1) {
        try Certificate.verify(
            .{ .buffer = certs[index], .index = 0 },
            .{ .buffer = certs[index + 1], .index = 0 },
            now_sec,
        );
    }
    const last_cert: Certificate = .{ .buffer = certs[count - 1], .index = 0 };
    try bundle.verify(try last_cert.parse(), now_sec);

    if (certificate_verify.len < 4) return error.InvalidCertificateVerify;
    const scheme = std.mem.readInt(u16, certificate_verify[0..2], .big);
    const sig_len = std.mem.readInt(u16, certificate_verify[2..4], .big);
    if (certificate_verify.len != 4 + sig_len) return error.InvalidCertificateVerify;
    const signature = certificate_verify[4..];
    var key = CertificatePublicKey.init(leaf.pub_key_algo, leaf.pubKey()) catch return error.InvalidPublicKey;
    try key.verify(scheme, signature, &.{ tls_context, &transcript_hash });
}

fn enforcePolicy(leaf: Certificate.Parsed, policy: Policy) !void {
    switch (leaf.pub_key_algo) {
        .X9_62_id_ecPublicKey => {
            if (!policy.allow_ecdsa) return error.DisallowedSignatureAlgorithm;
        },
        .rsaEncryption, .rsassa_pss => {
            if (!policy.allow_rsa) return error.DisallowedSignatureAlgorithm;
            const components = try Certificate.rsa.PublicKey.parseDer(leaf.pubKey());
            const bits = components.modulus.len * 8;
            if (bits < policy.min_rsa_bits) return error.RsaKeyTooSmall;
        },
        .curveEd25519 => {
            if (!policy.allow_ed25519) return error.DisallowedSignatureAlgorithm;
        },
    }
}

fn verifyMlDsa(
    io: std.Io,
    allocator: std.mem.Allocator,
    ca_file: ?[]const u8,
    leaf_der: []const u8,
    parsed: mldsa_cert.Parsed,
    certificate_verify: []const u8,
    host: []const u8,
    transcript_hash: [32]u8,
    policy: Policy,
) !void {
    if (!policy.allow_mldsa) return error.DisallowedSignatureAlgorithm;
    try mldsa_cert.verifySelfSigned(parsed);
    if (!std.ascii.eqlIgnoreCase(parsed.common_name, host)) return error.CertificateHostMismatch;

    const path = ca_file orelse return error.MldsaRequiresCaFile;
    const pem = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
    defer allocator.free(pem);
    const ca_der = try mldsa_cert.decodePem(allocator, "CERTIFICATE", pem);
    defer allocator.free(ca_der);
    if (!std.mem.eql(u8, ca_der, leaf_der)) return error.UnknownIssuer;

    if (certificate_verify.len < 4) return error.InvalidCertificateVerify;
    const scheme = std.mem.readInt(u16, certificate_verify[0..2], .big);
    const sig_len = std.mem.readInt(u16, certificate_verify[2..4], .big);
    if (scheme != 0x0905 or certificate_verify.len != 4 + sig_len) return error.InvalidCertificateVerify;

    var message: [tls_context.len + 32]u8 = undefined;
    @memcpy(message[0..tls_context.len], tls_context);
    @memcpy(message[tls_context.len..], &transcript_hash);
    const public_key = try MLDSA65.PublicKey.fromBytes(parsed.public_key[0..MLDSA65.PublicKey.encoded_length].*);
    const signature = try MLDSA65.Signature.fromBytes(certificate_verify[4..][0..MLDSA65.Signature.encoded_length].*);
    try signature.verify(&message, public_key);
}

const CertificatePublicKey = struct {
    algo: Certificate.AlgorithmCategory,
    buf: [600]u8,
    len: u16,

    fn init(algo: Certificate.AlgorithmCategory, pub_key: []const u8) !CertificatePublicKey {
        if (pub_key.len > 600) return error.InvalidPublicKey;
        var self: CertificatePublicKey = .{ .algo = algo, .buf = undefined, .len = @intCast(pub_key.len) };
        @memcpy(self.buf[0..pub_key.len], pub_key);
        return self;
    }

    fn verify(self: *const CertificatePublicKey, scheme: u16, signature: []const u8, msg: []const []const u8) !void {
        const expected_algo: Certificate.AlgorithmCategory = switch (scheme) {
            0x0403, 0x0503 => .X9_62_id_ecPublicKey,
            0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0806 => .rsaEncryption,
            0x0809, 0x080a, 0x080b => .rsassa_pss,
            0x0807 => .curveEd25519,
            else => return error.BadSignatureScheme,
        };
        if (self.algo != expected_algo) return error.BadSignatureScheme;
        const pub_key = self.buf[0..self.len];
        switch (scheme) {
            0x0403 => try verifyEcdsa(std.crypto.sign.ecdsa.EcdsaP256Sha256, pub_key, signature, msg),
            0x0503 => try verifyEcdsa(std.crypto.sign.ecdsa.EcdsaP384Sha384, pub_key, signature, msg),
            0x0401 => try verifyRsa(Certificate.rsa.PKCS1v1_5Signature, std.crypto.hash.sha2.Sha256, pub_key, signature, msg),
            0x0501 => try verifyRsa(Certificate.rsa.PKCS1v1_5Signature, std.crypto.hash.sha2.Sha384, pub_key, signature, msg),
            0x0601 => try verifyRsa(Certificate.rsa.PKCS1v1_5Signature, std.crypto.hash.sha2.Sha512, pub_key, signature, msg),
            0x0804, 0x0809 => try verifyRsa(Certificate.rsa.PSSSignature, std.crypto.hash.sha2.Sha256, pub_key, signature, msg),
            0x0805, 0x080a => try verifyRsa(Certificate.rsa.PSSSignature, std.crypto.hash.sha2.Sha384, pub_key, signature, msg),
            0x0806, 0x080b => try verifyRsa(Certificate.rsa.PSSSignature, std.crypto.hash.sha2.Sha512, pub_key, signature, msg),
            0x0807 => try verifyEd25519(pub_key, signature, msg),
            else => return error.BadSignatureScheme,
        }
    }
};

fn verifyEcdsa(comptime Ecdsa: type, pub_key: []const u8, signature: []const u8, msg: []const []const u8) !void {
    const sig = try Ecdsa.Signature.fromDer(signature);
    const key = try Ecdsa.PublicKey.fromSec1(pub_key);
    var verifier = try sig.verifier(key);
    for (msg) |part| verifier.update(part);
    try verifier.verify();
}

fn verifyRsa(comptime Sig: type, comptime Hash: type, pub_key: []const u8, signature: []const u8, msg: []const []const u8) !void {
    const PublicKey = Certificate.rsa.PublicKey;
    const components = try PublicKey.parseDer(pub_key);
    switch (components.modulus.len) {
        inline 128, 256, 384, 512 => |modulus_len| {
            if (signature.len != modulus_len) return error.BadSignature;
            const key = try PublicKey.fromBytes(components.exponent, components.modulus);
            const sig = Sig.fromBytes(modulus_len, signature);
            try Sig.concatVerify(modulus_len, sig, msg, key, Hash);
        },
        else => return error.BadRsaSignatureLength,
    }
}

fn verifyEd25519(pub_key: []const u8, signature: []const u8, msg: []const []const u8) !void {
    if (signature.len != std.crypto.sign.Ed25519.Signature.encoded_length) return error.BadSignature;
    if (pub_key.len != std.crypto.sign.Ed25519.PublicKey.encoded_length) return error.InvalidPublicKey;
    const sig = std.crypto.sign.Ed25519.Signature.fromBytes(signature[0..std.crypto.sign.Ed25519.Signature.encoded_length].*);
    const key = try std.crypto.sign.Ed25519.PublicKey.fromBytes(pub_key[0..std.crypto.sign.Ed25519.PublicKey.encoded_length].*);
    var verifier = try sig.verifier(key);
    for (msg) |part| verifier.update(part);
    try verifier.verify();
}

test "client_peer_verify: ML-DSA certificates are rejected unless explicitly allowed" {
    const allocator = std.testing.allocator;
    const generated = try mldsa_cert.generate(allocator, [_]u8{0x11} ** 32, "localhost", "260101000000Z", "300101000000Z");
    defer allocator.free(generated.cert_der);

    const entry_len = generated.cert_der.len;
    const list_len = 3 + entry_len + 2;
    var message = try allocator.alloc(u8, 1 + 3 + list_len);
    defer allocator.free(message);
    message[0] = 0;
    message[1] = @intCast((list_len >> 16) & 0xff);
    message[2] = @intCast((list_len >> 8) & 0xff);
    message[3] = @intCast(list_len & 0xff);
    var pos: usize = 4;
    message[pos] = @intCast((entry_len >> 16) & 0xff);
    message[pos + 1] = @intCast((entry_len >> 8) & 0xff);
    message[pos + 2] = @intCast(entry_len & 0xff);
    pos += 3;
    @memcpy(message[pos..][0..entry_len], generated.cert_der);
    pos += entry_len;
    message[pos] = 0;
    message[pos + 1] = 0;

    try std.testing.expectError(
        error.DisallowedSignatureAlgorithm,
        verify(
            std.testing.io,
            allocator,
            null,
            message,
            &.{ 0x09, 0x05, 0x00, 0x00 },
            "localhost",
            [_]u8{0} ** 32,
            .{},
        ),
    );
}
