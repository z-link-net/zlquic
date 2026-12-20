//! 客户端对端证书校验（含 ML-DSA-65）。
const std = @import("std");
const Certificate = std.crypto.Certificate;
const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;
const mldsa_cert = @import("mldsa_cert.zig");
const x509_constraints = @import("x509_constraints.zig");
const tls_context = " " ** 64 ++ "TLS 1.3, server CertificateVerify\x00";
const client_tls_context = " " ** 64 ++ "TLS 1.3, client CertificateVerify\x00";

pub const Policy = struct {
    min_rsa_bits: u16 = 2048,
    allow_rsa: bool = true,
    allow_ecdsa: bool = true,
    allow_ed25519: bool = true,
    allow_mldsa: bool = false,
    /// 要求 ML-DSA 叶证书携带有效 OCSP staple。
    require_ocsp: bool = false,
    /// 可选 CRL 文件（PEM 或 DER）；设置后校验叶证书是否被吊销。
    crl_file: ?[]const u8 = null,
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
    var leaf_extensions: ?[]const u8 = null;
    var count: usize = 0;
    while (pos < certificate_msg.len) {
        if (count == certs.len or certificate_msg.len - pos < 3) return error.InvalidCertificateMessage;
        const size = readU24(certificate_msg[pos..][0..3]);
        pos += 3;
        if (size == 0 or size > certificate_msg.len - pos) return error.InvalidCertificateMessage;
        const is_leaf = count == 0;
        certs[count] = certificate_msg[pos..][0..size];
        count += 1;
        pos += size;
        if (certificate_msg.len - pos < 2) return error.InvalidCertificateMessage;
        const ext_len = std.mem.readInt(u16, certificate_msg[pos..][0..2], .big);
        pos += 2;
        if (ext_len > certificate_msg.len - pos) return error.InvalidCertificateMessage;
        if (is_leaf) leaf_extensions = certificate_msg[pos..][0..ext_len];
        pos += ext_len;
    }
    if (count == 0) return error.InvalidCertificateMessage;

    if (mldsa_cert.parse(certs[0])) |ml| {
        return verifyMlDsa(io, allocator, ca_file, certs[0..count], leaf_extensions, ml, certificate_verify, tls_context, &transcript_hash, host, policy);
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
    try x509_constraints.validateLeaf(certs[0], .server_auth);
    var index: usize = 0;
    while (index + 1 < count) : (index += 1) {
        try x509_constraints.validateIssuer(certs[index + 1], index);
        try Certificate.verify(
            .{ .buffer = certs[index], .index = 0 },
            .{ .buffer = certs[index + 1], .index = 0 },
            now_sec,
        );
    }
    const last_cert: Certificate = .{ .buffer = certs[count - 1], .index = 0 };
    const last_parsed = try last_cert.parse();
    try bundle.verify(last_parsed, now_sec);
    try x509_constraints.validateBundleIssuer(&bundle, certs[count - 1], last_parsed, count - 1);

    if (certificate_verify.len < 4) return error.InvalidCertificateVerify;
    const scheme = std.mem.readInt(u16, certificate_verify[0..2], .big);
    const sig_len = std.mem.readInt(u16, certificate_verify[2..4], .big);
    if (certificate_verify.len != 4 + sig_len) return error.InvalidCertificateVerify;
    const signature = certificate_verify[4..];
    var key = CertificatePublicKey.init(leaf.pub_key_algo, leaf.pubKey()) catch return error.InvalidPublicKey;
    try key.verify(scheme, signature, &.{ tls_context, &transcript_hash });
}

/// 服务端校验客户端证书（mTLS）：不校验主机名，CertificateVerify 使用 client 上下文。
/// 支持 X.509 EC/RSA/Ed25519 与实验性 ML-DSA-65（ML-DSA 需要 CA 文件以解析锚点）。
pub fn verifyClient(
    io: std.Io,
    allocator: std.mem.Allocator,
    ca_file: ?[]const u8,
    certificate_msg: []const u8,
    certificate_verify: []const u8,
    transcript_hash: []const u8,
    policy: Policy,
) !void {
    if (certificate_msg.len < 4) return error.InvalidCertificateMessage;
    const context_len = certificate_msg[0];
    var pos: usize = 1 + context_len;
    if (pos + 3 > certificate_msg.len) return error.InvalidCertificateMessage;
    const list_len = readU24(certificate_msg[pos..][0..3]);
    pos += 3;
    if (pos + list_len != certificate_msg.len) return error.InvalidCertificateMessage;

    var certs: [16][]const u8 = undefined;
    var leaf_extensions: ?[]const u8 = null;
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
        if (count == 1) leaf_extensions = certificate_msg[pos..][0..ext_len];
        pos += ext_len;
    }
    if (count == 0) return error.ClientCertificateRequired;
    if (mldsa_cert.parse(certs[0])) |ml| {
        return verifyMlDsa(io, allocator, ca_file, certs[0..count], leaf_extensions, ml, certificate_verify, client_tls_context, transcript_hash, null, policy);
    } else |_| {}

    const now = std.Io.Clock.real.now(io);
    const now_sec: i64 = @intCast(@divTrunc(now.nanoseconds, 1_000_000_000));
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(allocator);
    const path = ca_file orelse return error.ClientCaFileMissing;
    try bundle.addCertsFromFilePath(allocator, io, now, std.Io.Dir.cwd(), path);

    const leaf_cert: Certificate = .{ .buffer = certs[0], .index = 0 };
    const leaf = try leaf_cert.parse();
    try enforcePolicy(leaf, policy);
    try x509_constraints.validateLeaf(certs[0], .client_auth);
    var index: usize = 0;
    while (index + 1 < count) : (index += 1) {
        try x509_constraints.validateIssuer(certs[index + 1], index);
        try Certificate.verify(
            .{ .buffer = certs[index], .index = 0 },
            .{ .buffer = certs[index + 1], .index = 0 },
            now_sec,
        );
    }
    const last_cert: Certificate = .{ .buffer = certs[count - 1], .index = 0 };
    const last_parsed = try last_cert.parse();
    try bundle.verify(last_parsed, now_sec);
    try x509_constraints.validateBundleIssuer(&bundle, certs[count - 1], last_parsed, count - 1);

    if (certificate_verify.len < 4) return error.InvalidCertificateVerify;
    const scheme = std.mem.readInt(u16, certificate_verify[0..2], .big);
    const sig_len = std.mem.readInt(u16, certificate_verify[2..4], .big);
    if (certificate_verify.len != 4 + sig_len) return error.InvalidCertificateVerify;
    var key = CertificatePublicKey.init(leaf.pub_key_algo, leaf.pubKey()) catch return error.InvalidPublicKey;
    try key.verify(scheme, certificate_verify[4..], &.{ client_tls_context, transcript_hash });
}

/// 判断 Certificate 消息的叶证书是否为 ML-DSA-65。用于 mTLS 路由：ML-DSA 锚点
/// 不在 X.509 信任库（`Certificate.Bundle`）内，须走基于 CA 文件的校验路径。
pub fn clientLeafIsMlDsa(certificate_msg: []const u8) bool {
    if (certificate_msg.len < 4) return false;
    const context_len = certificate_msg[0];
    var pos: usize = 1 + context_len;
    if (pos + 3 > certificate_msg.len) return false;
    const list_len = readU24(certificate_msg[pos..][0..3]);
    pos += 3;
    if (pos + list_len != certificate_msg.len) return false;
    if (certificate_msg.len - pos < 3) return false;
    const size = readU24(certificate_msg[pos..][0..3]);
    pos += 3;
    if (size == 0 or size > certificate_msg.len - pos) return false;
    if (mldsa_cert.parse(certificate_msg[pos..][0..size])) |_| return true else |_| return false;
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
    certs: []const []const u8,
    leaf_extensions: ?[]const u8,
    parsed: mldsa_cert.Parsed,
    certificate_verify: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    host: ?[]const u8,
    policy: Policy,
) !void {
    if (!policy.allow_mldsa) return error.DisallowedSignatureAlgorithm;
    const now = std.Io.Clock.real.now(io);
    const now_sec: i64 = @intCast(@divTrunc(now.nanoseconds, 1_000_000_000));
    if (host) |h| {
        if (!std.ascii.eqlIgnoreCase(parsed.common_name, h)) return error.CertificateHostMismatch;
    }

    const path = ca_file orelse return error.MldsaRequiresCaFile;
    const pem = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
    defer allocator.free(pem);
    const anchor_ders = try mldsa_cert.decodeAllPem(allocator, "CERTIFICATE", pem);
    defer {
        for (anchor_ders) |der| allocator.free(der);
        allocator.free(anchor_ders);
    }
    if (anchor_ders.len == 0 or anchor_ders.len > 16) return error.InvalidCertificateMessage;

    if (certs.len == 0 or certs.len > 16) return error.InvalidCertificateMessage;
    var parsed_certs: [16]mldsa_cert.Parsed = undefined;
    for (certs, 0..) |der, i| {
        parsed_certs[i] = mldsa_cert.parse(der) catch return error.InvalidCertificate;
        try mldsa_cert.verifyValidity(parsed_certs[i], now_sec);
    }
    var anchors: [16]mldsa_cert.Parsed = undefined;
    for (anchor_ders, 0..) |der, i| {
        anchors[i] = mldsa_cert.parse(der) catch return error.InvalidCertificate;
        try mldsa_cert.verifyValidity(anchors[i], now_sec);
    }

    if (anchor_ders.len == 1 and std.mem.eql(u8, anchor_ders[0], certs[0])) {
        try mldsa_cert.verifySelfSigned(parsed);
    } else {
        try mldsa_cert.verifyChainToAnchor(parsed_certs[0..certs.len], anchors[0..anchor_ders.len]);
    }

    var issuer: ?mldsa_cert.Parsed = null;
    if (certs.len >= 2) {
        issuer = parsed_certs[1];
    } else {
        for (anchors[0..anchor_ders.len]) |anchor| {
            mldsa_cert.verifyIssuedBy(parsed, anchor) catch continue;
            issuer = anchor;
            break;
        }
    }
    if (try findOcspStaple(leaf_extensions)) |response| {
        if (issuer) |issuer_cert| {
            try mldsa_cert.verifyOcspResponse(parsed, issuer_cert, response, now_sec);
        } else if (policy.require_ocsp) {
            return error.OcspStapleMissing;
        }
    } else if (policy.require_ocsp) {
        return error.OcspStapleMissing;
    }

    if (policy.crl_file) |crl_path| {
        const issuer_cert = issuer orelse return error.CrlIssuerNotFound;
        const crl_pem = try std.Io.Dir.cwd().readFileAlloc(io, crl_path, allocator, .limited(16 * 1024 * 1024));
        defer allocator.free(crl_pem);
        const crl_der = if (std.mem.indexOf(u8, crl_pem, "-----BEGIN X509 CRL-----") != null)
            try mldsa_cert.decodePem(allocator, "X509 CRL", crl_pem)
        else
            try allocator.dupe(u8, crl_pem);
        defer allocator.free(crl_der);
        try mldsa_cert.verifyCrl(parsed, issuer_cert, crl_der, now_sec);
    }

    if (certificate_verify.len < 4) return error.InvalidCertificateVerify;
    const scheme = std.mem.readInt(u16, certificate_verify[0..2], .big);
    const sig_len = std.mem.readInt(u16, certificate_verify[2..4], .big);
    if (scheme != 0x0905 or certificate_verify.len != 4 + sig_len) return error.InvalidCertificateVerify;
    if (transcript_hash.len > 48) return error.InvalidCertificateVerify;

    var message: [tls_context.len + 48]u8 = undefined;
    @memcpy(message[0..context.len], context);
    @memcpy(message[context.len..][0..transcript_hash.len], transcript_hash);
    const message_len = context.len + transcript_hash.len;
    const public_key = try MLDSA65.PublicKey.fromBytes(parsed.public_key[0..MLDSA65.PublicKey.encoded_length].*);
    const signature = try MLDSA65.Signature.fromBytes(certificate_verify[4..][0..MLDSA65.Signature.encoded_length].*);
    try signature.verify(message[0..message_len], public_key);
}

fn findOcspStaple(extensions: ?[]const u8) !?[]const u8 {
    const bytes = extensions orelse return null;
    var pos: usize = 0;
    while (pos + 4 <= bytes.len) {
        const ext_type = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, bytes[pos + 2 ..][0..2], .big);
        pos += 4;
        if (ext_len > bytes.len - pos) return error.InvalidCertificateMessage;
        if (ext_type == 0x0005) {
            const value = bytes[pos..][0..ext_len];
            if (value.len < 4 or value[0] != 1) return error.InvalidOcspResponse;
            const response_len = readU24(value[1..4]);
            if (response_len == 0 or response_len > value.len - 4) return error.InvalidOcspResponse;
            return value[4..][0..response_len];
        }
        pos += ext_len;
    }
    return null;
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

fn appendCertEntry(buf: []u8, start: usize, der: []const u8) usize {
    var pos = start;
    buf[pos] = @intCast((der.len >> 16) & 0xff);
    buf[pos + 1] = @intCast((der.len >> 8) & 0xff);
    buf[pos + 2] = @intCast(der.len & 0xff);
    pos += 3;
    @memcpy(buf[pos..][0..der.len], der);
    pos += der.len;
    buf[pos] = 0;
    buf[pos + 1] = 0;
    return pos + 2;
}

test "client_peer_verify: accepts an ML-DSA leaf signed by a trusted CA" {
    const allocator = std.testing.allocator;
    const chain = try mldsa_cert.generateChain(
        allocator,
        [_]u8{0x71} ** 32,
        [_]u8{0x72} ** 32,
        "localhost-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(chain.leaf_cert_der);
    defer allocator.free(chain.ca_cert_der);

    const ca_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.ca_cert_der);
    defer allocator.free(ca_pem);
    const ca_path: [*:0]const u8 = "/tmp/zlquic-mldsa-chain-ca.pem";
    defer _ = std.os.linux.unlink(ca_path);
    const rc = std.os.linux.open(ca_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    {
        const fd: i32 = @intCast(rc);
        defer _ = std.os.linux.close(fd);
        _ = std.os.linux.write(fd, ca_pem.ptr, ca_pem.len);
    }

    const list_len = 3 + chain.leaf_cert_der.len + 2 + 3 + chain.ca_cert_der.len + 2;
    const message = try allocator.alloc(u8, 1 + 3 + list_len);
    defer allocator.free(message);
    message[0] = 0;
    message[1] = @intCast((list_len >> 16) & 0xff);
    message[2] = @intCast((list_len >> 8) & 0xff);
    message[3] = @intCast(list_len & 0xff);
    var pos = appendCertEntry(message, 4, chain.leaf_cert_der);
    pos = appendCertEntry(message, pos, chain.ca_cert_der);
    try std.testing.expectEqual(message.len, pos);

    var transcript: [32]u8 = undefined;
    for (&transcript, 0..) |*byte, i| byte.* = @intCast(i);
    const kp = try MLDSA65.KeyPair.generateDeterministic(chain.leaf_key_seed);
    var signed: [tls_context.len + 32]u8 = undefined;
    @memcpy(signed[0..tls_context.len], tls_context);
    @memcpy(signed[tls_context.len..], &transcript);
    const signature = try kp.sign(&signed, null);
    const signature_bytes = signature.toBytes();
    var certificate_verify: [4 + MLDSA65.Signature.encoded_length]u8 = undefined;
    std.mem.writeInt(u16, certificate_verify[0..2], 0x0905, .big);
    std.mem.writeInt(u16, certificate_verify[2..4], @intCast(signature_bytes.len), .big);
    @memcpy(certificate_verify[4..][0..signature_bytes.len], &signature_bytes);

    try verify(
        std.testing.io,
        allocator,
        std.mem.span(ca_path),
        message,
        &certificate_verify,
        "localhost",
        transcript,
        .{ .allow_mldsa = true },
    );
}

test "client_peer_verify: ML-DSA client certificate verifies against CA file" {
    const allocator = std.testing.allocator;
    const chain = try mldsa_cert.generateChain(
        allocator,
        [_]u8{0x81} ** 32,
        [_]u8{0x82} ** 32,
        "client-ca",
        "client.example",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(chain.leaf_cert_der);
    defer allocator.free(chain.ca_cert_der);

    const ca_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.ca_cert_der);
    defer allocator.free(ca_pem);
    const ca_path: [*:0]const u8 = "/tmp/zlquic-mldsa-client-ca.pem";
    defer _ = std.os.linux.unlink(ca_path);
    const rc = std.os.linux.open(ca_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    {
        const fd: i32 = @intCast(rc);
        defer _ = std.os.linux.close(fd);
        _ = std.os.linux.write(fd, ca_pem.ptr, ca_pem.len);
    }

    const list_len = 3 + chain.leaf_cert_der.len + 2 + 3 + chain.ca_cert_der.len + 2;
    const message = try allocator.alloc(u8, 1 + 3 + list_len);
    defer allocator.free(message);
    message[0] = 0;
    message[1] = @intCast((list_len >> 16) & 0xff);
    message[2] = @intCast((list_len >> 8) & 0xff);
    message[3] = @intCast(list_len & 0xff);
    var pos = appendCertEntry(message, 4, chain.leaf_cert_der);
    pos = appendCertEntry(message, pos, chain.ca_cert_der);
    try std.testing.expectEqual(message.len, pos);
    try std.testing.expect(clientLeafIsMlDsa(message));

    var transcript: [32]u8 = undefined;
    for (&transcript, 0..) |*byte, i| byte.* = @intCast(i);
    const kp = try MLDSA65.KeyPair.generateDeterministic(chain.leaf_key_seed);
    var signed: [client_tls_context.len + 32]u8 = undefined;
    @memcpy(signed[0..client_tls_context.len], client_tls_context);
    @memcpy(signed[client_tls_context.len..], &transcript);
    const signature = try kp.sign(&signed, null);
    const signature_bytes = signature.toBytes();
    var certificate_verify: [4 + MLDSA65.Signature.encoded_length]u8 = undefined;
    std.mem.writeInt(u16, certificate_verify[0..2], 0x0905, .big);
    std.mem.writeInt(u16, certificate_verify[2..4], @intCast(signature_bytes.len), .big);
    @memcpy(certificate_verify[4..][0..signature_bytes.len], &signature_bytes);

    try verifyClient(
        std.testing.io,
        allocator,
        std.mem.span(ca_path),
        message,
        &certificate_verify,
        &transcript,
        .{ .allow_mldsa = true },
    );

    try std.testing.expectError(
        error.DisallowedSignatureAlgorithm,
        verifyClient(
            std.testing.io,
            allocator,
            std.mem.span(ca_path),
            message,
            &certificate_verify,
            &transcript,
            .{},
        ),
    );
}

test "client_peer_verify: accepts leaf + intermediate with root CA file" {
    const allocator = std.testing.allocator;
    const hierarchy = try mldsa_cert.generateHierarchy(
        allocator,
        [_]u8{0x73} ** 32,
        [_]u8{0x74} ** 32,
        [_]u8{0x75} ** 32,
        "root-ca",
        "intermediate-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(hierarchy.leaf_cert_der);
    defer allocator.free(hierarchy.intermediate_cert_der);
    defer allocator.free(hierarchy.root_cert_der);

    const root_pem = try mldsa_cert.encodePem(allocator, "CERTIFICATE", hierarchy.root_cert_der);
    defer allocator.free(root_pem);
    const root_path: [*:0]const u8 = "/tmp/zlquic-mldsa-hierarchy-root.pem";
    defer _ = std.os.linux.unlink(root_path);
    const rc = std.os.linux.open(root_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    {
        const fd: i32 = @intCast(rc);
        defer _ = std.os.linux.close(fd);
        _ = std.os.linux.write(fd, root_pem.ptr, root_pem.len);
    }

    const list_len = 3 + hierarchy.leaf_cert_der.len + 2 + 3 + hierarchy.intermediate_cert_der.len + 2;
    const message = try allocator.alloc(u8, 1 + 3 + list_len);
    defer allocator.free(message);
    message[0] = 0;
    message[1] = @intCast((list_len >> 16) & 0xff);
    message[2] = @intCast((list_len >> 8) & 0xff);
    message[3] = @intCast(list_len & 0xff);
    var pos = appendCertEntry(message, 4, hierarchy.leaf_cert_der);
    pos = appendCertEntry(message, pos, hierarchy.intermediate_cert_der);
    try std.testing.expectEqual(message.len, pos);

    var transcript: [32]u8 = undefined;
    for (&transcript, 0..) |*byte, i| byte.* = @intCast(i);
    const kp = try MLDSA65.KeyPair.generateDeterministic(hierarchy.leaf_key_seed);
    var signed: [tls_context.len + 32]u8 = undefined;
    @memcpy(signed[0..tls_context.len], tls_context);
    @memcpy(signed[tls_context.len..], &transcript);
    const signature = try kp.sign(&signed, null);
    const signature_bytes = signature.toBytes();
    var certificate_verify: [4 + MLDSA65.Signature.encoded_length]u8 = undefined;
    std.mem.writeInt(u16, certificate_verify[0..2], 0x0905, .big);
    std.mem.writeInt(u16, certificate_verify[2..4], @intCast(signature_bytes.len), .big);
    @memcpy(certificate_verify[4..][0..signature_bytes.len], &signature_bytes);

    try verify(
        std.testing.io,
        allocator,
        std.mem.span(root_path),
        message,
        &certificate_verify,
        "localhost",
        transcript,
        .{ .allow_mldsa = true },
    );
}

test "client_peer_verify: empty client certificate is rejected" {
    const io = std.Io.Threaded.global_single_threaded.io();
    const empty = [_]u8{ 0, 0, 0, 0 };
    try std.testing.expectError(
        error.ClientCertificateRequired,
        verifyClient(io, std.testing.allocator, null, &empty, &.{}, &([_]u8{0} ** 32), .{}),
    );
}

/// 预加载信任库：启动期解析一次 CA，握手中只做内存校验（避免每握手文件 IO）。
pub const TrustStore = struct {
    bundle: Certificate.Bundle,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *TrustStore) void {
        self.bundle.deinit(self.allocator);
    }
};

pub fn loadTrust(io: std.Io, allocator: std.mem.Allocator, ca_file: ?[]const u8) !TrustStore {
    var bundle: Certificate.Bundle = .empty;
    errdefer bundle.deinit(allocator);
    const now = std.Io.Clock.real.now(io);
    if (ca_file) |path| {
        try bundle.addCertsFromFilePath(allocator, io, now, std.Io.Dir.cwd(), path);
    } else {
        try bundle.rescan(allocator, io, now);
    }
    return .{ .bundle = bundle, .allocator = allocator };
}

/// 使用预加载信任库校验服务端证书链与 CertificateVerify（不支持 ML-DSA）。
pub fn verifyTrusted(
    trust: *const TrustStore,
    certificate_msg: []const u8,
    certificate_verify: []const u8,
    host: []const u8,
    transcript_hash: [32]u8,
    now_sec: i64,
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
    if (mldsa_cert.parse(certs[0])) |_| return error.UnsupportedCertificateAlgorithm else |_| {}

    const leaf_cert: Certificate = .{ .buffer = certs[0], .index = 0 };
    const leaf = try leaf_cert.parse();
    try leaf.verifyHostName(host);
    try enforcePolicy(leaf, policy);
    try x509_constraints.validateLeaf(certs[0], .server_auth);
    var index: usize = 0;
    while (index + 1 < count) : (index += 1) {
        try x509_constraints.validateIssuer(certs[index + 1], index);
        try Certificate.verify(
            .{ .buffer = certs[index], .index = 0 },
            .{ .buffer = certs[index + 1], .index = 0 },
            now_sec,
        );
    }
    const last_cert: Certificate = .{ .buffer = certs[count - 1], .index = 0 };
    const last_parsed = try last_cert.parse();
    try trust.bundle.verify(last_parsed, now_sec);
    try x509_constraints.validateBundleIssuer(&trust.bundle, certs[count - 1], last_parsed, count - 1);

    if (certificate_verify.len < 4) return error.InvalidCertificateVerify;
    const scheme = std.mem.readInt(u16, certificate_verify[0..2], .big);
    const sig_len = std.mem.readInt(u16, certificate_verify[2..4], .big);
    if (certificate_verify.len != 4 + sig_len) return error.InvalidCertificateVerify;
    var key = CertificatePublicKey.init(leaf.pub_key_algo, leaf.pubKey()) catch return error.InvalidPublicKey;
    try key.verify(scheme, certificate_verify[4..], &.{ tls_context, &transcript_hash });
}

/// 使用预加载信任库校验客户端证书（mTLS）；不支持 ML-DSA 客户端证书。
pub fn verifyClientTrusted(
    trust: *const TrustStore,
    certificate_msg: []const u8,
    certificate_verify: []const u8,
    transcript_hash: []const u8,
    now_sec: i64,
    policy: Policy,
) !void {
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
    if (count == 0) return error.ClientCertificateRequired;
    if (mldsa_cert.parse(certs[0])) |_| return error.UnsupportedClientCertificateAlgorithm else |_| {}

    const leaf_cert: Certificate = .{ .buffer = certs[0], .index = 0 };
    const leaf = try leaf_cert.parse();
    try enforcePolicy(leaf, policy);
    try x509_constraints.validateLeaf(certs[0], .client_auth);
    var index: usize = 0;
    while (index + 1 < count) : (index += 1) {
        try x509_constraints.validateIssuer(certs[index + 1], index);
        try Certificate.verify(
            .{ .buffer = certs[index], .index = 0 },
            .{ .buffer = certs[index + 1], .index = 0 },
            now_sec,
        );
    }
    const last_cert: Certificate = .{ .buffer = certs[count - 1], .index = 0 };
    const last_parsed = try last_cert.parse();
    try trust.bundle.verify(last_parsed, now_sec);
    try x509_constraints.validateBundleIssuer(&trust.bundle, certs[count - 1], last_parsed, count - 1);

    if (certificate_verify.len < 4) return error.InvalidCertificateVerify;
    const scheme = std.mem.readInt(u16, certificate_verify[0..2], .big);
    const sig_len = std.mem.readInt(u16, certificate_verify[2..4], .big);
    if (certificate_verify.len != 4 + sig_len) return error.InvalidCertificateVerify;
    var key = CertificatePublicKey.init(leaf.pub_key_algo, leaf.pubKey()) catch return error.InvalidPublicKey;
    try key.verify(scheme, certificate_verify[4..], &.{ client_tls_context, transcript_hash });
}
