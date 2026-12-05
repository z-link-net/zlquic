const std = @import("std");
const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;

const oid_ml_dsa_65 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
const oid_cn = [_]u8{ 0x55, 0x04, 0x03 };
const oid_san = [_]u8{ 0x55, 0x1D, 0x11 };
const oid_basic_constraints = [_]u8{ 0x55, 0x1D, 0x13 };

pub const Generated = struct {
    cert_der: []u8,
    key_seed: [32]u8,
    public_key: [MLDSA65.PublicKey.encoded_length]u8,
};

pub const Parsed = struct {
    tbs: []const u8,
    public_key: []const u8,
    signature: []const u8,
    common_name: []const u8,
};

const Buf = std.ArrayListUnmanaged(u8);
const empty = Buf{ .items = &.{}, .capacity = 0 };

fn appendLength(list: *Buf, allocator: std.mem.Allocator, len: usize) !void {
    if (len < 128) {
        try list.append(allocator, @intCast(len));
        return;
    }
    var bytes: [8]u8 = undefined;
    var count: usize = 0;
    var value = len;
    while (value > 0) : (value >>= 8) {
        bytes[count] = @intCast(value & 0xff);
        count += 1;
    }
    try list.append(allocator, @intCast(0x80 | count));
    var i = count;
    while (i > 0) {
        i -= 1;
        try list.append(allocator, bytes[i]);
    }
}

fn appendTlv(list: *Buf, allocator: std.mem.Allocator, tag: u8, content: []const u8) !void {
    try list.append(allocator, tag);
    try appendLength(list, allocator, content.len);
    try list.appendSlice(allocator, content);
}

fn tlv(allocator: std.mem.Allocator, tag: u8, content: []const u8) ![]u8 {
    var list = empty;
    errdefer list.deinit(allocator);
    try appendTlv(&list, allocator, tag, content);
    return list.toOwnedSlice(allocator);
}

fn seq(allocator: std.mem.Allocator, parts: []const []const u8) ![]u8 {
    var inner = empty;
    defer inner.deinit(allocator);
    for (parts) |part| try inner.appendSlice(allocator, part);
    return tlv(allocator, 0x30, inner.items);
}

fn name(allocator: std.mem.Allocator, common_name: []const u8) ![]u8 {
    const cn_oid = try tlv(allocator, 0x06, &oid_cn);
    defer allocator.free(cn_oid);
    const cn_value = try tlv(allocator, 0x0c, common_name);
    defer allocator.free(cn_value);
    const atv = try seq(allocator, &.{ cn_oid, cn_value });
    defer allocator.free(atv);
    const rdn = try tlv(allocator, 0x31, atv);
    defer allocator.free(rdn);
    return seq(allocator, &.{rdn});
}

fn algorithm(allocator: std.mem.Allocator) ![]u8 {
    const oid = try tlv(allocator, 0x06, &oid_ml_dsa_65);
    defer allocator.free(oid);
    return seq(allocator, &.{oid});
}

fn validity(allocator: std.mem.Allocator, not_before: []const u8, not_after: []const u8) ![]u8 {
    if (not_before.len != 13 or not_after.len != 13) return error.InvalidTime;
    const before = try tlv(allocator, 0x17, not_before);
    defer allocator.free(before);
    const after = try tlv(allocator, 0x17, not_after);
    defer allocator.free(after);
    return seq(allocator, &.{ before, after });
}

fn spki(allocator: std.mem.Allocator, public_key: []const u8) ![]u8 {
    const alg = try algorithm(allocator);
    defer allocator.free(alg);
    var bit_content: [1 + MLDSA65.PublicKey.encoded_length]u8 = undefined;
    bit_content[0] = 0;
    if (public_key.len != MLDSA65.PublicKey.encoded_length) return error.InvalidPublicKey;
    @memcpy(bit_content[1..], public_key);
    const bit = try tlv(allocator, 0x03, &bit_content);
    defer allocator.free(bit);
    return seq(allocator, &.{ alg, bit });
}

fn extensions(allocator: std.mem.Allocator, common_name: []const u8) ![]u8 {
    const san_oid = try tlv(allocator, 0x06, &oid_san);
    defer allocator.free(san_oid);
    const dns = try tlv(allocator, 0x82, common_name);
    defer allocator.free(dns);
    const general_names = try seq(allocator, &.{dns});
    defer allocator.free(general_names);
    const san_value = try tlv(allocator, 0x04, general_names);
    defer allocator.free(san_value);
    const san = try seq(allocator, &.{ san_oid, san_value });
    defer allocator.free(san);

    const bc_oid = try tlv(allocator, 0x06, &oid_basic_constraints);
    defer allocator.free(bc_oid);
    const bc_value = try tlv(allocator, 0x04, &[_]u8{ 0x30, 0x03, 0x01, 0x01, 0xff });
    defer allocator.free(bc_value);
    const bc = try seq(allocator, &.{ bc_oid, bc_value });
    defer allocator.free(bc);

    const list = try seq(allocator, &.{ san, bc });
    defer allocator.free(list);
    return tlv(allocator, 0xa3, list);
}

pub fn generate(
    allocator: std.mem.Allocator,
    seed: [32]u8,
    common_name: []const u8,
    not_before: []const u8,
    not_after: []const u8,
) !Generated {
    if (common_name.len == 0 or common_name.len > 255) return error.InvalidCommonName;
    const kp = try MLDSA65.KeyPair.generateDeterministic(seed);
    const public_key = kp.public_key.toBytes();

    const version = try tlv(allocator, 0xa0, &[_]u8{ 0x02, 0x01, 0x02 });
    defer allocator.free(version);
    const serial = try tlv(allocator, 0x02, &[_]u8{0x01});
    defer allocator.free(serial);
    const alg = try algorithm(allocator);
    defer allocator.free(alg);
    const issuer = try name(allocator, common_name);
    defer allocator.free(issuer);
    const valid = try validity(allocator, not_before, not_after);
    defer allocator.free(valid);
    const subject = try name(allocator, common_name);
    defer allocator.free(subject);
    const public_info = try spki(allocator, &public_key);
    defer allocator.free(public_info);
    const exts = try extensions(allocator, common_name);
    defer allocator.free(exts);

    const tbs = try seq(allocator, &.{ version, serial, alg, issuer, valid, subject, public_info, exts });
    defer allocator.free(tbs);

    const signature = try kp.sign(tbs, null);
    const signature_bytes = signature.toBytes();
    var sig_content: [1 + MLDSA65.Signature.encoded_length]u8 = undefined;
    sig_content[0] = 0;
    @memcpy(sig_content[1..], &signature_bytes);
    const sig_bit = try tlv(allocator, 0x03, &sig_content);
    defer allocator.free(sig_bit);
    const certificate = try seq(allocator, &.{ tbs, alg, sig_bit });
    return .{ .cert_der = certificate, .key_seed = seed, .public_key = public_key };
}

const Tlv = struct {
    tag: u8,
    raw: []const u8,
    content: []const u8,
};

fn readTlv(data: []const u8) !struct { tlv: Tlv, rest: []const u8 } {
    if (data.len < 2) return error.InvalidDer;
    const tag = data[0];
    var pos: usize = 1;
    var len: usize = data[pos];
    pos += 1;
    if (len & 0x80 != 0) {
        const count = len & 0x7f;
        if (count == 0 or count > 4 or data.len < pos + count) return error.InvalidDer;
        len = 0;
        var i: usize = 0;
        while (i < count) : (i += 1) {
            len = (len << 8) | data[pos + i];
        }
        pos += count;
    }
    if (data.len < pos + len) return error.InvalidDer;
    return .{
        .tlv = .{ .tag = tag, .raw = data[0 .. pos + len], .content = data[pos .. pos + len] },
        .rest = data[pos + len ..],
    };
}

pub fn parse(cert_der: []const u8) !Parsed {
    const outer = try readTlv(cert_der);
    if (outer.tlv.tag != 0x30) return error.InvalidCertificate;
    const tbs = try readTlv(outer.tlv.content);
    if (tbs.tlv.tag != 0x30) return error.InvalidCertificate;
    const sig_alg = try readTlv(tbs.rest);
    if (sig_alg.tlv.tag != 0x30) return error.InvalidCertificate;
    const sig_bits = try readTlv(sig_alg.rest);
    if (sig_bits.tlv.tag != 0x03 or sig_bits.tlv.content.len < 1) return error.InvalidCertificate;

    var fields = tbs.tlv.content;
    const first = try readTlv(fields);
    if (first.tlv.tag == 0xa0) fields = first.rest;
    _ = try readTlv(fields);
    fields = (try readTlv(fields)).rest; // serial
    fields = (try readTlv(fields)).rest; // signature algorithm
    fields = (try readTlv(fields)).rest; // issuer
    fields = (try readTlv(fields)).rest; // validity
    const subject = try readTlv(fields);
    if (subject.tlv.tag != 0x30) return error.InvalidCertificate;
    fields = subject.rest;
    const spki_tlv = try readTlv(fields);
    if (spki_tlv.tlv.tag != 0x30) return error.InvalidCertificate;

    const spki_inner = try readTlv(spki_tlv.tlv.content);
    if (spki_inner.tlv.tag != 0x30) return error.InvalidCertificate;
    const key_bits = try readTlv(spki_inner.rest);
    if (key_bits.tlv.tag != 0x03 or key_bits.tlv.content.len < 1) return error.InvalidCertificate;
    const public_key = key_bits.tlv.content[1..];
    if (public_key.len != MLDSA65.PublicKey.encoded_length) return error.InvalidCertificate;

    var name_fields = subject.tlv.content;
    var common_name: []const u8 = "";
    while (name_fields.len > 0) {
        const rdn = try readTlv(name_fields);
        name_fields = rdn.rest;
        if (rdn.tlv.tag != 0x31) return error.InvalidCertificate;
        var atvs = rdn.tlv.content;
        while (atvs.len > 0) {
            const atv = try readTlv(atvs);
            atvs = atv.rest;
            if (atv.tlv.tag != 0x30) continue;
            const oid = try readTlv(atv.tlv.content);
            if (oid.tlv.tag != 0x06) continue;
            const value = try readTlv(oid.rest);
            if (std.mem.eql(u8, oid.tlv.content, &oid_cn)) {
                if (value.tlv.tag != 0x0c and value.tlv.tag != 0x13 and value.tlv.tag != 0x16)
                    return error.InvalidCertificate;
                common_name = value.tlv.content;
            }
        }
    }
    if (common_name.len == 0) return error.InvalidCertificate;

    return .{
        .tbs = tbs.tlv.raw,
        .public_key = public_key,
        .signature = sig_bits.tlv.content[1..],
        .common_name = common_name,
    };
}

pub fn verifySelfSigned(parsed: Parsed) !void {
    if (parsed.signature.len != MLDSA65.Signature.encoded_length) return error.InvalidSignature;
    const public_key = try MLDSA65.PublicKey.fromBytes(parsed.public_key[0..MLDSA65.PublicKey.encoded_length].*);
    const signature = try MLDSA65.Signature.fromBytes(parsed.signature[0..MLDSA65.Signature.encoded_length].*);
    try signature.verify(parsed.tbs, public_key);
}

pub fn encodePem(allocator: std.mem.Allocator, label: []const u8, der: []const u8) ![]u8 {
    const encoder = std.base64.standard.Encoder;
    const encoded_len = encoder.calcSize(der.len);
    const wrapped_len = encoded_len + 2 * (encoded_len / 64 + 1) + label.len * 2 + 64;
    var out = try allocator.alloc(u8, wrapped_len);
    const header = try std.fmt.bufPrint(out, "-----BEGIN {s}-----\n", .{label});
    var pos = header.len;
    const b64 = try allocator.alloc(u8, encoded_len);
    defer allocator.free(b64);
    _ = encoder.encode(b64, der);
    var i: usize = 0;
    while (i < b64.len) {
        const end = @min(i + 64, b64.len);
        @memcpy(out[pos..][0 .. end - i], b64[i..end]);
        pos += end - i;
        out[pos] = '\n';
        pos += 1;
        i = end;
    }
    const footer = try std.fmt.bufPrint(out[pos..], "-----END {s}-----\n", .{label});
    pos += footer.len;
    return allocator.realloc(out, pos);
}

pub fn decodePem(allocator: std.mem.Allocator, label: []const u8, pem: []const u8) ![]u8 {
    var begin_buf: [96]u8 = undefined;
    var end_buf: [96]u8 = undefined;
    const begin = try std.fmt.bufPrint(&begin_buf, "-----BEGIN {s}-----", .{label});
    const end = try std.fmt.bufPrint(&end_buf, "-----END {s}-----", .{label});
    const start = std.mem.indexOf(u8, pem, begin) orelse return error.MarkerNotFound;
    const body_start = start + begin.len;
    const stop = std.mem.indexOf(u8, pem[body_start..], end) orelse return error.MarkerNotFound;
    const raw = pem[body_start .. body_start + stop];
    var clean = try allocator.alloc(u8, raw.len);
    defer allocator.free(clean);
    var len: usize = 0;
    for (raw) |ch| {
        if (ch != '\r' and ch != '\n' and ch != ' ' and ch != '\t') {
            clean[len] = ch;
            len += 1;
        }
    }
    const decoder = std.base64.standard.Decoder;
    const size = try decoder.calcSizeForSlice(clean[0..len]);
    const out = try allocator.alloc(u8, size);
    try decoder.decode(out, clean[0..len]);
    return out;
}

test "mldsa_cert: generates and verifies a self-signed ML-DSA-65 certificate" {
    const allocator = std.testing.allocator;
    const seed = [_]u8{0x42} ** 32;
    const generated = try generate(allocator, seed, "localhost", "260101000000Z", "300101000000Z");
    defer allocator.free(generated.cert_der);
    const parsed = try parse(generated.cert_der);
    try verifySelfSigned(parsed);
    try std.testing.expectEqualStrings("localhost", parsed.common_name);
    try std.testing.expectEqualSlices(u8, &generated.public_key, parsed.public_key);

    var tampered = try allocator.dupe(u8, generated.cert_der);
    defer allocator.free(tampered);
    tampered[tampered.len / 2] ^= 0x01;
    const parsed_bad = parse(tampered) catch return;
    try std.testing.expectError(error.SignatureVerificationFailed, verifySelfSigned(parsed_bad));
}

test "mldsa_cert: PEM round-trip" {
    const allocator = std.testing.allocator;
    const seed = [_]u8{0x24} ** 32;
    const generated = try generate(allocator, seed, "localhost", "260101000000Z", "300101000000Z");
    defer allocator.free(generated.cert_der);
    const cert_pem = try encodePem(allocator, "CERTIFICATE", generated.cert_der);
    defer allocator.free(cert_pem);
    const key_pem = try encodePem(allocator, "ML-DSA PRIVATE KEY", &generated.key_seed);
    defer allocator.free(key_pem);
    const cert_der = try decodePem(allocator, "CERTIFICATE", cert_pem);
    defer allocator.free(cert_der);
    const key = try decodePem(allocator, "ML-DSA PRIVATE KEY", key_pem);
    defer allocator.free(key);
    try std.testing.expectEqualSlices(u8, generated.cert_der, cert_der);
    try std.testing.expectEqualSlices(u8, &generated.key_seed, key);
}
