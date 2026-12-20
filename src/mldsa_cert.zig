//! ML-DSA-65 证书编解码与校验。
const std = @import("std");
const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;

const oid_ml_dsa_65 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
const oid_cn = [_]u8{ 0x55, 0x04, 0x03 };
const oid_san = [_]u8{ 0x55, 0x1D, 0x11 };
const oid_basic_constraints = [_]u8{ 0x55, 0x1D, 0x13 };
const oid_key_usage = [_]u8{ 0x55, 0x1D, 0x0F };
const oid_ext_key_usage = [_]u8{ 0x55, 0x1D, 0x25 };
const oid_eku_ocsp_signing = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09 };
const oid_sha256 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
const oid_ocsp_basic = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };

/// 实验性 ML-DSA-65 自签证书或自签 CA 签发链；不支持真实 CA 与 OCSP。
pub const Generated = struct {
    cert_der: []u8,
    key_seed: [32]u8,
    public_key: [MLDSA65.PublicKey.encoded_length]u8,
};

/// 解析自签或 CA 签发的 ML-DSA-65 证书；真实 CA 与 OCSP 未支持。
pub const Parsed = struct {
    tbs: []const u8,
    public_key: []const u8,
    signature: []const u8,
    common_name: []const u8,
    serial: []const u8,
    issuer: []const u8,
    subject: []const u8,
    is_ca: bool,
    not_before: []const u8,
    not_after: []const u8,
    extensions_raw: ?[]const u8 = null,
};

/// 实验性 ML-DSA-65 叶证书 + 自签 CA 证书。
pub const GeneratedChain = struct {
    leaf_cert_der: []u8,
    ca_cert_der: []u8,
    leaf_key_seed: [32]u8,
    ca_key_seed: [32]u8,
    leaf_public_key: [MLDSA65.PublicKey.encoded_length]u8,
};

/// 实验性 ML-DSA-65 叶证书 + 中间 CA + 根 CA 三级链。
pub const GeneratedHierarchy = struct {
    leaf_cert_der: []u8,
    intermediate_cert_der: []u8,
    root_cert_der: []u8,
    leaf_key_seed: [32]u8,
    intermediate_key_seed: [32]u8,
    root_key_seed: [32]u8,
    leaf_public_key: [MLDSA65.PublicKey.encoded_length]u8,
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

fn sha256Algorithm(allocator: std.mem.Allocator) ![]u8 {
    const oid = try tlv(allocator, 0x06, &oid_sha256);
    defer allocator.free(oid);
    const null_params = try tlv(allocator, 0x05, &.{});
    defer allocator.free(null_params);
    return seq(allocator, &.{ oid, null_params });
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

fn extensions(allocator: std.mem.Allocator, common_name: []const u8, is_ca: bool, ocsp_responder: bool) ![]u8 {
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
    const bc_content: []const u8 = if (is_ca) &[_]u8{ 0x30, 0x03, 0x01, 0x01, 0xff } else &[_]u8{ 0x30, 0x00 };
    const bc_value = try tlv(allocator, 0x04, bc_content);
    defer allocator.free(bc_value);
    const bc = try seq(allocator, &.{ bc_oid, bc_value });
    defer allocator.free(bc);

    const list = if (ocsp_responder) blk: {
        const eku_oid = try tlv(allocator, 0x06, &oid_ext_key_usage);
        defer allocator.free(eku_oid);
        const ocsp_oid = try tlv(allocator, 0x06, &oid_eku_ocsp_signing);
        defer allocator.free(ocsp_oid);
        const eku_list = try seq(allocator, &.{ocsp_oid});
        defer allocator.free(eku_list);
        const eku_value = try tlv(allocator, 0x04, eku_list);
        defer allocator.free(eku_value);
        const eku = try seq(allocator, &.{ eku_oid, eku_value });
        defer allocator.free(eku);

        const ku_oid = try tlv(allocator, 0x06, &oid_key_usage);
        defer allocator.free(ku_oid);
        const ku_bits = try tlv(allocator, 0x03, &[_]u8{ 0x07, 0x80 });
        defer allocator.free(ku_bits);
        const ku_value = try tlv(allocator, 0x04, ku_bits);
        defer allocator.free(ku_value);
        const ku = try seq(allocator, &.{ ku_oid, ku_value });
        defer allocator.free(ku);

        break :blk try seq(allocator, &.{ san, bc, ku, eku });
    } else try seq(allocator, &.{ san, bc });
    defer allocator.free(list);
    return tlv(allocator, 0xa3, list);
}

fn buildCertificate(
    allocator: std.mem.Allocator,
    subject_common_name: []const u8,
    issuer_common_name: []const u8,
    subject_public_key: []const u8,
    signer: *const MLDSA65.KeyPair,
    not_before: []const u8,
    not_after: []const u8,
    is_ca: bool,
    ocsp_responder: bool,
) ![]u8 {
    const version = try tlv(allocator, 0xa0, &[_]u8{ 0x02, 0x01, 0x02 });
    defer allocator.free(version);
    const serial = try tlv(allocator, 0x02, &[_]u8{0x01});
    defer allocator.free(serial);
    const alg = try algorithm(allocator);
    defer allocator.free(alg);
    const issuer = try name(allocator, issuer_common_name);
    defer allocator.free(issuer);
    const valid = try validity(allocator, not_before, not_after);
    defer allocator.free(valid);
    const subject = try name(allocator, subject_common_name);
    defer allocator.free(subject);
    const public_info = try spki(allocator, subject_public_key);
    defer allocator.free(public_info);
    const exts = try extensions(allocator, subject_common_name, is_ca, ocsp_responder);
    defer allocator.free(exts);

    const tbs = try seq(allocator, &.{ version, serial, alg, issuer, valid, subject, public_info, exts });
    defer allocator.free(tbs);

    const signature = try signer.sign(tbs, null);
    const signature_bytes = signature.toBytes();
    var sig_content: [1 + MLDSA65.Signature.encoded_length]u8 = undefined;
    sig_content[0] = 0;
    @memcpy(sig_content[1..], &signature_bytes);
    const sig_bit = try tlv(allocator, 0x03, &sig_content);
    defer allocator.free(sig_bit);
    return seq(allocator, &.{ tbs, alg, sig_bit });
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
    const certificate = try buildCertificate(
        allocator,
        common_name,
        common_name,
        &public_key,
        &kp,
        not_before,
        not_after,
        true,
        false,
    );
    return .{ .cert_der = certificate, .key_seed = seed, .public_key = public_key };
}

pub fn generateChain(
    allocator: std.mem.Allocator,
    ca_seed: [32]u8,
    leaf_seed: [32]u8,
    ca_common_name: []const u8,
    leaf_common_name: []const u8,
    not_before: []const u8,
    not_after: []const u8,
) !GeneratedChain {
    if (ca_common_name.len == 0 or ca_common_name.len > 255 or
        leaf_common_name.len == 0 or leaf_common_name.len > 255) return error.InvalidCommonName;
    const ca_kp = try MLDSA65.KeyPair.generateDeterministic(ca_seed);
    const leaf_kp = try MLDSA65.KeyPair.generateDeterministic(leaf_seed);
    const ca_public = ca_kp.public_key.toBytes();
    const leaf_public = leaf_kp.public_key.toBytes();

    const ca_cert = try buildCertificate(
        allocator,
        ca_common_name,
        ca_common_name,
        &ca_public,
        &ca_kp,
        not_before,
        not_after,
        true,
        false,
    );
    errdefer allocator.free(ca_cert);
    const leaf_cert = try buildCertificate(
        allocator,
        leaf_common_name,
        ca_common_name,
        &leaf_public,
        &ca_kp,
        not_before,
        not_after,
        false,
        false,
    );
    return .{
        .leaf_cert_der = leaf_cert,
        .ca_cert_der = ca_cert,
        .leaf_key_seed = leaf_seed,
        .ca_key_seed = ca_seed,
        .leaf_public_key = leaf_public,
    };
}

pub fn generateHierarchy(
    allocator: std.mem.Allocator,
    root_seed: [32]u8,
    intermediate_seed: [32]u8,
    leaf_seed: [32]u8,
    root_common_name: []const u8,
    intermediate_common_name: []const u8,
    leaf_common_name: []const u8,
    not_before: []const u8,
    not_after: []const u8,
) !GeneratedHierarchy {
    if (root_common_name.len == 0 or root_common_name.len > 255 or
        intermediate_common_name.len == 0 or intermediate_common_name.len > 255 or
        leaf_common_name.len == 0 or leaf_common_name.len > 255) return error.InvalidCommonName;
    const root_kp = try MLDSA65.KeyPair.generateDeterministic(root_seed);
    const intermediate_kp = try MLDSA65.KeyPair.generateDeterministic(intermediate_seed);
    const leaf_kp = try MLDSA65.KeyPair.generateDeterministic(leaf_seed);
    const root_public = root_kp.public_key.toBytes();
    const intermediate_public = intermediate_kp.public_key.toBytes();
    const leaf_public = leaf_kp.public_key.toBytes();

    const root_cert = try buildCertificate(
        allocator,
        root_common_name,
        root_common_name,
        &root_public,
        &root_kp,
        not_before,
        not_after,
        true,
        false,
    );
    errdefer allocator.free(root_cert);
    const intermediate_cert = try buildCertificate(
        allocator,
        intermediate_common_name,
        root_common_name,
        &intermediate_public,
        &root_kp,
        not_before,
        not_after,
        true,
        false,
    );
    errdefer allocator.free(intermediate_cert);
    const leaf_cert = try buildCertificate(
        allocator,
        leaf_common_name,
        intermediate_common_name,
        &leaf_public,
        &intermediate_kp,
        not_before,
        not_after,
        false,
        false,
    );
    return .{
        .leaf_cert_der = leaf_cert,
        .intermediate_cert_der = intermediate_cert,
        .root_cert_der = root_cert,
        .leaf_key_seed = leaf_seed,
        .intermediate_key_seed = intermediate_seed,
        .root_key_seed = root_seed,
        .leaf_public_key = leaf_public,
    };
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

fn parseExtensionsIsCa(extensions_tlv: Tlv) !bool {
    if (extensions_tlv.tag != 0xa3) return error.InvalidCertificate;
    const list = try readTlv(extensions_tlv.content);
    if (list.tlv.tag != 0x30) return error.InvalidCertificate;
    var pos = list.tlv.content;
    while (pos.len > 0) {
        const ext = try readTlv(pos);
        pos = ext.rest;
        if (ext.tlv.tag != 0x30) return error.InvalidCertificate;
        const oid = try readTlv(ext.tlv.content);
        if (oid.tlv.tag != 0x06) return error.InvalidCertificate;
        var rest = oid.rest;
        const maybe_critical = try readTlv(rest);
        if (maybe_critical.tlv.tag == 0x01) rest = maybe_critical.rest;
        const value = try readTlv(rest);
        if (std.mem.eql(u8, oid.tlv.content, &oid_basic_constraints)) {
            if (value.tlv.tag != 0x04) return error.InvalidCertificate;
            const constraints = try readTlv(value.tlv.content);
            if (constraints.tlv.tag != 0x30) return error.InvalidCertificate;
            const body = constraints.tlv.content;
            if (body.len >= 3 and body[0] == 0x01 and body[1] == 0x01) return body[2] != 0;
            return false;
        }
    }
    return false;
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
    const serial_tlv = try readTlv(fields);
    if (serial_tlv.tlv.tag != 0x02) return error.InvalidCertificate;
    fields = serial_tlv.rest;
    const sig_alg_tlv = try readTlv(fields);
    if (sig_alg_tlv.tlv.tag != 0x30) return error.InvalidCertificate;
    fields = sig_alg_tlv.rest;
    const issuer_tlv = try readTlv(fields);
    if (issuer_tlv.tlv.tag != 0x30) return error.InvalidCertificate;
    fields = issuer_tlv.rest;
    const validity_tlv = try readTlv(fields);
    if (validity_tlv.tlv.tag != 0x30) return error.InvalidCertificate;
    const before_tlv = try readTlv(validity_tlv.tlv.content);
    if (before_tlv.tlv.tag != 0x17) return error.InvalidCertificate;
    const after_tlv = try readTlv(before_tlv.rest);
    if (after_tlv.tlv.tag != 0x17 or after_tlv.rest.len != 0) return error.InvalidCertificate;
    fields = validity_tlv.rest;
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

    var is_ca = false;
    var extensions_raw: ?[]const u8 = null;
    if (spki_tlv.rest.len > 0) {
        const exts_tlv = try readTlv(spki_tlv.rest);
        is_ca = try parseExtensionsIsCa(exts_tlv.tlv);
        extensions_raw = exts_tlv.tlv.raw;
    }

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
        .serial = serial_tlv.tlv.content,
        .issuer = issuer_tlv.tlv.raw,
        .subject = subject.tlv.raw,
        .is_ca = is_ca,
        .not_before = before_tlv.tlv.content,
        .not_after = after_tlv.tlv.content,
        .extensions_raw = extensions_raw,
    };
}

fn parseUtcTime(value: []const u8) !i64 {
    if (value.len != 13 or value[12] != 'Z') return error.InvalidCertificate;
    for (value[0..12]) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidCertificate;
    }
    const year2 = try std.fmt.parseInt(u8, value[0..2], 10);
    const year: i64 = if (year2 >= 50) 1900 + @as(i64, year2) else 2000 + @as(i64, year2);
    const month = try std.fmt.parseInt(u8, value[2..4], 10);
    const day = try std.fmt.parseInt(u8, value[4..6], 10);
    const hour = try std.fmt.parseInt(u8, value[6..8], 10);
    const minute = try std.fmt.parseInt(u8, value[8..10], 10);
    const second = try std.fmt.parseInt(u8, value[10..12], 10);
    if (month < 1 or month > 12 or day < 1 or day > 31 or hour > 23 or minute > 59 or second > 59)
        return error.InvalidCertificate;
    return daysFromCivil(year, month, day) * 86400 + @as(i64, hour) * 3600 +
        @as(i64, minute) * 60 + @as(i64, second);
}

fn daysFromCivil(year: i64, month: u8, day: u8) i64 {
    const m: i64 = month;
    const y: i64 = year - @intFromBool(m <= 2);
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const doy = @divFloor(153 * (if (m > 2) m - 3 else m + 9) + 2, 5) + @as(i64, day) - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

/// 校验证书的 notBefore/notAfter；`now_ts` 为 Unix 秒。
pub fn verifyValidity(parsed: Parsed, now_ts: i64) !void {
    const not_before = try parseUtcTime(parsed.not_before);
    const not_after = try parseUtcTime(parsed.not_after);
    if (now_ts < not_before) return error.CertificateNotYetValid;
    if (now_ts > not_after) return error.CertificateExpired;
}

pub fn verifySelfSigned(parsed: Parsed) !void {
    if (parsed.signature.len != MLDSA65.Signature.encoded_length) return error.InvalidSignature;
    const public_key = try MLDSA65.PublicKey.fromBytes(parsed.public_key[0..MLDSA65.PublicKey.encoded_length].*);
    const signature = try MLDSA65.Signature.fromBytes(parsed.signature[0..MLDSA65.Signature.encoded_length].*);
    try signature.verify(parsed.tbs, public_key);
}

/// 校验 `subject` 由 `issuer` 签发：issuer 必须是 CA，DN 必须匹配，签名必须由 issuer 公钥验证。
pub fn verifyIssuedBy(subject: Parsed, issuer: Parsed) !void {
    if (!issuer.is_ca) return error.NotCertificateAuthority;
    if (!std.mem.eql(u8, subject.issuer, issuer.subject)) return error.UnknownIssuer;
    if (subject.signature.len != MLDSA65.Signature.encoded_length) return error.InvalidSignature;
    const public_key = try MLDSA65.PublicKey.fromBytes(issuer.public_key[0..MLDSA65.PublicKey.encoded_length].*);
    const signature = try MLDSA65.Signature.fromBytes(subject.signature[0..MLDSA65.Signature.encoded_length].*);
    try signature.verify(subject.tbs, public_key);
}

/// 只校验相邻证书链（叶→中间→根），不要求最后一张自签；适用于服务端发送
/// leaf+intermediate、根证书由客户端信任库提供的部署方式。
pub fn verifyChainLinks(certs: []const Parsed) !void {
    if (certs.len == 0) return error.InvalidCertificate;
    var i: usize = 0;
    while (i + 1 < certs.len) : (i += 1) try verifyIssuedBy(certs[i], certs[i + 1]);
}

/// 校验链并确认最后一张由 `anchors` 中的信任锚签发，或本身就是受信锚。
pub fn verifyChainToAnchor(certs: []const Parsed, anchors: []const Parsed) !void {
    try verifyChainLinks(certs);
    const last = certs[certs.len - 1];
    for (anchors) |anchor| {
        if (!anchor.is_ca) continue;
        if (std.mem.eql(u8, last.subject, anchor.subject) and
            std.mem.eql(u8, last.public_key, anchor.public_key))
        {
            try verifySelfSigned(last);
            return;
        }
    }
    for (anchors) |anchor| {
        verifyIssuedBy(last, anchor) catch continue;
        return;
    }
    return error.UnknownIssuer;
}

/// 校验一条自包含链：相邻链接必须有效，最后一张必须是自签 CA。
pub fn verifyChain(certs: []const Parsed) !void {
    try verifyChainLinks(certs);
    if (!certs[certs.len - 1].is_ca) return error.NotCertificateAuthority;
    try verifySelfSigned(certs[certs.len - 1]);
}

fn putTwoDigits(buf: []u8, pos: usize, value: u16) void {
    buf[pos] = '0' + @as(u8, @intCast((value / 10) % 10));
    buf[pos + 1] = '0' + @as(u8, @intCast(value % 10));
}

fn putFourDigits(buf: []u8, pos: usize, value: u16) void {
    buf[pos] = '0' + @as(u8, @intCast((value / 1000) % 10));
    buf[pos + 1] = '0' + @as(u8, @intCast((value / 100) % 10));
    buf[pos + 2] = '0' + @as(u8, @intCast((value / 10) % 10));
    buf[pos + 3] = '0' + @as(u8, @intCast(value % 10));
}

/// 生成 OCSP GeneralizedTime（YYYYMMDDHHMMSSZ）。
pub fn generalizedTime(buf: *[15]u8, epoch_secs: u64) void {
    const es = std.time.epoch.EpochSeconds{ .secs = epoch_secs };
    const year_day = es.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = es.getDaySeconds();
    putFourDigits(buf, 0, year_day.year);
    putTwoDigits(buf, 4, month_day.month.numeric());
    putTwoDigits(buf, 6, @as(u16, month_day.day_index) + 1);
    putTwoDigits(buf, 8, day_seconds.getHoursIntoDay());
    putTwoDigits(buf, 10, day_seconds.getMinutesIntoHour());
    putTwoDigits(buf, 12, day_seconds.getSecondsIntoMinute());
    buf[14] = 'Z';
}

fn parseGeneralizedTime(value: []const u8) !i64 {
    if (value.len != 15 or value[14] != 'Z') return error.InvalidOcspResponse;
    for (value[0..14]) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidOcspResponse;
    }
    const year = try std.fmt.parseInt(u16, value[0..4], 10);
    const month = try std.fmt.parseInt(u8, value[4..6], 10);
    const day = try std.fmt.parseInt(u8, value[6..8], 10);
    const hour = try std.fmt.parseInt(u8, value[8..10], 10);
    const minute = try std.fmt.parseInt(u8, value[10..12], 10);
    const second = try std.fmt.parseInt(u8, value[12..14], 10);
    if (month < 1 or month > 12 or day < 1 or day > 31 or hour > 23 or minute > 59 or second > 59)
        return error.InvalidOcspResponse;
    return daysFromCivil(@as(i64, year), month, day) * 86400 + @as(i64, hour) * 3600 +
        @as(i64, minute) * 60 + @as(i64, second);
}

/// 生成由 issuer（CA）签名的最小 OCSP BasicResponse（good 状态）。
fn buildOcspResponse(
    allocator: std.mem.Allocator,
    leaf: Parsed,
    issuer: Parsed,
    signer_key: *const MLDSA65.KeyPair,
    responder_name: []const u8,
    responder_cert_der: ?[]const u8,
    produced_at: []const u8,
    this_update: []const u8,
    next_update: []const u8,
) ![]u8 {
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var issuer_name_hash: [32]u8 = undefined;
    Sha256.hash(issuer.subject, &issuer_name_hash, .{});
    var issuer_key_hash: [32]u8 = undefined;
    Sha256.hash(issuer.public_key, &issuer_key_hash, .{});

    const hash_alg = try sha256Algorithm(allocator);
    defer allocator.free(hash_alg);
    const name_hash = try tlv(allocator, 0x04, &issuer_name_hash);
    defer allocator.free(name_hash);
    const key_hash = try tlv(allocator, 0x04, &issuer_key_hash);
    defer allocator.free(key_hash);
    const serial = try tlv(allocator, 0x02, leaf.serial);
    defer allocator.free(serial);
    const cert_id = try seq(allocator, &.{ hash_alg, name_hash, key_hash, serial });
    defer allocator.free(cert_id);
    const cert_status = try tlv(allocator, 0x80, &.{});
    defer allocator.free(cert_status);
    const this_tlv = try tlv(allocator, 0x18, this_update);
    defer allocator.free(this_tlv);
    const next_tlv = try tlv(allocator, 0x18, next_update);
    defer allocator.free(next_tlv);
    const next_explicit = try tlv(allocator, 0xa0, next_tlv);
    defer allocator.free(next_explicit);
    const single_response = try seq(allocator, &.{ cert_id, cert_status, this_tlv, next_explicit });
    defer allocator.free(single_response);
    const responses = try seq(allocator, &.{single_response});
    defer allocator.free(responses);
    const responder_id = try tlv(allocator, 0xa1, responder_name);
    defer allocator.free(responder_id);
    const produced_tlv = try tlv(allocator, 0x18, produced_at);
    defer allocator.free(produced_tlv);
    const response_data = try seq(allocator, &.{ responder_id, produced_tlv, responses });
    defer allocator.free(response_data);

    const signature = try signer_key.sign(response_data, null);
    const signature_bytes = signature.toBytes();
    var sig_content: [1 + MLDSA65.Signature.encoded_length]u8 = undefined;
    sig_content[0] = 0;
    @memcpy(sig_content[1..], &signature_bytes);
    const sig_bit = try tlv(allocator, 0x03, &sig_content);
    defer allocator.free(sig_bit);
    const sig_alg = try algorithm(allocator);
    defer allocator.free(sig_alg);
    const certs_explicit: ?[]u8 = if (responder_cert_der) |cert_der| blk: {
        const certs_seq = try seq(allocator, &.{cert_der});
        defer allocator.free(certs_seq);
        break :blk try tlv(allocator, 0xa0, certs_seq);
    } else null;
    defer if (certs_explicit) |certs| allocator.free(certs);
    const basic = if (certs_explicit) |certs|
        try seq(allocator, &.{ response_data, sig_alg, sig_bit, certs })
    else
        try seq(allocator, &.{ response_data, sig_alg, sig_bit });
    defer allocator.free(basic);

    const response_type = try tlv(allocator, 0x06, &oid_ocsp_basic);
    defer allocator.free(response_type);
    const response_octets = try tlv(allocator, 0x04, basic);
    defer allocator.free(response_octets);
    const response_bytes = try seq(allocator, &.{ response_type, response_octets });
    defer allocator.free(response_bytes);
    const response_explicit = try tlv(allocator, 0xa0, response_bytes);
    defer allocator.free(response_explicit);
    const status = try tlv(allocator, 0x0a, &[_]u8{0});
    defer allocator.free(status);
    return seq(allocator, &.{ status, response_explicit });
}

/// 生成由 issuer（CA）签名的最小 OCSP BasicResponse（good 状态）。
pub fn generateOcspResponse(
    allocator: std.mem.Allocator,
    leaf: Parsed,
    issuer: Parsed,
    issuer_key: *const MLDSA65.KeyPair,
    produced_at: []const u8,
    this_update: []const u8,
    next_update: []const u8,
) ![]u8 {
    return buildOcspResponse(
        allocator,
        leaf,
        issuer,
        issuer_key,
        issuer.subject,
        null,
        produced_at,
        this_update,
        next_update,
    );
}

/// 生成由 delegated responder 签名、并携带 responder 证书的 OCSP 响应。
pub fn generateOcspResponseDelegated(
    allocator: std.mem.Allocator,
    leaf: Parsed,
    issuer: Parsed,
    responder_cert_der: []const u8,
    responder_key: *const MLDSA65.KeyPair,
    produced_at: []const u8,
    this_update: []const u8,
    next_update: []const u8,
) ![]u8 {
    const responder = try parse(responder_cert_der);
    return buildOcspResponse(
        allocator,
        leaf,
        issuer,
        responder_key,
        responder.subject,
        responder_cert_der,
        produced_at,
        this_update,
        next_update,
    );
}

/// 从已编码证书与 issuer 私钥种子生成 OCSP good 响应。
pub fn generateOcspForCertificates(
    allocator: std.mem.Allocator,
    leaf_der: []const u8,
    issuer_der: []const u8,
    issuer_seed: [32]u8,
    produced_at: []const u8,
    this_update: []const u8,
    next_update: []const u8,
) ![]u8 {
    const leaf = try parse(leaf_der);
    const issuer = try parse(issuer_der);
    const issuer_key = try MLDSA65.KeyPair.generateDeterministic(issuer_seed);
    return generateOcspResponse(allocator, leaf, issuer, &issuer_key, produced_at, this_update, next_update);
}

fn verifyOcspResponderCert(der: []const u8, issuer: Parsed, now_ts: i64) !Parsed {
    const cert = try parse(der);
    try verifyIssuedBy(cert, issuer);
    try verifyValidity(cert, now_ts);
    const raw = cert.extensions_raw orelse return error.OcspResponderMissingEku;
    const exts_tlv = try readTlv(raw);
    if (exts_tlv.tlv.tag != 0xa3) return error.InvalidCertificate;
    const list = try readTlv(exts_tlv.tlv.content);
    if (list.tlv.tag != 0x30) return error.InvalidCertificate;
    var eku_present = false;
    var eku_ocsp_signing = false;
    var ku_present = false;
    var ku_digital_signature = false;
    var pos = list.tlv.content;
    while (pos.len > 0) {
        const ext = try readTlv(pos);
        pos = ext.rest;
        if (ext.tlv.tag != 0x30) return error.InvalidCertificate;
        const oid = try readTlv(ext.tlv.content);
        if (oid.tlv.tag != 0x06) return error.InvalidCertificate;
        var rest = oid.rest;
        const maybe_critical = try readTlv(rest);
        if (maybe_critical.tlv.tag == 0x01) rest = maybe_critical.rest;
        const value = try readTlv(rest);
        if (value.tlv.tag != 0x04) return error.InvalidCertificate;
        if (std.mem.eql(u8, oid.tlv.content, &oid_ext_key_usage)) {
            const seq_tlv = try readTlv(value.tlv.content);
            if (seq_tlv.tlv.tag != 0x30) return error.InvalidCertificate;
            eku_present = true;
            var ep = seq_tlv.tlv.content;
            while (ep.len > 0) {
                const eoid = try readTlv(ep);
                ep = eoid.rest;
                if (eoid.tlv.tag != 0x06) return error.InvalidCertificate;
                if (std.mem.eql(u8, eoid.tlv.content, &oid_eku_ocsp_signing)) eku_ocsp_signing = true;
            }
        } else if (std.mem.eql(u8, oid.tlv.content, &oid_key_usage)) {
            const bits = try readTlv(value.tlv.content);
            if (bits.tlv.tag != 0x03 or bits.tlv.content.len < 2) return error.InvalidCertificate;
            ku_present = true;
            ku_digital_signature = (bits.tlv.content[1] & 0x80) != 0;
        }
    }
    if (!eku_present or !eku_ocsp_signing) return error.OcspResponderMissingEku;
    if (ku_present and !ku_digital_signature) return error.OcspResponderKeyUsageInvalid;
    return cert;
}

/// 校验 OCSP BasicResponse：状态 good、CertID 匹配、CA 签名有效且未过期。
pub fn verifyOcspResponse(
    leaf: Parsed,
    issuer: Parsed,
    response_der: []const u8,
    now_ts: i64,
) !void {
    const outer = try readTlv(response_der);
    if (outer.tlv.tag != 0x30 or outer.rest.len != 0) return error.InvalidOcspResponse;
    const status = try readTlv(outer.tlv.content);
    if (status.tlv.tag != 0x0a or status.tlv.content.len != 1 or status.tlv.content[0] != 0)
        return error.OcspNotSuccessful;
    const explicit = try readTlv(status.rest);
    if (explicit.tlv.tag != 0xa0) return error.InvalidOcspResponse;
    const response_bytes = try readTlv(explicit.tlv.content);
    if (response_bytes.tlv.tag != 0x30) return error.InvalidOcspResponse;
    const response_type = try readTlv(response_bytes.tlv.content);
    if (response_type.tlv.tag != 0x06 or !std.mem.eql(u8, response_type.tlv.content, &oid_ocsp_basic))
        return error.InvalidOcspResponse;
    const response_octets = try readTlv(response_type.rest);
    if (response_octets.tlv.tag != 0x04) return error.InvalidOcspResponse;
    const basic = try readTlv(response_octets.tlv.content);
    if (basic.tlv.tag != 0x30) return error.InvalidOcspResponse;
    const tbs = try readTlv(basic.tlv.content);
    if (tbs.tlv.tag != 0x30) return error.InvalidOcspResponse;
    const sig_alg = try readTlv(tbs.rest);
    if (sig_alg.tlv.tag != 0x30) return error.InvalidOcspResponse;
    const sig_bit = try readTlv(sig_alg.rest);
    if (sig_bit.tlv.tag != 0x03 or sig_bit.tlv.content.len < 1 + MLDSA65.Signature.encoded_length)
        return error.InvalidOcspResponse;

    var responder_cert: ?Parsed = null;
    if (sig_bit.rest.len > 0) {
        const certs_explicit = try readTlv(sig_bit.rest);
        if (certs_explicit.tlv.tag != 0xa0) return error.InvalidOcspResponse;
        const certs_seq = try readTlv(certs_explicit.tlv.content);
        if (certs_seq.tlv.tag != 0x30) return error.InvalidOcspResponse;
        const cert_tlv = try readTlv(certs_seq.tlv.content);
        if (cert_tlv.tlv.tag != 0x30) return error.InvalidOcspResponse;
        const parsed_cert = try verifyOcspResponderCert(cert_tlv.tlv.raw, issuer, now_ts);
        responder_cert = parsed_cert;
    }
    const signer = responder_cert orelse issuer;
    const signature = try MLDSA65.Signature.fromBytes(sig_bit.tlv.content[1..][0..MLDSA65.Signature.encoded_length].*);
    const public_key = try MLDSA65.PublicKey.fromBytes(signer.public_key[0..MLDSA65.PublicKey.encoded_length].*);
    signature.verify(tbs.tlv.raw, public_key) catch return error.OcspSignatureInvalid;

    const responder = try readTlv(tbs.tlv.content);
    if (responder.tlv.tag == 0xa1) {
        if (!std.mem.eql(u8, responder.tlv.content, signer.subject)) return error.OcspResponderMismatch;
    } else if (responder.tlv.tag == 0xa2) {
        var key_hash_bytes = responder.tlv.content;
        if (readTlv(responder.tlv.content)) |inner| {
            if (inner.tlv.tag == 0x04 and inner.rest.len == 0) key_hash_bytes = inner.tlv.content;
        } else |_| {}
        var expected_by_key: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(issuer.public_key, &expected_by_key, .{});
        if (!std.mem.eql(u8, key_hash_bytes, &expected_by_key)) return error.OcspResponderMismatch;
    } else {
        return error.InvalidOcspResponse;
    }
    const produced = try readTlv(responder.rest);
    if (produced.tlv.tag != 0x18) return error.InvalidOcspResponse;
    const produced_ts = try parseGeneralizedTime(produced.tlv.content);
    if (produced_ts > now_ts + 300) return error.OcspNotYetValid;
    const responses = try readTlv(produced.rest);
    if (responses.tlv.tag != 0x30) return error.InvalidOcspResponse;

    const Sha256 = std.crypto.hash.sha2.Sha256;
    var expected_name: [32]u8 = undefined;
    Sha256.hash(issuer.subject, &expected_name, .{});
    var expected_key: [32]u8 = undefined;
    Sha256.hash(issuer.public_key, &expected_key, .{});

    var pos = responses.tlv.content;
    while (pos.len > 0) {
        const single = try readTlv(pos);
        pos = single.rest;
        if (single.tlv.tag != 0x30) return error.InvalidOcspResponse;
        const cert_id = try readTlv(single.tlv.content);
        if (cert_id.tlv.tag != 0x30) return error.InvalidOcspResponse;
        const hash_alg = try readTlv(cert_id.tlv.content);
        if (hash_alg.tlv.tag != 0x30) return error.InvalidOcspResponse;
        const hash_oid = try readTlv(hash_alg.tlv.content);
        if (hash_oid.tlv.tag != 0x06 or !std.mem.eql(u8, hash_oid.tlv.content, &oid_sha256))
            return error.InvalidOcspResponse;
        const name_hash = try readTlv(hash_alg.rest);
        if (name_hash.tlv.tag != 0x04) return error.InvalidOcspResponse;
        const key_hash = try readTlv(name_hash.rest);
        if (key_hash.tlv.tag != 0x04) return error.InvalidOcspResponse;
        const serial = try readTlv(key_hash.rest);
        if (serial.tlv.tag != 0x02 or serial.rest.len != 0) return error.InvalidOcspResponse;
        if (!std.mem.eql(u8, name_hash.tlv.content, &expected_name) or
            !std.mem.eql(u8, key_hash.tlv.content, &expected_key) or
            !std.mem.eql(u8, serial.tlv.content, leaf.serial)) continue;

        const cert_status = try readTlv(cert_id.rest);
        switch (cert_status.tlv.tag) {
            0x80 => {},
            0xa1 => return error.CertificateRevoked,
            0x82 => return error.CertificateUnknown,
            else => return error.InvalidOcspResponse,
        }
        const this_update = try readTlv(cert_status.rest);
        if (this_update.tlv.tag != 0x18) return error.InvalidOcspResponse;
        const this_ts = try parseGeneralizedTime(this_update.tlv.content);
        if (now_ts < this_ts - 300) return error.OcspNotYetValid;
        if (this_update.rest.len == 0) return error.OcspNextUpdateMissing;
        const next_field = try readTlv(this_update.rest);
        if (next_field.tlv.tag != 0xa0) return error.OcspNextUpdateMissing;
        const next_time = try readTlv(next_field.tlv.content);
        if (next_time.tlv.tag != 0x18) return error.InvalidOcspResponse;
        const next_ts = try parseGeneralizedTime(next_time.tlv.content);
        if (now_ts > next_ts) return error.OcspExpired;
        return;
    }
    return error.OcspSerialMismatch;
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

/// 解码 PEM 中所有同标签块；用于证书链/CA bundle。
pub fn decodeAllPem(allocator: std.mem.Allocator, label: []const u8, pem: []const u8) ![][]u8 {
    var begin_buf: [96]u8 = undefined;
    var end_buf: [96]u8 = undefined;
    const begin = try std.fmt.bufPrint(&begin_buf, "-----BEGIN {s}-----", .{label});
    const end = try std.fmt.bufPrint(&end_buf, "-----END {s}-----", .{label});
    var list = std.ArrayListUnmanaged([]u8).empty;
    errdefer {
        for (list.items) |item| allocator.free(item);
        list.deinit(allocator);
    }
    var rest = pem;
    while (true) {
        const start = std.mem.indexOf(u8, rest, begin) orelse break;
        const body_start = start + begin.len;
        const stop = std.mem.indexOf(u8, rest[body_start..], end) orelse return error.MarkerNotFound;
        const block_end = body_start + stop + end.len;
        const der = try decodePem(allocator, label, rest[start..block_end]);
        try list.append(allocator, der);
        rest = rest[block_end..];
    }
    if (list.items.len == 0) return error.MarkerNotFound;
    return list.toOwnedSlice(allocator);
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

test "mldsa_cert: verifies notBefore/notAfter window" {
    const allocator = std.testing.allocator;
    const generated = try generate(allocator, [_]u8{0x43} ** 32, "localhost", "260101000000Z", "270101000000Z");
    defer allocator.free(generated.cert_der);
    const parsed = try parse(generated.cert_der);
    const not_before = try parseUtcTime(parsed.not_before);
    const not_after = try parseUtcTime(parsed.not_after);
    try verifyValidity(parsed, not_before);
    try verifyValidity(parsed, not_after);
    try std.testing.expectError(error.CertificateNotYetValid, verifyValidity(parsed, not_before - 1));
    try std.testing.expectError(error.CertificateExpired, verifyValidity(parsed, not_after + 1));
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

test "mldsa_cert: generates and verifies a CA-signed chain" {
    const allocator = std.testing.allocator;
    const chain = try generateChain(
        allocator,
        [_]u8{0x31} ** 32,
        [_]u8{0x32} ** 32,
        "localhost-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(chain.leaf_cert_der);
    defer allocator.free(chain.ca_cert_der);

    const leaf = try parse(chain.leaf_cert_der);
    const ca = try parse(chain.ca_cert_der);
    try std.testing.expect(!leaf.is_ca);
    try std.testing.expect(ca.is_ca);
    try verifyIssuedBy(leaf, ca);
    try verifyChain(&.{ leaf, ca });

    var tampered = try allocator.dupe(u8, chain.leaf_cert_der);
    defer allocator.free(tampered);
    tampered[tampered.len / 2] ^= 0x01;
    if (parse(tampered)) |bad_leaf| {
        try std.testing.expectError(error.SignatureVerificationFailed, verifyIssuedBy(bad_leaf, ca));
    } else |_| {}
}

test "mldsa_cert: verifies leaf -> intermediate -> root chain" {
    const allocator = std.testing.allocator;
    const hierarchy = try generateHierarchy(
        allocator,
        [_]u8{0x81} ** 32,
        [_]u8{0x82} ** 32,
        [_]u8{0x83} ** 32,
        "root-ca",
        "intermediate-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(hierarchy.leaf_cert_der);
    defer allocator.free(hierarchy.intermediate_cert_der);
    defer allocator.free(hierarchy.root_cert_der);

    const leaf = try parse(hierarchy.leaf_cert_der);
    const intermediate = try parse(hierarchy.intermediate_cert_der);
    const root = try parse(hierarchy.root_cert_der);
    try std.testing.expect(!leaf.is_ca);
    try std.testing.expect(intermediate.is_ca);
    try std.testing.expect(root.is_ca);
    try verifyChainLinks(&.{ leaf, intermediate, root });
    try verifyChainToAnchor(&.{ leaf, intermediate }, &.{root});
    try verifyChainToAnchor(&.{ leaf, intermediate, root }, &.{root});
    try verifyChain(&.{ leaf, intermediate, root });
    try std.testing.expectError(error.UnknownIssuer, verifyChainToAnchor(&.{ leaf, intermediate }, &.{leaf}));
}

test "mldsa_cert: generates and verifies OCSP good response" {
    const allocator = std.testing.allocator;
    const hierarchy = try generateHierarchy(
        allocator,
        [_]u8{0x91} ** 32,
        [_]u8{0x92} ** 32,
        [_]u8{0x93} ** 32,
        "root-ca",
        "intermediate-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(hierarchy.leaf_cert_der);
    defer allocator.free(hierarchy.intermediate_cert_der);
    defer allocator.free(hierarchy.root_cert_der);

    const leaf = try parse(hierarchy.leaf_cert_der);
    const intermediate = try parse(hierarchy.intermediate_cert_der);
    const intermediate_key = try MLDSA65.KeyPair.generateDeterministic(hierarchy.intermediate_key_seed);

    var produced: [15]u8 = undefined;
    var this_update: [15]u8 = undefined;
    var next_update: [15]u8 = undefined;
    generalizedTime(&produced, 1767225600);
    generalizedTime(&this_update, 1767225600);
    generalizedTime(&next_update, 1798761600);

    const response = try generateOcspResponse(
        allocator,
        leaf,
        intermediate,
        &intermediate_key,
        &produced,
        &this_update,
        &next_update,
    );
    defer allocator.free(response);
    try verifyOcspResponse(leaf, intermediate, response, 1767225600);
    try std.testing.expectError(error.OcspExpired, verifyOcspResponse(leaf, intermediate, response, 1798761601));

    var tampered = try allocator.dupe(u8, response);
    defer allocator.free(tampered);
    const name_pos = std.mem.indexOf(u8, tampered, "intermediate-ca") orelse return error.InvalidOcspResponse;
    tampered[name_pos] ^= 0x01;
    try std.testing.expectError(error.OcspSignatureInvalid, verifyOcspResponse(leaf, intermediate, tampered, 1767225600));
}

fn parseCrlTime(tag: u8, value: []const u8) !i64 {
    return switch (tag) {
        0x17 => parseUtcTime(value),
        0x18 => parseGeneralizedTime(value),
        else => error.InvalidCrl,
    };
}

/// 生成由 issuer（CA）签名的最小 CRL；`revoked_serials` 为证书 serial 内容。
pub fn generateCrl(
    allocator: std.mem.Allocator,
    issuer: Parsed,
    issuer_key: *const MLDSA65.KeyPair,
    this_update: []const u8,
    next_update: []const u8,
    revoked_serials: []const []const u8,
) ![]u8 {
    const version = try tlv(allocator, 0x02, &[_]u8{1});
    defer allocator.free(version);
    const sig_alg = try algorithm(allocator);
    defer allocator.free(sig_alg);
    const this_tlv = try tlv(allocator, 0x18, this_update);
    defer allocator.free(this_tlv);
    const next_tlv = try tlv(allocator, 0x18, next_update);
    defer allocator.free(next_tlv);

    var revoked_seq: ?[]u8 = null;
    defer if (revoked_seq) |seq_bytes| allocator.free(seq_bytes);
    if (revoked_serials.len > 0) {
        var inner: Buf = .empty;
        defer inner.deinit(allocator);
        for (revoked_serials) |serial| {
            const serial_tlv = try tlv(allocator, 0x02, serial);
            defer allocator.free(serial_tlv);
            const date_tlv = try tlv(allocator, 0x18, this_update);
            defer allocator.free(date_tlv);
            const entry = try seq(allocator, &.{ serial_tlv, date_tlv });
            defer allocator.free(entry);
            try inner.appendSlice(allocator, entry);
        }
        revoked_seq = try tlv(allocator, 0x30, inner.items);
    }

    const tbs = if (revoked_seq) |revoked| blk: {
        break :blk try seq(allocator, &.{ version, sig_alg, issuer.subject, this_tlv, next_tlv, revoked });
    } else blk: {
        break :blk try seq(allocator, &.{ version, sig_alg, issuer.subject, this_tlv, next_tlv });
    };
    defer allocator.free(tbs);

    const signature = try issuer_key.sign(tbs, null);
    const signature_bytes = signature.toBytes();
    var sig_content: [1 + MLDSA65.Signature.encoded_length]u8 = undefined;
    sig_content[0] = 0;
    @memcpy(sig_content[1..], &signature_bytes);
    const sig_bit = try tlv(allocator, 0x03, &sig_content);
    defer allocator.free(sig_bit);
    return seq(allocator, &.{ tbs, sig_alg, sig_bit });
}

/// 校验 CRL：issuer 匹配、签名有效、时间有效，且 leaf serial 未被吊销。
pub fn verifyCrl(leaf: Parsed, issuer: Parsed, crl_der: []const u8, now_ts: i64) !void {
    const outer = try readTlv(crl_der);
    if (outer.tlv.tag != 0x30 or outer.rest.len != 0) return error.InvalidCrl;
    const tbs = try readTlv(outer.tlv.content);
    if (tbs.tlv.tag != 0x30) return error.InvalidCrl;
    const sig_alg = try readTlv(tbs.rest);
    if (sig_alg.tlv.tag != 0x30) return error.InvalidCrl;
    const sig_bit = try readTlv(sig_alg.rest);
    if (sig_bit.tlv.tag != 0x03 or sig_bit.tlv.content.len < 1 + MLDSA65.Signature.encoded_length)
        return error.InvalidCrl;
    const signature = try MLDSA65.Signature.fromBytes(sig_bit.tlv.content[1..][0..MLDSA65.Signature.encoded_length].*);
    const public_key = try MLDSA65.PublicKey.fromBytes(issuer.public_key[0..MLDSA65.PublicKey.encoded_length].*);
    signature.verify(tbs.tlv.raw, public_key) catch return error.InvalidCrlSignature;

    var fields = tbs.tlv.content;
    const first = try readTlv(fields);
    if (first.tlv.tag == 0x02) fields = first.rest;
    const inner_sig_alg = try readTlv(fields);
    if (inner_sig_alg.tlv.tag != 0x30) return error.InvalidCrl;
    fields = inner_sig_alg.rest;
    const issuer_tlv = try readTlv(fields);
    if (issuer_tlv.tlv.tag != 0x30 or !std.mem.eql(u8, issuer_tlv.tlv.raw, issuer.subject))
        return error.CrlIssuerMismatch;
    fields = issuer_tlv.rest;
    const this_tlv = try readTlv(fields);
    const this_ts = try parseCrlTime(this_tlv.tlv.tag, this_tlv.tlv.content);
    if (now_ts < this_ts - 300) return error.CrlNotYetValid;
    fields = this_tlv.rest;
    var next_ts: ?i64 = null;
    if (fields.len > 0) {
        const next_or_revoked = try readTlv(fields);
        if (next_or_revoked.tlv.tag == 0x17 or next_or_revoked.tlv.tag == 0x18) {
            next_ts = try parseCrlTime(next_or_revoked.tlv.tag, next_or_revoked.tlv.content);
            fields = next_or_revoked.rest;
        }
    }
    if (next_ts) |next| {
        if (now_ts > next) return error.CrlExpired;
    }
    if (fields.len > 0) {
        const revoked = try readTlv(fields);
        if (revoked.tlv.tag == 0x30) {
            var pos = revoked.tlv.content;
            while (pos.len > 0) {
                const entry = try readTlv(pos);
                pos = entry.rest;
                if (entry.tlv.tag != 0x30) return error.InvalidCrl;
                const serial = try readTlv(entry.tlv.content);
                if (serial.tlv.tag != 0x02) return error.InvalidCrl;
                if (std.mem.eql(u8, serial.tlv.content, leaf.serial)) return error.CertificateRevoked;
            }
        }
    }
}

test "mldsa_cert: generates and verifies CRL revocation" {
    const allocator = std.testing.allocator;
    const hierarchy = try generateHierarchy(
        allocator,
        [_]u8{0xa1} ** 32,
        [_]u8{0xa2} ** 32,
        [_]u8{0xa3} ** 32,
        "root-ca",
        "intermediate-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(hierarchy.leaf_cert_der);
    defer allocator.free(hierarchy.intermediate_cert_der);
    defer allocator.free(hierarchy.root_cert_der);
    const leaf = try parse(hierarchy.leaf_cert_der);
    const intermediate = try parse(hierarchy.intermediate_cert_der);
    const intermediate_key = try MLDSA65.KeyPair.generateDeterministic(hierarchy.intermediate_key_seed);

    var this_update: [15]u8 = undefined;
    var next_update: [15]u8 = undefined;
    generalizedTime(&this_update, 1767225600);
    generalizedTime(&next_update, 1798761600);

    const empty_crl = try generateCrl(allocator, intermediate, &intermediate_key, &this_update, &next_update, &.{});
    defer allocator.free(empty_crl);
    try verifyCrl(leaf, intermediate, empty_crl, 1767225600);

    const revoked_crl = try generateCrl(allocator, intermediate, &intermediate_key, &this_update, &next_update, &.{leaf.serial});
    defer allocator.free(revoked_crl);
    try std.testing.expectError(error.CertificateRevoked, verifyCrl(leaf, intermediate, revoked_crl, 1767225600));
    try std.testing.expectError(error.CrlExpired, verifyCrl(leaf, intermediate, empty_crl, 1798761601));

    var tampered = try allocator.dupe(u8, empty_crl);
    defer allocator.free(tampered);
    const name_pos = std.mem.indexOf(u8, tampered, "intermediate-ca") orelse return error.InvalidCrl;
    tampered[name_pos] ^= 0x01;
    try std.testing.expectError(error.InvalidCrlSignature, verifyCrl(leaf, intermediate, tampered, 1767225600));
}

/// 从 issuer 证书与私钥种子生成 CRL。
pub fn generateCrlForCertificates(
    allocator: std.mem.Allocator,
    issuer_der: []const u8,
    issuer_seed: [32]u8,
    this_update: []const u8,
    next_update: []const u8,
    revoked_serials: []const []const u8,
) ![]u8 {
    const issuer = try parse(issuer_der);
    const issuer_key = try MLDSA65.KeyPair.generateDeterministic(issuer_seed);
    return generateCrl(allocator, issuer, &issuer_key, this_update, next_update, revoked_serials);
}

pub const GeneratedResponder = struct {
    cert_der: []u8,
    key_seed: [32]u8,
};

/// 生成由 issuer（CA）签发的 delegated OCSP responder 证书。
pub fn generateDelegatedResponder(
    allocator: std.mem.Allocator,
    issuer_der: []const u8,
    issuer_seed: [32]u8,
    responder_seed: [32]u8,
    responder_common_name: []const u8,
    not_before: []const u8,
    not_after: []const u8,
) !GeneratedResponder {
    if (responder_common_name.len == 0 or responder_common_name.len > 255) return error.InvalidCommonName;
    const issuer = try parse(issuer_der);
    const issuer_key = try MLDSA65.KeyPair.generateDeterministic(issuer_seed);
    const responder_key = try MLDSA65.KeyPair.generateDeterministic(responder_seed);
    const responder_public = responder_key.public_key.toBytes();
    const cert = try buildCertificate(
        allocator,
        responder_common_name,
        issuer.common_name,
        &responder_public,
        &issuer_key,
        not_before,
        not_after,
        false,
        true,
    );
    return .{ .cert_der = cert, .key_seed = responder_seed };
}

test "mldsa_cert: verifies delegated OCSP responder" {
    const allocator = std.testing.allocator;
    const hierarchy = try generateHierarchy(
        allocator,
        [_]u8{0xb1} ** 32,
        [_]u8{0xb2} ** 32,
        [_]u8{0xb3} ** 32,
        "root-ca",
        "intermediate-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(hierarchy.leaf_cert_der);
    defer allocator.free(hierarchy.intermediate_cert_der);
    defer allocator.free(hierarchy.root_cert_der);
    const leaf = try parse(hierarchy.leaf_cert_der);
    const intermediate = try parse(hierarchy.intermediate_cert_der);

    const responder = try generateDelegatedResponder(
        allocator,
        hierarchy.intermediate_cert_der,
        hierarchy.intermediate_key_seed,
        [_]u8{0xb4} ** 32,
        "ocsp-responder",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(responder.cert_der);
    const responder_key = try MLDSA65.KeyPair.generateDeterministic(responder.key_seed);

    var produced: [15]u8 = undefined;
    var this_update: [15]u8 = undefined;
    var next_update: [15]u8 = undefined;
    generalizedTime(&produced, 1767225600);
    generalizedTime(&this_update, 1767225600);
    generalizedTime(&next_update, 1798761600);
    const response = try generateOcspResponseDelegated(
        allocator,
        leaf,
        intermediate,
        responder.cert_der,
        &responder_key,
        &produced,
        &this_update,
        &next_update,
    );
    defer allocator.free(response);
    try verifyOcspResponse(leaf, intermediate, response, 1767225600);

    const responder_keypair = try MLDSA65.KeyPair.generateDeterministic([_]u8{0xb4} ** 32);
    const responder_public = responder_keypair.public_key.toBytes();
    const intermediate_keypair = try MLDSA65.KeyPair.generateDeterministic(hierarchy.intermediate_key_seed);
    const no_eku_cert = try buildCertificate(
        allocator,
        "plain-responder",
        intermediate.common_name,
        &responder_public,
        &intermediate_keypair,
        "260101000000Z",
        "300101000000Z",
        false,
        false,
    );
    defer allocator.free(no_eku_cert);
    const bad_response = try generateOcspResponseDelegated(
        allocator,
        leaf,
        intermediate,
        no_eku_cert,
        &responder_keypair,
        &produced,
        &this_update,
        &next_update,
    );
    defer allocator.free(bad_response);
    try std.testing.expectError(error.OcspResponderMissingEku, verifyOcspResponse(leaf, intermediate, bad_response, 1767225600));
}

/// 构建 OCSPRequest（无签名、SHA-256 CertID），供上层通过 HTTP 等传输发送。
pub fn buildOcspRequest(allocator: std.mem.Allocator, leaf: Parsed, issuer: Parsed) ![]u8 {
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var issuer_name_hash: [32]u8 = undefined;
    Sha256.hash(issuer.subject, &issuer_name_hash, .{});
    var issuer_key_hash: [32]u8 = undefined;
    Sha256.hash(issuer.public_key, &issuer_key_hash, .{});

    const hash_alg = try sha256Algorithm(allocator);
    defer allocator.free(hash_alg);
    const name_hash = try tlv(allocator, 0x04, &issuer_name_hash);
    defer allocator.free(name_hash);
    const key_hash = try tlv(allocator, 0x04, &issuer_key_hash);
    defer allocator.free(key_hash);
    const serial = try tlv(allocator, 0x02, leaf.serial);
    defer allocator.free(serial);
    const cert_id = try seq(allocator, &.{ hash_alg, name_hash, key_hash, serial });
    defer allocator.free(cert_id);
    const request = try seq(allocator, &.{cert_id});
    defer allocator.free(request);
    const request_list = try seq(allocator, &.{request});
    defer allocator.free(request_list);
    const tbs_request = try seq(allocator, &.{request_list});
    defer allocator.free(tbs_request);
    return seq(allocator, &.{tbs_request});
}

/// 校验 OCSPRequest 的 CertID 是否指向 leaf/issuer。
pub fn verifyOcspRequest(request_der: []const u8, leaf: Parsed, issuer: Parsed) !void {
    const outer = try readTlv(request_der);
    if (outer.tlv.tag != 0x30 or outer.rest.len != 0) return error.InvalidOcspRequest;
    const tbs = try readTlv(outer.tlv.content);
    if (tbs.tlv.tag != 0x30) return error.InvalidOcspRequest;
    var fields = tbs.tlv.content;
    var field = try readTlv(fields);
    if (field.tlv.tag == 0xa0) {
        fields = field.rest;
        field = try readTlv(fields);
    }
    if (field.tlv.tag == 0xa1) {
        fields = field.rest;
        field = try readTlv(fields);
    }
    if (field.tlv.tag != 0x30) return error.InvalidOcspRequest;
    const request = try readTlv(field.tlv.content);
    if (request.tlv.tag != 0x30) return error.InvalidOcspRequest;
    const cert_id = try readTlv(request.tlv.content);
    if (cert_id.tlv.tag != 0x30) return error.InvalidOcspRequest;
    const hash_alg = try readTlv(cert_id.tlv.content);
    if (hash_alg.tlv.tag != 0x30) return error.InvalidOcspRequest;
    const hash_oid = try readTlv(hash_alg.tlv.content);
    if (hash_oid.tlv.tag != 0x06 or !std.mem.eql(u8, hash_oid.tlv.content, &oid_sha256))
        return error.InvalidOcspRequest;
    const name_hash = try readTlv(hash_alg.rest);
    if (name_hash.tlv.tag != 0x04) return error.InvalidOcspRequest;
    const key_hash = try readTlv(name_hash.rest);
    if (key_hash.tlv.tag != 0x04) return error.InvalidOcspRequest;
    const serial = try readTlv(key_hash.rest);
    if (serial.tlv.tag != 0x02 or serial.rest.len != 0) return error.InvalidOcspRequest;

    const Sha256 = std.crypto.hash.sha2.Sha256;
    var expected_name: [32]u8 = undefined;
    Sha256.hash(issuer.subject, &expected_name, .{});
    var expected_key: [32]u8 = undefined;
    Sha256.hash(issuer.public_key, &expected_key, .{});
    if (!std.mem.eql(u8, name_hash.tlv.content, &expected_name) or
        !std.mem.eql(u8, key_hash.tlv.content, &expected_key) or
        !std.mem.eql(u8, serial.tlv.content, leaf.serial)) return error.OcspCertIdMismatch;
}

test "mldsa_cert: builds and verifies OCSP request CertID" {
    const allocator = std.testing.allocator;
    const hierarchy = try generateHierarchy(
        allocator,
        [_]u8{0xc1} ** 32,
        [_]u8{0xc2} ** 32,
        [_]u8{0xc3} ** 32,
        "root-ca",
        "intermediate-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(hierarchy.leaf_cert_der);
    defer allocator.free(hierarchy.intermediate_cert_der);
    defer allocator.free(hierarchy.root_cert_der);
    const leaf = try parse(hierarchy.leaf_cert_der);
    const intermediate = try parse(hierarchy.intermediate_cert_der);
    const request = try buildOcspRequest(allocator, leaf, intermediate);
    defer allocator.free(request);
    try verifyOcspRequest(request, leaf, intermediate);

    var wrong_leaf = leaf;
    wrong_leaf.serial = &[_]u8{0x7f};
    try std.testing.expectError(error.OcspCertIdMismatch, verifyOcspRequest(request, wrong_leaf, intermediate));
}
