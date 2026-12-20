const std = @import("std");
const Certificate = std.crypto.Certificate;

pub const Purpose = enum { server_auth, client_auth };

pub const Error = error{
    InvalidCertificate,
    CertificateNotCertificateAuthority,
    CertificateKeyUsageInvalid,
    CertificatePathLengthExceeded,
    CertificateExtKeyUsageInvalid,
    CertificateWeakSignatureAlgorithm,
};

const Tlv = struct {
    tag: u8,
    content: []const u8,
};

const BasicConstraints = struct {
    is_ca: bool,
    path_len: ?usize,
};

const ExtensionInfo = struct {
    basic_constraints: ?BasicConstraints = null,
    key_usage_present: bool = false,
    key_cert_sign: bool = false,
    eku_present: bool = false,
    eku_server_auth: bool = false,
    eku_client_auth: bool = false,
    eku_any: bool = false,
};

const oid_basic_constraints = [_]u8{ 0x55, 0x1D, 0x13 };
const oid_key_usage = [_]u8{ 0x55, 0x1D, 0x0F };
const oid_ext_key_usage = [_]u8{ 0x55, 0x1D, 0x25 };
const oid_eku_any = [_]u8{ 0x55, 0x1D, 0x25, 0x00 };
const oid_eku_server_auth = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
const oid_eku_client_auth = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };

fn readTlv(bytes: []const u8, pos: *usize) Error!Tlv {
    if (pos.* >= bytes.len) return error.InvalidCertificate;
    const tag = bytes[pos.*];
    if ((tag & 0x1F) == 0x1F) return error.InvalidCertificate;
    pos.* += 1;
    if (pos.* >= bytes.len) return error.InvalidCertificate;
    const first_len = bytes[pos.*];
    pos.* += 1;
    var len: usize = first_len;
    if ((first_len & 0x80) != 0) {
        const n = first_len & 0x7F;
        if (n == 0 or n > 4 or bytes.len - pos.* < n) return error.InvalidCertificate;
        len = 0;
        var i: usize = 0;
        while (i < n) : (i += 1) {
            len = (len << 8) | bytes[pos.*];
            pos.* += 1;
        }
        if (len < 128) return error.InvalidCertificate;
    }
    if (len > bytes.len - pos.*) return error.InvalidCertificate;
    const start = pos.*;
    pos.* += len;
    return .{ .tag = tag, .content = bytes[start..pos.*] };
}

fn parsePathLen(bytes: []const u8) Error!usize {
    if (bytes.len == 0 or bytes.len > @sizeOf(usize)) return error.InvalidCertificate;
    if ((bytes[0] & 0x80) != 0) return error.InvalidCertificate;
    var value: usize = 0;
    const max = std.math.maxInt(usize);
    for (bytes) |byte| {
        if (value > (max - @as(usize, byte)) / 256) return error.InvalidCertificate;
        value = value * 256 + byte;
    }
    return value;
}

fn parseBasicConstraints(value: []const u8) Error!BasicConstraints {
    var pos: usize = 0;
    const seq = try readTlv(value, &pos);
    if (seq.tag != 0x30 or pos != value.len) return error.InvalidCertificate;
    var inner: usize = 0;
    var is_ca = false;
    var path_len: ?usize = null;
    if (inner < seq.content.len) {
        const first = try readTlv(seq.content, &inner);
        switch (first.tag) {
            0x01 => {
                if (first.content.len != 1) return error.InvalidCertificate;
                is_ca = first.content[0] != 0;
            },
            0x02 => {
                path_len = try parsePathLen(first.content);
            },
            else => return error.InvalidCertificate,
        }
        if (path_len == null and inner < seq.content.len) {
            const second = try readTlv(seq.content, &inner);
            if (second.tag != 0x02) return error.InvalidCertificate;
            path_len = try parsePathLen(second.content);
        }
        if (inner != seq.content.len) return error.InvalidCertificate;
    }
    if (path_len != null and !is_ca) return error.InvalidCertificate;
    return .{ .is_ca = is_ca, .path_len = path_len };
}

fn parseKeyUsage(value: []const u8) Error!bool {
    var pos: usize = 0;
    const bits = try readTlv(value, &pos);
    if (bits.tag != 0x03 or pos != value.len or bits.content.len < 2) return error.InvalidCertificate;
    const unused = bits.content[0];
    if (unused > 7) return error.InvalidCertificate;
    const data = bits.content[1..];
    const total_bits = data.len * 8 - unused;
    if (total_bits <= 5) return false;
    return (data[0] & 0x04) != 0;
}

fn parseExtKeyUsage(value: []const u8, info: *ExtensionInfo) Error!void {
    var pos: usize = 0;
    const seq = try readTlv(value, &pos);
    if (seq.tag != 0x30 or pos != value.len) return error.InvalidCertificate;
    var inner: usize = 0;
    var count: usize = 0;
    while (inner < seq.content.len) {
        const oid = try readTlv(seq.content, &inner);
        if (oid.tag != 0x06 or oid.content.len == 0) return error.InvalidCertificate;
        count += 1;
        if (std.mem.eql(u8, oid.content, &oid_eku_server_auth)) {
            info.eku_server_auth = true;
        } else if (std.mem.eql(u8, oid.content, &oid_eku_client_auth)) {
            info.eku_client_auth = true;
        } else if (std.mem.eql(u8, oid.content, &oid_eku_any)) {
            info.eku_any = true;
        }
    }
    if (count == 0) return error.InvalidCertificate;
}

fn parseExtension(content: []const u8, info: *ExtensionInfo, seen_bc: *bool, seen_ku: *bool, seen_eku: *bool) Error!void {
    var inner: usize = 0;
    const oid = try readTlv(content, &inner);
    if (oid.tag != 0x06 or oid.content.len == 0) return error.InvalidCertificate;
    var value = try readTlv(content, &inner);
    if (value.tag == 0x01) {
        if (value.content.len != 1) return error.InvalidCertificate;
        value = try readTlv(content, &inner);
    }
    if (value.tag != 0x04 or inner != content.len) return error.InvalidCertificate;

    if (std.mem.eql(u8, oid.content, &oid_basic_constraints)) {
        if (seen_bc.*) return error.InvalidCertificate;
        seen_bc.* = true;
        info.basic_constraints = try parseBasicConstraints(value.content);
    } else if (std.mem.eql(u8, oid.content, &oid_key_usage)) {
        if (seen_ku.*) return error.InvalidCertificate;
        seen_ku.* = true;
        info.key_usage_present = true;
        info.key_cert_sign = try parseKeyUsage(value.content);
    } else if (std.mem.eql(u8, oid.content, &oid_ext_key_usage)) {
        if (seen_eku.*) return error.InvalidCertificate;
        seen_eku.* = true;
        info.eku_present = true;
        try parseExtKeyUsage(value.content, info);
    }
}

fn parseExtensions(cert_der: []const u8) Error!ExtensionInfo {
    var outer_pos: usize = 0;
    const outer = try readTlv(cert_der, &outer_pos);
    if (outer.tag != 0x30 or outer_pos != cert_der.len) return error.InvalidCertificate;
    var p: usize = 0;
    const tbs = try readTlv(outer.content, &p);
    if (tbs.tag != 0x30) return error.InvalidCertificate;
    const sig_alg = try readTlv(outer.content, &p);
    if (sig_alg.tag != 0x30) return error.InvalidCertificate;
    const sig = try readTlv(outer.content, &p);
    if (sig.tag != 0x03 or p != outer.content.len) return error.InvalidCertificate;

    var tp: usize = 0;
    var field = try readTlv(tbs.content, &tp);
    if (field.tag == 0xA0) field = try readTlv(tbs.content, &tp);
    if (field.tag != 0x02) return error.InvalidCertificate;
    field = try readTlv(tbs.content, &tp);
    if (field.tag != 0x30) return error.InvalidCertificate;
    field = try readTlv(tbs.content, &tp);
    if (field.tag != 0x30) return error.InvalidCertificate;
    field = try readTlv(tbs.content, &tp);
    if (field.tag != 0x30) return error.InvalidCertificate;
    field = try readTlv(tbs.content, &tp);
    if (field.tag != 0x30) return error.InvalidCertificate;
    field = try readTlv(tbs.content, &tp);
    if (field.tag != 0x30) return error.InvalidCertificate;

    var info = ExtensionInfo{};
    var seen_bc = false;
    var seen_ku = false;
    var seen_eku = false;
    while (tp < tbs.content.len) {
        const opt = try readTlv(tbs.content, &tp);
        switch (opt.tag) {
            0x81, 0x82 => {},
            0xA3 => {
                var ep: usize = 0;
                const seq = try readTlv(opt.content, &ep);
                if (seq.tag != 0x30 or ep != opt.content.len) return error.InvalidCertificate;
                var xp: usize = 0;
                while (xp < seq.content.len) {
                    const ext = try readTlv(seq.content, &xp);
                    if (ext.tag != 0x30) return error.InvalidCertificate;
                    try parseExtension(ext.content, &info, &seen_bc, &seen_ku, &seen_eku);
                }
            },
            else => return error.InvalidCertificate,
        }
    }
    return info;
}

const oid_sha256_rsa = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
const oid_sha384_rsa = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
const oid_sha512_rsa = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };
const oid_ecdsa_sha256 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
const oid_ecdsa_sha384 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
const oid_ecdsa_sha512 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 };
const oid_ed25519 = [_]u8{ 0x2B, 0x65, 0x70 };

fn validateSignatureAlgorithm(cert_der: []const u8) Error!void {
    var outer_pos: usize = 0;
    const outer = try readTlv(cert_der, &outer_pos);
    if (outer.tag != 0x30 or outer_pos != cert_der.len) return error.InvalidCertificate;
    var pos: usize = 0;
    _ = try readTlv(outer.content, &pos);
    const alg_seq = try readTlv(outer.content, &pos);
    if (alg_seq.tag != 0x30) return error.InvalidCertificate;
    var ap: usize = 0;
    const oid = try readTlv(alg_seq.content, &ap);
    if (oid.tag != 0x06 or oid.content.len == 0) return error.InvalidCertificate;
    const allowed = std.mem.eql(u8, oid.content, &oid_sha256_rsa) or
        std.mem.eql(u8, oid.content, &oid_sha384_rsa) or
        std.mem.eql(u8, oid.content, &oid_sha512_rsa) or
        std.mem.eql(u8, oid.content, &oid_ecdsa_sha256) or
        std.mem.eql(u8, oid.content, &oid_ecdsa_sha384) or
        std.mem.eql(u8, oid.content, &oid_ecdsa_sha512) or
        std.mem.eql(u8, oid.content, &oid_ed25519);
    if (!allowed) return error.CertificateWeakSignatureAlgorithm;
}

pub fn validateLeaf(cert_der: []const u8, purpose: Purpose) Error!void {
    try validateSignatureAlgorithm(cert_der);
    const info = try parseExtensions(cert_der);
    if (!info.eku_present) return;
    if (info.eku_any) return;
    const ok = switch (purpose) {
        .server_auth => info.eku_server_auth,
        .client_auth => info.eku_client_auth,
    };
    if (!ok) return error.CertificateExtKeyUsageInvalid;
}

pub fn validateIssuer(cert_der: []const u8, ca_below: usize) Error!void {
    try validateSignatureAlgorithm(cert_der);
    const info = try parseExtensions(cert_der);
    const bc = info.basic_constraints orelse return error.CertificateNotCertificateAuthority;
    if (!bc.is_ca) return error.CertificateNotCertificateAuthority;
    if (info.key_usage_present and !info.key_cert_sign) return error.CertificateKeyUsageInvalid;
    if (bc.path_len) |path_len| {
        if (path_len < ca_below) return error.CertificatePathLengthExceeded;
    }
}

pub fn validateBundleIssuer(
    bundle: *const Certificate.Bundle,
    last_der: []const u8,
    last: Certificate.Parsed,
    ca_below: usize,
) Error!void {
    const result = bundle.find(last.issuer()) orelse return error.CertificateNotCertificateAuthority;
    var pos: usize = result;
    const anchor_tlv = try readTlv(bundle.bytes.items, &pos);
    if (anchor_tlv.tag != 0x30) return error.InvalidCertificate;
    const anchor_der = bundle.bytes.items[result..pos];
    if (std.mem.eql(u8, anchor_der, last_der)) return;
    try validateIssuer(anchor_der, ca_below);
}

const ExtSpec = struct {
    oid: []const u8,
    value: []const u8,
};

const Buf = std.ArrayListUnmanaged(u8);

fn appendDerLen(list: *Buf, allocator: std.mem.Allocator, len: usize) !void {
    if (len < 128) {
        try list.append(allocator, @intCast(len));
        return;
    }
    var bytes: [4]u8 = undefined;
    var count: usize = 0;
    var value = len;
    while (value > 0) : (value >>= 8) {
        bytes[count] = @intCast(value & 0xFF);
        count += 1;
    }
    try list.append(allocator, @intCast(0x80 | count));
    var i = count;
    while (i > 0) {
        i -= 1;
        try list.append(allocator, bytes[i]);
    }
}

fn appendDerTlv(list: *Buf, allocator: std.mem.Allocator, tag: u8, content: []const u8) !void {
    try list.append(allocator, tag);
    try appendDerLen(list, allocator, content.len);
    try list.appendSlice(allocator, content);
}

const test_sha256_alg = [_]u8{ 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };

fn makeTestCert(allocator: std.mem.Allocator, specs: []const ExtSpec, with_extensions: bool) ![]u8 {
    return makeTestCertWithAlg(allocator, specs, with_extensions, &test_sha256_alg);
}

fn makeTestCertWithAlg(allocator: std.mem.Allocator, specs: []const ExtSpec, with_extensions: bool, sig_alg: []const u8) ![]u8 {
    var tbs: Buf = .empty;
    defer tbs.deinit(allocator);
    try tbs.appendSlice(allocator, &[_]u8{ 0xA0, 0x03, 0x02, 0x01, 0x02 });
    try tbs.appendSlice(allocator, &[_]u8{ 0x02, 0x01, 0x01 });
    try tbs.appendSlice(allocator, &[_]u8{ 0x30, 0x00 });
    try tbs.appendSlice(allocator, &[_]u8{ 0x30, 0x00 });
    try tbs.appendSlice(allocator, &[_]u8{ 0x30, 0x00 });
    try tbs.appendSlice(allocator, &[_]u8{ 0x30, 0x00 });
    try tbs.appendSlice(allocator, &[_]u8{ 0x30, 0x00 });
    if (with_extensions) {
        var seq: Buf = .empty;
        defer seq.deinit(allocator);
        for (specs) |spec| {
            var body: Buf = .empty;
            defer body.deinit(allocator);
            try appendDerTlv(&body, allocator, 0x06, spec.oid);
            try appendDerTlv(&body, allocator, 0x04, spec.value);
            try appendDerTlv(&seq, allocator, 0x30, body.items);
        }
        var wrapped: Buf = .empty;
        defer wrapped.deinit(allocator);
        try appendDerTlv(&wrapped, allocator, 0x30, seq.items);
        var ext_tag: Buf = .empty;
        defer ext_tag.deinit(allocator);
        try appendDerTlv(&ext_tag, allocator, 0xA3, wrapped.items);
        try tbs.appendSlice(allocator, ext_tag.items);
    }

    var cert: Buf = .empty;
    defer cert.deinit(allocator);
    var tbs_tlv: Buf = .empty;
    defer tbs_tlv.deinit(allocator);
    try appendDerTlv(&tbs_tlv, allocator, 0x30, tbs.items);
    try cert.appendSlice(allocator, tbs_tlv.items);
    try cert.appendSlice(allocator, sig_alg);
    try cert.appendSlice(allocator, &[_]u8{ 0x03, 0x01, 0x00 });
    var out: Buf = .empty;
    errdefer out.deinit(allocator);
    try appendDerTlv(&out, allocator, 0x30, cert.items);
    return out.toOwnedSlice(allocator);
}

test "x509_constraints: issuer requires CA=true and keyCertSign" {
    const alloc = std.testing.allocator;
    const bc_ca = [_]u8{ 0x30, 0x03, 0x01, 0x01, 0xFF };
    const bc_leaf = [_]u8{ 0x30, 0x00 };
    const ku_sign = [_]u8{ 0x03, 0x02, 0x02, 0x04 };
    const ku_dig = [_]u8{ 0x03, 0x02, 0x07, 0x80 };
    const bc_path0 = [_]u8{ 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00 };

    const ok_specs = [_]ExtSpec{
        .{ .oid = &oid_basic_constraints, .value = &bc_ca },
        .{ .oid = &oid_key_usage, .value = &ku_sign },
    };
    const ok_cert = try makeTestCert(alloc, &ok_specs, true);
    defer alloc.free(ok_cert);
    try validateIssuer(ok_cert, 1);

    const leaf_specs = [_]ExtSpec{.{ .oid = &oid_basic_constraints, .value = &bc_leaf }};
    const leaf_cert = try makeTestCert(alloc, &leaf_specs, true);
    defer alloc.free(leaf_cert);
    try std.testing.expectError(error.CertificateNotCertificateAuthority, validateIssuer(leaf_cert, 0));

    const no_sign_specs = [_]ExtSpec{
        .{ .oid = &oid_basic_constraints, .value = &bc_ca },
        .{ .oid = &oid_key_usage, .value = &ku_dig },
    };
    const no_sign_cert = try makeTestCert(alloc, &no_sign_specs, true);
    defer alloc.free(no_sign_cert);
    try std.testing.expectError(error.CertificateKeyUsageInvalid, validateIssuer(no_sign_cert, 0));

    const path_specs = [_]ExtSpec{.{ .oid = &oid_basic_constraints, .value = &bc_path0 }};
    const path_cert = try makeTestCert(alloc, &path_specs, true);
    defer alloc.free(path_cert);
    try validateIssuer(path_cert, 0);
    try std.testing.expectError(error.CertificatePathLengthExceeded, validateIssuer(path_cert, 1));

    const no_ext_cert = try makeTestCert(alloc, &.{}, false);
    defer alloc.free(no_ext_cert);
    try std.testing.expectError(error.CertificateNotCertificateAuthority, validateIssuer(no_ext_cert, 0));
}

test "x509_constraints: leaf EKU is enforced by purpose" {
    const alloc = std.testing.allocator;
    const eku_server = [_]u8{ 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
    const eku_client = [_]u8{ 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
    const eku_both = [_]u8{
        0x30, 0x14,
        0x06, 0x08,
        0x2B, 0x06,
        0x01, 0x05,
        0x05, 0x07,
        0x03, 0x01,
        0x06, 0x08,
        0x2B, 0x06,
        0x01, 0x05,
        0x05, 0x07,
        0x03, 0x02,
    };
    const server_specs = [_]ExtSpec{.{ .oid = &oid_ext_key_usage, .value = &eku_server }};
    const server_cert = try makeTestCert(alloc, &server_specs, true);
    defer alloc.free(server_cert);
    try validateLeaf(server_cert, .server_auth);
    try std.testing.expectError(error.CertificateExtKeyUsageInvalid, validateLeaf(server_cert, .client_auth));

    const client_specs = [_]ExtSpec{.{ .oid = &oid_ext_key_usage, .value = &eku_client }};
    const client_cert = try makeTestCert(alloc, &client_specs, true);
    defer alloc.free(client_cert);
    try validateLeaf(client_cert, .client_auth);
    try std.testing.expectError(error.CertificateExtKeyUsageInvalid, validateLeaf(client_cert, .server_auth));

    const both_specs = [_]ExtSpec{.{ .oid = &oid_ext_key_usage, .value = &eku_both }};
    const both_cert = try makeTestCert(alloc, &both_specs, true);
    defer alloc.free(both_cert);
    try validateLeaf(both_cert, .server_auth);
    try validateLeaf(both_cert, .client_auth);

    const no_eku_cert = try makeTestCert(alloc, &.{}, false);
    defer alloc.free(no_eku_cert);
    try validateLeaf(no_eku_cert, .server_auth);
    try validateLeaf(no_eku_cert, .client_auth);
}

test "x509_constraints: weak SHA-1/RSA signature algorithms are rejected" {
    const alloc = std.testing.allocator;
    const sha1_alg = [_]u8{ 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05 };
    const weak_leaf = try makeTestCertWithAlg(alloc, &.{}, false, &sha1_alg);
    defer alloc.free(weak_leaf);
    try std.testing.expectError(error.CertificateWeakSignatureAlgorithm, validateLeaf(weak_leaf, .server_auth));
    try std.testing.expectError(error.CertificateWeakSignatureAlgorithm, validateIssuer(weak_leaf, 0));

    const sha224_alg = [_]u8{ 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0E };
    const weak224 = try makeTestCertWithAlg(alloc, &.{}, false, &sha224_alg);
    defer alloc.free(weak224);
    try std.testing.expectError(error.CertificateWeakSignatureAlgorithm, validateLeaf(weak224, .server_auth));
}
