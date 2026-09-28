// engine/ngtcp2/crypto.zig
// QUIC 数据面加密、AEAD、Header Protection 与 Initial 密钥派生（RFC 9001）
const std = @import("std");
const binding = @import("binding.zig");
const c = binding.c;

/// RFC 9001 Section 5.2: QUIC v1 Initial Salt
pub const QUIC_V1_INITIAL_SALT = [_]u8{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
    0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
};

pub const TAG_LEN: usize = 16;
pub const IV_LEN: usize = 12;
pub const KEY_LEN_128: usize = 16;

/// RFC 8446 / RFC 9001: HKDF-Expand-Label
pub fn hkdfExpandLabel(
    out: []u8,
    secret: [32]u8,
    label: []const u8,
    context: []const u8,
) void {
    // HkdfLabel struct:
    // uint16 length
    // opaque label<7..255> = "tls13 " + Label
    // opaque context<0..255> = Context
    var hkdf_label: [512]u8 = undefined;
    std.mem.writeInt(u16, hkdf_label[0..2], @intCast(out.len), .big);

    const full_label_len: u8 = @intCast(6 + label.len);
    hkdf_label[2] = full_label_len;
    @memcpy(hkdf_label[3..9], "tls13 ");
    @memcpy(hkdf_label[9 .. 9 + label.len], label);

    const ctx_offset = 9 + label.len;
    hkdf_label[ctx_offset] = @intCast(context.len);
    if (context.len > 0) {
        @memcpy(hkdf_label[ctx_offset + 1 .. ctx_offset + 1 + context.len], context);
    }

    const info = hkdf_label[0 .. ctx_offset + 1 + context.len];
    std.crypto.kdf.hkdf.HkdfSha256.expand(out, info, secret);
}

pub const InitialSecrets = struct {
    client_key: [16]u8,
    client_iv: [12]u8,
    client_hp: [16]u8,
    server_key: [16]u8,
    server_iv: [12]u8,
    server_hp: [16]u8,
};

/// RFC 9001 Section 5.2: 派生 Initial 报文保护密钥套件
pub fn deriveInitialSecrets(dcid: []const u8) InitialSecrets {
    // 1. initial_secret = HKDF-Extract(salt, dcid)
    const initial_secret = std.crypto.kdf.hkdf.HkdfSha256.extract(&QUIC_V1_INITIAL_SALT, dcid);

    // 2. client_initial_secret & server_initial_secret
    var client_secret: [32]u8 = undefined;
    var server_secret: [32]u8 = undefined;
    hkdfExpandLabel(&client_secret, initial_secret, "client in", "");
    hkdfExpandLabel(&server_secret, initial_secret, "server in", "");

    var result: InitialSecrets = undefined;

    // 3. Client Key, IV, HP
    hkdfExpandLabel(&result.client_key, client_secret, "quic key", "");
    hkdfExpandLabel(&result.client_iv, client_secret, "quic iv", "");
    hkdfExpandLabel(&result.client_hp, client_secret, "quic hp", "");

    // 4. Server Key, IV, HP
    hkdfExpandLabel(&result.server_key, server_secret, "quic key", "");
    hkdfExpandLabel(&result.server_iv, server_secret, "quic iv", "");
    hkdfExpandLabel(&result.server_hp, server_secret, "quic hp", "");

    return result;
}

/// 创建 AES-128-GCM 加解密上下文
pub fn createAeadCtx(key: []const u8, is_encrypt: bool) ?*c.EVP_CIPHER_CTX {
    const ctx = c.EVP_CIPHER_CTX_new() orelse return null;
    const cipher = c.EVP_aes_128_gcm();

    const rv = if (is_encrypt)
        c.EVP_EncryptInit_ex(ctx, cipher, null, key.ptr, null)
    else
        c.EVP_DecryptInit_ex(ctx, cipher, null, key.ptr, null);

    if (rv != 1) {
        c.EVP_CIPHER_CTX_free(ctx);
        return null;
    }
    return ctx;
}

/// 创建 Header Protection (AES-128-ECB) 上下文
pub fn createHpCtx(hp_key: []const u8) ?*c.EVP_CIPHER_CTX {
    const ctx = c.EVP_CIPHER_CTX_new() orelse return null;
    const cipher = c.EVP_aes_128_ecb();

    if (c.EVP_EncryptInit_ex(ctx, cipher, null, hp_key.ptr, null) != 1) {
        c.EVP_CIPHER_CTX_free(ctx);
        return null;
    }
    return ctx;
}

// ============================================================================
// ngtcp2 回调函数实现
// ============================================================================

/// encryptCallback: 真实 AEAD 加密计算（填充密文并追加 16B 认证标签 Tag）
pub fn encryptCallback(
    dest: [*c]u8,
    aead: [*c]const c.ngtcp2_crypto_aead,
    aead_ctx: [*c]const c.ngtcp2_crypto_aead_ctx,
    plaintext: [*c]const u8,
    plaintextlen: usize,
    nonce: [*c]const u8,
    noncelen: usize,
    ad: [*c]const u8,
    adlen: usize,
) callconv(.c) c_int {
    _ = aead;
    _ = noncelen;
    if (aead_ctx == null or aead_ctx.*.native_handle == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const actx: *c.EVP_CIPHER_CTX = @ptrCast(@alignCast(aead_ctx.*.native_handle));

    // 设置 IV/nonce
    if (c.EVP_EncryptInit_ex(actx, null, null, null, nonce) != 1) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    // 设置关联数据 (AAD)
    var outlen: c_int = 0;
    if (adlen > 0) {
        if (c.EVP_EncryptUpdate(actx, null, &outlen, ad, @intCast(adlen)) != 1) {
            return c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    // 加密明文
    var total_len: usize = 0;
    if (plaintextlen > 0) {
        if (c.EVP_EncryptUpdate(actx, dest, &outlen, plaintext, @intCast(plaintextlen)) != 1) {
            return c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
        total_len += @intCast(outlen);
    }

    if (c.EVP_EncryptFinal_ex(actx, dest + total_len, &outlen) != 1) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    total_len += @intCast(outlen);

    // 获取并追加 AEAD Tag (16 字节)
    if (c.EVP_CIPHER_CTX_ctrl(actx, c.EVP_CTRL_AEAD_GET_TAG, TAG_LEN, dest + total_len) != 1) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    return 0;
}

/// decryptCallback: 真实 AEAD 解密计算与认证标签比对
pub fn decryptCallback(
    dest: [*c]u8,
    aead: [*c]const c.ngtcp2_crypto_aead,
    aead_ctx: [*c]const c.ngtcp2_crypto_aead_ctx,
    ciphertext: [*c]const u8,
    ciphertextlen: usize,
    nonce: [*c]const u8,
    noncelen: usize,
    ad: [*c]const u8,
    adlen: usize,
) callconv(.c) c_int {
    _ = aead;
    _ = noncelen;
    if (ciphertextlen < TAG_LEN) return c.NGTCP2_ERR_DECRYPT;
    if (aead_ctx == null or aead_ctx.*.native_handle == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const actx: *c.EVP_CIPHER_CTX = @ptrCast(@alignCast(aead_ctx.*.native_handle));

    const plaintextlen = ciphertextlen - TAG_LEN;
    const tag = ciphertext + plaintextlen;

    // 设置 IV/nonce
    if (c.EVP_DecryptInit_ex(actx, null, null, null, nonce) != 1) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    // 设置期望比对的 AEAD Tag
    if (c.EVP_CIPHER_CTX_ctrl(actx, c.EVP_CTRL_AEAD_SET_TAG, TAG_LEN, @constCast(tag)) != 1) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    // 设置关联数据 (AAD)
    var outlen: c_int = 0;
    if (adlen > 0) {
        if (c.EVP_DecryptUpdate(actx, null, &outlen, ad, @intCast(adlen)) != 1) {
            return c.NGTCP2_ERR_DECRYPT;
        }
    }

    // 解密密文
    var total_len: usize = 0;
    if (plaintextlen > 0) {
        if (c.EVP_DecryptUpdate(actx, dest, &outlen, ciphertext, @intCast(plaintextlen)) != 1) {
            return c.NGTCP2_ERR_DECRYPT;
        }
        total_len += @intCast(outlen);
    }

    // 最终认证 Tag
    if (c.EVP_DecryptFinal_ex(actx, dest + total_len, &outlen) != 1) {
        return c.NGTCP2_ERR_DECRYPT;
    }

    return 0;
}

/// hpMaskCallback: 使用 AES-ECB 真实加密 16 字节 Sample 生成 5 字节 Header Protection 掩码
pub fn hpMaskCallback(
    dest: [*c]u8,
    hp: [*c]const c.ngtcp2_crypto_cipher,
    hp_ctx: [*c]const c.ngtcp2_crypto_cipher_ctx,
    sample: [*c]const u8,
) callconv(.c) c_int {
    _ = hp;
    if (hp_ctx == null or hp_ctx.*.native_handle == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const ctx: *c.EVP_CIPHER_CTX = @ptrCast(@alignCast(hp_ctx.*.native_handle));

    var out: [16]u8 = undefined;
    var outlen: c_int = 0;
    if (c.EVP_EncryptUpdate(ctx, &out, &outlen, sample, 16) != 1) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    // 掩码为 5 字节
    @memcpy(dest[0..5], out[0..5]);
    return 0;
}

pub fn deleteCryptoAeadCtxCallback(
    conn: ?*c.ngtcp2_conn,
    aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = user_data;
    if (aead_ctx != null and aead_ctx.*.native_handle != null) {
        const actx: *c.EVP_CIPHER_CTX = @ptrCast(@alignCast(aead_ctx.*.native_handle));
        c.EVP_CIPHER_CTX_free(actx);
        aead_ctx.*.native_handle = null;
    }
}

pub fn deleteCryptoCipherCtxCallback(
    conn: ?*c.ngtcp2_conn,
    cipher_ctx: [*c]c.ngtcp2_crypto_cipher_ctx,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = user_data;
    if (cipher_ctx != null and cipher_ctx.*.native_handle != null) {
        const ctx: *c.EVP_CIPHER_CTX = @ptrCast(@alignCast(cipher_ctx.*.native_handle));
        c.EVP_CIPHER_CTX_free(ctx);
        cipher_ctx.*.native_handle = null;
    }
}

// ============================================================================
// 单元测试（使用 RFC 9001 Appendix A 标准测试向量校验）
// ============================================================================

test "RFC 9001 Appendix A: Initial Key Derivation Vector" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const sec = deriveInitialSecrets(&dcid);

    // Client Key Vector: 1f369613dd76d5467730efcbe3b1a22d
    const exp_client_key = [_]u8{
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
        0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d,
    };
    try std.testing.expectEqualSlices(u8, &exp_client_key, &sec.client_key);

    // Client IV Vector: fa044b2f42a3fd3b46fb255c
    const exp_client_iv = [_]u8{
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b,
        0x46, 0xfb, 0x25, 0x5c,
    };
    try std.testing.expectEqualSlices(u8, &exp_client_iv, &sec.client_iv);

    // Client HP Vector: 9f50449e04a0e810283a1e9933adedd2
    const exp_client_hp = [_]u8{
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10,
        0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2,
    };
    try std.testing.expectEqualSlices(u8, &exp_client_hp, &sec.client_hp);

    // Server Key Vector: cf3a5331653c364c88f0f379b6067e37
    const exp_server_key = [_]u8{
        0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c,
        0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37,
    };
    try std.testing.expectEqualSlices(u8, &exp_server_key, &sec.server_key);

    // Server IV Vector: 0ac1493ca1905853b0bba03e
    const exp_server_iv = [_]u8{
        0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53,
        0xb0, 0xbb, 0xa0, 0x3e,
    };
    try std.testing.expectEqualSlices(u8, &exp_server_iv, &sec.server_iv);

    // Server HP Vector: c206b8d9b9f0f37644430b490eeaa314
    const exp_server_hp = [_]u8{
        0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76,
        0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3, 0x14,
    };
    try std.testing.expectEqualSlices(u8, &exp_server_hp, &sec.server_hp);
}

test "OpenSSL AEAD Encrypt and Decrypt Round-Trip" {
    const key = [_]u8{ 0x42 } ** 16;
    const iv = [_]u8{ 0x01 } ** 12;
    const ad = "quic_header_aad";
    const plaintext = "ping pong payload 1234567890";

    const enc_ctx = createAeadCtx(&key, true).?;
    defer c.EVP_CIPHER_CTX_free(enc_ctx);

    const dec_ctx = createAeadCtx(&key, false).?;
    defer c.EVP_CIPHER_CTX_free(dec_ctx);

    var aead_enc_wrap = c.ngtcp2_crypto_aead_ctx{ .native_handle = enc_ctx };
    var aead_dec_wrap = c.ngtcp2_crypto_aead_ctx{ .native_handle = dec_ctx };

    var ciphertext: [128]u8 = undefined;
    const enc_res = encryptCallback(
        &ciphertext,
        null,
        &aead_enc_wrap,
        plaintext.ptr,
        plaintext.len,
        &iv,
        iv.len,
        ad.ptr,
        ad.len,
    );
    try std.testing.expectEqual(@as(c_int, 0), enc_res);

    const ciphertext_len = plaintext.len + TAG_LEN;

    var decrypted: [128]u8 = undefined;
    const dec_res = decryptCallback(
        &decrypted,
        null,
        &aead_dec_wrap,
        &ciphertext,
        ciphertext_len,
        &iv,
        iv.len,
        ad.ptr,
        ad.len,
    );
    try std.testing.expectEqual(@as(c_int, 0), dec_res);
    try std.testing.expectEqualStrings(plaintext, decrypted[0..plaintext.len]);
}

test "OpenSSL Header Protection Mask Generation" {
    const hp_key = [_]u8{ 0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2 };
    const sample = [_]u8{ 0xd1, 0xb3, 0x76, 0x5b, 0xa2, 0xa6, 0xbb, 0xee, 0x59, 0x0b, 0x04, 0x8a, 0x3f, 0x21, 0x00, 0x85 };

    const hp_ctx = createHpCtx(&hp_key).?;
    defer c.EVP_CIPHER_CTX_free(hp_ctx);

    var hp_wrap = c.ngtcp2_crypto_cipher_ctx{ .native_handle = hp_ctx };
    var mask: [5]u8 = undefined;
    const res = hpMaskCallback(&mask, null, &hp_wrap, &sample);
    try std.testing.expectEqual(@as(c_int, 0), res);

    // 确保掩码不是全 0
    var all_zero: bool = true;
    for (mask) |b| {
        if (b != 0) all_zero = false;
    }
    try std.testing.expect(!all_zero);
}
