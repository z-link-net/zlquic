// engine/ngtcp2/crypto.zig
// QUIC 数据面加密适配层 — 通过 CryptoProvider 接口委托 zlcore 执行实际加密
//
// 加密边界：
//   - 本文件不直接调用任何加密库（OpenSSL / Zig std.crypto 等）
//   - 所有 AEAD / HKDF / HP 操作通过 CryptoProvider 接口分发
//   - CryptoProvider 由 zlcore 实现，在引擎初始化时注入
//
// ngtcp2 回调适配：
//   - ngtcp2 要求 C ABI 回调函数，此处负责将 ngtcp2 回调参数
//     转换为 CryptoProvider 接口调用，再将结果写回 ngtcp2 期望的格式

const std = @import("std");
const binding = @import("binding.zig");
pub const c = binding.c;
const cp = @import("../../crypto_provider.zig");

/// 全局 CryptoProvider 实例（由 zlcore 在引擎初始化时设置）
/// ngtcp2 回调是 C ABI 函数，无法携带 Zig 上下文，因此使用全局变量
pub var global_crypto: ?cp.CryptoProvider = null;

/// 注册 CryptoProvider（由引擎初始化时调用）
pub fn setCryptoProvider(provider: cp.CryptoProvider) void {
    global_crypto = provider;
}

// ============================================================================
// ngtcp2 回调实现 — 通过 CryptoProvider 接口委托 zlcore
// ============================================================================

/// encryptCallback: 通过 CryptoProvider 执行 AEAD 加密
///
/// ngtcp2 期望：密文写入 dest，16 字节 Tag 追加在密文后面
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
    if (aead_ctx == null or aead_ctx.*.native_handle == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;
    if (aead != null) {} // ngtcp2 传入的 AEAD 参数描述符，CryptoProvider 自带算法选择
    const provider = global_crypto orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // native_handle 存储的是 CryptoProvider.AeadCtx（通过 @intFromPtr 转换）
    const aead_context: cp.AeadCtx = @ptrFromInt(@intFromPtr(aead_ctx.*.native_handle));

    const out_slice = dest[0 .. plaintextlen + cp.TAG_LEN];
    const pt_slice = plaintext[0..plaintextlen];
    const aad_slice = if (adlen > 0) ad[0..adlen] else &[_]u8{};
    const nonce_slice = nonce[0..noncelen];

    const written = provider.aeadEncrypt(aead_context, out_slice, pt_slice, aad_slice, nonce_slice) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    _ = written;
    return 0;
}

/// decryptCallback: 通过 CryptoProvider 执行 AEAD 解密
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
    if (aead != null) {}
    if (ciphertextlen < cp.TAG_LEN) return c.NGTCP2_ERR_DECRYPT;
    if (aead_ctx == null or aead_ctx.*.native_handle == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const provider = global_crypto orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;

    const aead_context: cp.AeadCtx = @ptrFromInt(@intFromPtr(aead_ctx.*.native_handle));

    const plaintext_len = ciphertextlen - cp.TAG_LEN;
    const out_slice = dest[0..plaintext_len];
    const ct_slice = ciphertext[0..ciphertextlen];
    const aad_slice = if (adlen > 0) ad[0..adlen] else &[_]u8{};
    const nonce_slice = nonce[0..noncelen];

    _ = provider.aeadDecrypt(aead_context, out_slice, ct_slice, aad_slice, nonce_slice) catch return c.NGTCP2_ERR_DECRYPT;
    return 0;
}

/// hpMaskCallback: 通过 CryptoProvider 生成 Header Protection 掩码
pub fn hpMaskCallback(
    dest: [*c]u8,
    hp: [*c]const c.ngtcp2_crypto_cipher,
    hp_ctx: [*c]const c.ngtcp2_crypto_cipher_ctx,
    sample: [*c]const u8,
) callconv(.c) c_int {
    _ = hp;
    if (hp_ctx == null or hp_ctx.*.native_handle == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const provider = global_crypto orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;

    const hp_context: cp.HpCtx = @ptrFromInt(@intFromPtr(hp_ctx.*.native_handle));

    var mask: [5]u8 = undefined;
    provider.hpMask(hp_context, sample[0..16], &mask) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    @memcpy(dest[0..5], &mask);
    return 0;
}

/// deleteCryptoAeadCtxCallback: 通过 CryptoProvider 销毁 AEAD 上下文
pub fn deleteCryptoAeadCtxCallback(
    conn: ?*c.ngtcp2_conn,
    aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = user_data;
    const provider = global_crypto orelse return;
    if (aead_ctx != null and aead_ctx.*.native_handle != null) {
        const aead_context: cp.AeadCtx = @ptrFromInt(@intFromPtr(aead_ctx.*.native_handle));
        provider.aeadDestroy(aead_context);
        aead_ctx.*.native_handle = null;
    }
}

/// deleteCryptoCipherCtxCallback: 通过 CryptoProvider 销毁 HP 上下文
pub fn deleteCryptoCipherCtxCallback(
    conn: ?*c.ngtcp2_conn,
    cipher_ctx: [*c]c.ngtcp2_crypto_cipher_ctx,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = user_data;
    const provider = global_crypto orelse return;
    if (cipher_ctx != null and cipher_ctx.*.native_handle != null) {
        const hp_context: cp.HpCtx = @ptrFromInt(@intFromPtr(cipher_ctx.*.native_handle));
        provider.hpDestroy(hp_context);
        cipher_ctx.*.native_handle = null;
    }
}

// ============================================================================
// 辅助函数：创建 ngtcp2 格式的加密上下文
// ============================================================================

/// 通过 CryptoProvider 创建 AEAD 上下文，返回 ngtcp2 期望的 aead_ctx 结构
pub fn createAeadCtx(
    provider: cp.CryptoProvider,
    key: []const u8,
    is_encrypt: bool,
) ?c.ngtcp2_crypto_aead_ctx {
    _ = is_encrypt; // AEAD 上下文通常不区分加解密方向
    const ctx = provider.aeadCreate(.aes_128_gcm, key, &[_]u8{0} ** 12) catch return null;
    return c.ngtcp2_crypto_aead_ctx{
        .native_handle = @ptrFromInt(@intFromPtr(ctx)),
    };
}

/// 通过 CryptoProvider 创建 HP 上下文，返回 ngtcp2 期望的 cipher_ctx 结构
pub fn createHpCtx(
    provider: cp.CryptoProvider,
    hp_key: []const u8,
) ?c.ngtcp2_crypto_cipher_ctx {
    const ctx = provider.hpCreate(hp_key) catch return null;
    return c.ngtcp2_crypto_cipher_ctx{
        .native_handle = @ptrFromInt(@intFromPtr(ctx)),
    };
}
