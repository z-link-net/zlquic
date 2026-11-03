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
//
// L-1 修复：encryptCallback/decryptCallback/hpMaskCallback 不再依赖 global_crypto 全局变量。
//   ngtcp2 encrypt/decrypt/hp_mask 回调签名不传 user_data，且 ngtcp2 无 get_user_data API。
//   方案：将 CryptoProvider 与 AeadCtx/HpCtx 打包到 AeadCtxWrapper/HPCtxWrapper 结构体中，
//   通过 native_handle 指针传递，回调从 native_handle 获取包装结构体再获取 CryptoProvider。

const std = @import("std");
const binding = @import("binding.zig");
pub const c = binding.c;
const cp = @import("../../crypto_provider.zig");

/// AEAD 上下文包装结构体：同时持有 CryptoProvider 和底层 AeadCtx
/// 通过 native_handle 指针传递给 ngtcp2，回调从中提取 provider
pub const AeadCtxWrapper = struct {
    provider: cp.CryptoProvider,
    aead_ctx: cp.AeadCtx,
};

/// HP 上下文包装结构体：同时持有 CryptoProvider 和底层 HpCtx
pub const HpCtxWrapper = struct {
    provider: cp.CryptoProvider,
    hp_ctx: cp.HpCtx,
};

// ============================================================================
// ngtcp2 回调实现 — 通过 CryptoProvider 接口委托 zlcore
// ============================================================================

/// encryptCallback: 通过 CryptoProvider 执行 AEAD 加密
///
/// ngtcp2 期望：密文写入 dest，16 字节 Tag 追加在密文后面
///
/// L-1 修复：从 aead_ctx.native_handle 获取 AeadCtxWrapper，从中提取 CryptoProvider，
/// 不再依赖 global_crypto 全局变量。native_handle 由 createAeadCtx 创建。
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
    std.log.warn("[CB_ENTRY] encryptCallback ptlen={}", .{plaintextlen});
    if (aead_ctx == null or aead_ctx.*.native_handle == null) {
        std.log.warn("[DEBUG_CB_FAIL] encryptCallback aead_ctx is null", .{});
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (aead != null) {} // ngtcp2 传入的 AEAD 参数描述符，CryptoProvider 自带算法选择

    // L-1: 从 native_handle 提取 AeadCtxWrapper，获取 CryptoProvider
    const wrapper: *AeadCtxWrapper = @ptrCast(@alignCast(aead_ctx.*.native_handle));
    const provider = wrapper.provider;
    const aead_context = wrapper.aead_ctx;

    const out_slice = dest[0 .. plaintextlen + cp.TAG_LEN];
    const pt_slice = plaintext[0..plaintextlen];
    const aad_slice = if (adlen > 0) ad[0..adlen] else &[_]u8{};
    const nonce_slice = nonce[0..noncelen];

    _ = provider.aeadEncrypt(aead_context, out_slice, pt_slice, aad_slice, nonce_slice) catch |err| {
        std.log.warn("[DEBUG_CB_FAIL] encryptCallback failed: {any}", .{err});
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    };
    return 0;
}

/// decryptCallback: 通过 CryptoProvider 执行 AEAD 解密
///
/// L-1 修复：从 aead_ctx.native_handle 获取 AeadCtxWrapper，从中提取 CryptoProvider。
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
    std.log.warn("[CB_ENTRY] decryptCallback ctlen={}", .{ciphertextlen});
    if (aead != null) {}
    if (ciphertextlen < cp.TAG_LEN) return c.NGTCP2_ERR_DECRYPT;
    if (aead_ctx == null or aead_ctx.*.native_handle == null) {
        std.log.warn("[DEBUG_CB_FAIL] decryptCallback aead_ctx is null", .{});
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    // L-1: 从 native_handle 提取 AeadCtxWrapper，获取 CryptoProvider
    const wrapper: *AeadCtxWrapper = @ptrCast(@alignCast(aead_ctx.*.native_handle));
    const provider = wrapper.provider;
    const aead_context = wrapper.aead_ctx;

    const plaintext_len = ciphertextlen - cp.TAG_LEN;
    const out_slice = dest[0..plaintext_len];
    const ct_slice = ciphertext[0..ciphertextlen];
    const aad_slice = if (adlen > 0) ad[0..adlen] else &[_]u8{};
    const nonce_slice = nonce[0..noncelen];

    _ = provider.aeadDecrypt(aead_context, out_slice, ct_slice, aad_slice, nonce_slice) catch return c.NGTCP2_ERR_DECRYPT;
    return 0;
}

/// hpMaskCallback: 通过 CryptoProvider 生成 Header Protection 掩码
///
/// L-1 修复：从 hp_ctx.native_handle 获取 HpCtxWrapper，从中提取 CryptoProvider。
pub fn hpMaskCallback(
    dest: [*c]u8,
    hp: [*c]const c.ngtcp2_crypto_cipher,
    hp_ctx: [*c]const c.ngtcp2_crypto_cipher_ctx,
    sample: [*c]const u8,
) callconv(.c) c_int {
    std.log.warn("[CB_ENTRY] hpMaskCallback", .{});
    _ = hp;
    if (hp_ctx == null or hp_ctx.*.native_handle == null) {
        std.log.warn("[DEBUG_CB_FAIL] hpMaskCallback null native_handle", .{});
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    // L-1: 从 native_handle 提取 HpCtxWrapper，获取 CryptoProvider
    const wrapper: *HpCtxWrapper = @ptrCast(@alignCast(hp_ctx.*.native_handle));
    const provider = wrapper.provider;
    const hp_context = wrapper.hp_ctx;

    var mask: [5]u8 = undefined;
    provider.hpMask(hp_context, sample[0..16], &mask) catch |err| {
        std.log.warn("[DEBUG_CB_FAIL] hpMaskCallback hpMask failed: {any}", .{err});
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    };
    @memcpy(dest[0..5], &mask);
    return 0;
}

/// deleteCryptoAeadCtxCallback: 通过 CryptoProvider 销毁 AEAD 上下文
/// 同时释放 AeadCtxWrapper 包装结构体
pub fn deleteCryptoAeadCtxCallback(
    conn: ?*c.ngtcp2_conn,
    aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = user_data;
    if (aead_ctx == null or aead_ctx.*.native_handle == null) return;

    // L-1: native_handle 指向 AeadCtxWrapper，需要先销毁 AeadCtx 再释放 wrapper
    const wrapper: *AeadCtxWrapper = @ptrCast(@alignCast(aead_ctx.*.native_handle));
    wrapper.provider.aeadDestroy(wrapper.aead_ctx);

    // 与 createAeadCtxAlgo 严格配对：该 wrapper 由 c_malloc 分配（ngtcp2 的
    // delete_crypto_aead_ctx 回调拿不到 Zig allocator，故整条生命周期只用 C 堆），
    // 这里用 free 释放。分配/释放实现只允许成对修改，混用 Zig allocator 会破坏堆一致性。
    c_free(@ptrCast(wrapper));
    aead_ctx.*.native_handle = null;
}

/// deleteCryptoCipherCtxCallback: 通过 CryptoProvider 销毁 HP 上下文
/// 同时释放 HpCtxWrapper 包装结构体
pub fn deleteCryptoCipherCtxCallback(
    conn: ?*c.ngtcp2_conn,
    cipher_ctx: [*c]c.ngtcp2_crypto_cipher_ctx,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = user_data;
    if (cipher_ctx == null or cipher_ctx.*.native_handle == null) return;

    // L-1: native_handle 指向 HpCtxWrapper
    const wrapper: *HpCtxWrapper = @ptrCast(@alignCast(cipher_ctx.*.native_handle));
    wrapper.provider.hpDestroy(wrapper.hp_ctx);

    c_free(@ptrCast(wrapper));
    cipher_ctx.*.native_handle = null;
}

/// C stdlib free（用于回调中释放 wrapper，因为回调没有 Zig allocator）
extern "c" fn free(ptr: ?*anyopaque) void;

fn c_free(ptr: ?*anyopaque) void {
    free(ptr);
}

// ============================================================================
// 辅助函数：创建 ngtcp2 格式的加密上下文
// ============================================================================

/// 通过 CryptoProvider 创建 AEAD 上下文，返回 ngtcp2 期望的 aead_ctx 结构
/// L-1: 将 CryptoProvider 和 AeadCtx 打包到 AeadCtxWrapper 中，
///       通过 native_handle 传递给 ngtcp2，回调从中提取 provider
/// 3-arg 兼容 shim：默认 AES-128-GCM（RFC 9001 §5.2 Initial 密钥固定）
/// 保留 zlbench 等下游按旧签名调用；新代码应使用 createAeadCtxAlgo。
pub fn createAeadCtx(
    provider: cp.CryptoProvider,
    key: []const u8,
    is_encrypt: bool,
) ?c.ngtcp2_crypto_aead_ctx {
    return createAeadCtxAlgo(provider, key, is_encrypt, .aes_128_gcm);
}

/// 4-arg 主 API：显式指定 AEAD 算法；严格按 key.len 与 algo 校验，不匹配 fail-closed。
pub fn createAeadCtxAlgo(
    provider: cp.CryptoProvider,
    key: []const u8,
    is_encrypt: bool,
    algo: cp.AeadAlgorithm,
) ?c.ngtcp2_crypto_aead_ctx {
    _ = is_encrypt; // AEAD 上下文通常不区分加解密方向
    // 严格校验算法与密钥长度配对；不匹配直接 fail-closed，防止协商出 AES-256 却用 16B key
    const expect_len: usize = switch (algo) {
        .aes_128_gcm => 16,
        .aes_256_gcm => 32,
        .chacha20_poly1305 => 32,
    };
    if (key.len != expect_len) return null;
    const aead_ctx = provider.aeadCreate(algo, key, &[_]u8{0} ** 12) catch return null;

    // 分配 wrapper（使用 C malloc，因为 deleteCryptoAeadCtxCallback 回调中没有 Zig allocator）
    const wrapper_ptr: ?*AeadCtxWrapper = @ptrCast(@alignCast(c_malloc(@sizeOf(AeadCtxWrapper))));
    if (wrapper_ptr == null) {
        provider.aeadDestroy(aead_ctx);
        return null;
    }
    wrapper_ptr.?.* = .{
        .provider = provider,
        .aead_ctx = aead_ctx,
    };

    return c.ngtcp2_crypto_aead_ctx{
        .native_handle = @ptrCast(wrapper_ptr),
    };
}

/// 通过 CryptoProvider 创建 HP 上下文，返回 ngtcp2 期望的 cipher_ctx 结构
/// L-1: 将 CryptoProvider 和 HpCtx 打包到 HpCtxWrapper 中
pub fn createHpCtx(
    provider: cp.CryptoProvider,
    hp_key: []const u8,
) ?c.ngtcp2_crypto_cipher_ctx {
    const hp_ctx = provider.hpCreate(hp_key) catch return null;

    // 分配 wrapper（使用 C malloc，因为 deleteCryptoCipherCtxCallback 回调中没有 Zig allocator）
    const wrapper_ptr: ?*HpCtxWrapper = @ptrCast(@alignCast(c_malloc(@sizeOf(HpCtxWrapper))));
    if (wrapper_ptr == null) {
        provider.hpDestroy(hp_ctx);
        return null;
    }
    wrapper_ptr.?.* = .{
        .provider = provider,
        .hp_ctx = hp_ctx,
    };

    return c.ngtcp2_crypto_cipher_ctx{
        .native_handle = @ptrCast(wrapper_ptr),
    };
}

/// C stdlib malloc —— 仅用于 AeadCtxWrapper / HpCtxWrapper 这类
/// "由 ngtcp2 持有、只能在 delete_* 回调里释放" 的小对象。
/// 契约：这些结构的分配与释放必须都走 C 堆；Zig allocator 分配的对象绝不进入这里。
extern "c" fn malloc(size: usize) ?*anyopaque;

fn c_malloc(size: usize) ?*anyopaque {
    return malloc(size);
}

// ============================================================================
// 单元测试：createAeadCtx shim + createAeadCtxAlgo 严格长度校验
// ============================================================================

test "createAeadCtxAlgo fails closed on key length mismatch" {
    var provider_buf: [1]u8 = .{0};
    // 仅覆盖 createAeadCtxAlgo 走到的 vtable 槽位：aeadCreate + aeadDestroy；
    // 其余槽位保持 dummy（不会被调用；测试路径里 key 长度不匹配会在 aeadCreate 前直接 return null）。
    const provider = cp.CryptoProvider{
        .ptr = @ptrCast(&provider_buf),
        .vtable = &cp.CryptoProvider.VTable{
            .aeadCreate = struct {
                fn f(p: *anyopaque, _: cp.AeadAlgorithm, _: []const u8, _: []const u8) anyerror!cp.AeadCtx {
                    return p; // AeadCtx = *anyopaque；测试路径只要求非空
                }
            }.f,
            .aeadDestroy = struct {
                fn f(_: *anyopaque, _: cp.AeadCtx) void {}
            }.f,
            .aeadEncrypt = struct {
                fn f(_: *anyopaque, _: cp.AeadCtx, _: []u8, _: []const u8, _: []const u8, _: []const u8) anyerror!usize {
                    return error.NotImplemented;
                }
            }.f,
            .aeadDecrypt = struct {
                fn f(_: *anyopaque, _: cp.AeadCtx, _: []u8, _: []const u8, _: []const u8, _: []const u8) anyerror!usize {
                    return error.NotImplemented;
                }
            }.f,
            .hkdfExtract = struct {
                fn f(_: *anyopaque, _: cp.HashAlgorithm, _: []u8, _: []const u8, _: []const u8) anyerror!usize {
                    return error.NotImplemented;
                }
            }.f,
            .hkdfExpand = struct {
                fn f(_: *anyopaque, _: cp.HashAlgorithm, _: []u8, _: []const u8, _: []const u8, _: usize) anyerror!usize {
                    return error.NotImplemented;
                }
            }.f,
            .hpCreate = struct {
                fn f(p: *anyopaque, _: []const u8) anyerror!cp.HpCtx {
                    return p; // HpCtx = *anyopaque
                }
            }.f,
            .hpMask = struct {
                fn f(_: *anyopaque, _: cp.HpCtx, _: []const u8, _: *[5]u8) anyerror!void {}
            }.f,
            .hpDestroy = struct {
                fn f(_: *anyopaque, _: cp.HpCtx) void {}
            }.f,
            .randomBytes = struct {
                fn f(_: *anyopaque, _: []u8) void {}
            }.f,
        },
    };

    // 32B key + aes_256_gcm → 应通过
    const k32 = [_]u8{0x42} ** 32;
    const ok = createAeadCtxAlgo(provider, &k32, true, .aes_256_gcm);
    try std.testing.expect(ok != null);

    // 16B key + aes_256_gcm → 应 fail-closed
    const k16 = [_]u8{0x11} ** 16;
    const bad = createAeadCtxAlgo(provider, &k16, true, .aes_256_gcm);
    try std.testing.expect(bad == null);

    // 16B key + aes_128_gcm → 通过（shim 也走同一入口）
    const ok128 = createAeadCtxAlgo(provider, &k16, true, .aes_128_gcm);
    try std.testing.expect(ok128 != null);
    const shim = createAeadCtx(provider, &k16, true);
    try std.testing.expect(shim != null);

    // 32B key + aes_128_gcm → 应 fail-closed
    const bad128 = createAeadCtxAlgo(provider, &k32, true, .aes_128_gcm);
    try std.testing.expect(bad128 == null);
}
