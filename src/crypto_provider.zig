//! QUIC 加密提供者接口与默认实现。
// QUIC 加密提供者接口（CryptoProvider）
//
// 职责边界：
//   - 本接口由 zlquic 定义，zlcore 负责实现并注入
//   - zlquic 不实现任何加密原语，所有 AEAD / HKDF / HP 操作通过此接口分发
//   - 加密边界不越界：zlquic 只定义"需要什么加密操作"，不关心"怎么加密"
//
// 依赖方向：
//   zlcore ──引用──▶ zlquic（zlcore 作为上层，注入 CryptoProvider 实现）
//   zlquic 不反向依赖 zlcore

const std = @import("std");

const logging = @import("logging.zig");

/// AEAD 算法类型
pub const AeadAlgorithm = enum {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,
};

/// 哈希算法类型
pub const HashAlgorithm = enum {
    sha256,
    sha384,
    sha512,
};

/// AEAD 上下文（不透明句柄，由实现方管理生命周期）
pub const AeadCtx = *anyopaque;

/// Header Protection 上下文（不透明句柄）
pub const HpCtx = *anyopaque;

/// 加密提供者接口 — 通过 VTable 实现运行时多态
///
/// zlcore 在初始化 zlquic 引擎时，将自身的 CryptoProvider 实现注入进来。
/// zlquic 内部所有加密操作（Initial Secrets 派生、AEAD 加解密、HP 掩码生成）
/// 都通过此接口调用，不直接接触任何加密库。
pub const CryptoProvider = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        // ============================================================================
        // AEAD
        // ============================================================================

        /// 创建 AEAD 加密上下文
        /// - `key`  : 加密密钥
        /// - `iv`   : 初始向量（nonce 前缀）
        /// - 返回不透明上下文句柄
        aeadCreate: *const fn (*anyopaque, AeadAlgorithm, key: []const u8, iv: []const u8) anyerror!AeadCtx,

        /// AEAD 加密
        /// - `out`  : 输出缓冲，至少 `plaintext.len + 16` 字节
        /// - `plaintext` : 待加密明文
        /// - `aad`  : 关联数据（Additional Authenticated Data）
        /// - `nonce`: 本次加密的 nonce
        /// - 返回写入字节数（密文 + 16 字节 Tag）
        aeadEncrypt: *const fn (*anyopaque, AeadCtx, out: []u8, plaintext: []const u8, aad: []const u8, nonce: []const u8) anyerror!usize,

        /// AEAD 解密
        /// - `ciphertext` : 密文 + 16 字节 Tag
        /// - 返回解密后的明文长度
        aeadDecrypt: *const fn (*anyopaque, AeadCtx, out: []u8, ciphertext: []const u8, aad: []const u8, nonce: []const u8) anyerror!usize,

        /// 销毁 AEAD 上下文
        aeadDestroy: *const fn (*anyopaque, AeadCtx) void,

        // ============================================================================
        // HKDF
        // ============================================================================

        /// HKDF-Extract：从盐值和输入密钥材料提取伪随机密钥
        /// - `out`  : 输出缓冲（SHA-256 为 32 字节）
        /// - `salt` : 盐值
        /// - `ikm`  : 输入密钥材料
        /// - 返回输出字节数
        hkdfExtract: *const fn (*anyopaque, HashAlgorithm, out: []u8, salt: []const u8, ikm: []const u8) anyerror!usize,

        /// HKDF-Expand：将伪随机密钥扩展为指定长度的输出
        /// - `out`  : 输出缓冲
        /// - `prk`  : 伪随机密钥
        /// - `info` : 上下文信息标签
        /// - `len`  : 期望输出长度
        hkdfExpand: *const fn (*anyopaque, HashAlgorithm, out: []u8, prk: []const u8, info: []const u8, len: usize) anyerror!usize,

        // ============================================================================
        // Header Protection
        // ============================================================================

        /// 创建 Header Protection 上下文
        /// - `hp_key` : HP 密钥（16/32 字节）
        hpCreate: *const fn (*anyopaque, hp_key: []const u8) anyerror!HpCtx,

        /// 生成 Header Protection 掩码
        /// - `sample` : 16 字节采样
        /// - `out`    : 5 字节掩码输出
        hpMask: *const fn (*anyopaque, HpCtx, sample: []const u8, out: *[5]u8) anyerror!void,

        /// 销毁 HP 上下文
        hpDestroy: *const fn (*anyopaque, HpCtx) void,

        // ============================================================================
        // 随机数
        // ============================================================================

        /// 生成密码学安全的随机字节
        randomBytes: *const fn (*anyopaque, out: []u8) void,
    };

    // ============================================================================
    // 便捷方法
    // ============================================================================

    pub fn aeadCreate(self: CryptoProvider, algo: AeadAlgorithm, key: []const u8, iv: []const u8) !AeadCtx {
        return self.vtable.aeadCreate(self.ptr, algo, key, iv);
    }

    pub fn aeadEncrypt(self: CryptoProvider, ctx: AeadCtx, out: []u8, plaintext: []const u8, aad: []const u8, nonce: []const u8) !usize {
        return self.vtable.aeadEncrypt(self.ptr, ctx, out, plaintext, aad, nonce);
    }

    pub fn aeadDecrypt(self: CryptoProvider, ctx: AeadCtx, out: []u8, ciphertext: []const u8, aad: []const u8, nonce: []const u8) !usize {
        return self.vtable.aeadDecrypt(self.ptr, ctx, out, ciphertext, aad, nonce);
    }

    pub fn aeadDestroy(self: CryptoProvider, ctx: AeadCtx) void {
        self.vtable.aeadDestroy(self.ptr, ctx);
    }

    pub fn hkdfExtract(self: CryptoProvider, algo: HashAlgorithm, out: []u8, salt: []const u8, ikm: []const u8) !usize {
        return self.vtable.hkdfExtract(self.ptr, algo, out, salt, ikm);
    }

    pub fn hkdfExpand(self: CryptoProvider, algo: HashAlgorithm, out: []u8, prk: []const u8, info: []const u8, len: usize) !usize {
        return self.vtable.hkdfExpand(self.ptr, algo, out, prk, info, len);
    }

    pub fn hpCreate(self: CryptoProvider, hp_key: []const u8) !HpCtx {
        return self.vtable.hpCreate(self.ptr, hp_key);
    }

    pub fn hpMask(self: CryptoProvider, ctx: HpCtx, sample: []const u8, out: *[5]u8) !void {
        return self.vtable.hpMask(self.ptr, ctx, sample, out);
    }

    pub fn hpDestroy(self: CryptoProvider, ctx: HpCtx) void {
        self.vtable.hpDestroy(self.ptr, ctx);
    }

    pub fn randomBytes(self: CryptoProvider, out: []u8) void {
        self.vtable.randomBytes(self.ptr, out);
    }
};

/// RFC 9001 §5.2：QUIC v1 Initial Salt
pub const QUIC_V1_INITIAL_SALT = [_]u8{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
    0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
};

pub const TAG_LEN: usize = 16;
pub const IV_LEN: usize = 12;
pub const KEY_LEN_128: usize = 16;

/// Initial 密钥对（client + server）
pub const InitialSecrets = struct {
    client_key: [16]u8,
    client_iv: [12]u8,
    client_hp: [16]u8,
    server_key: [16]u8,
    server_iv: [12]u8,
    server_hp: [16]u8,

    /// 安全清零所有密钥材料，防止栈残留泄露（P1-7）
    pub fn secureClear(self: *InitialSecrets) void {
        @memset(&self.client_key, 0);
        @memset(&self.client_iv, 0);
        @memset(&self.client_hp, 0);
        @memset(&self.server_key, 0);
        @memset(&self.server_iv, 0);
        @memset(&self.server_hp, 0);
    }
};

/// RFC 8446 §7.1 / RFC 9001 §5.1：HKDF-Expand-Label
///
/// 5-arg 兼容 API：SHA-256（RFC 9001 §5.2 Initial Secrets 固定用 SHA-256）
/// 现有所有调用点无需修改；SHA-384 变体走 hkdfExpandLabelWithHash。
pub fn hkdfExpandLabel(
    provider: CryptoProvider,
    out: []u8,
    secret: []const u8,
    label: []const u8,
    context: []const u8,
) !void {
    return hkdfExpandLabelWithHash(provider, out, secret, label, context, .sha256);
}

/// 通过 CryptoProvider 接口执行 HKDF-Expand-Label，允许指定 HKDF 哈希。
pub fn hkdfExpandLabelWithHash(
    provider: CryptoProvider,
    out: []u8,
    secret: []const u8,
    label: []const u8,
    context: []const u8,
    hash: HashAlgorithm,
) !void {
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
    _ = try provider.hkdfExpand(hash, out, secret, info, out.len);
}

/// RFC 9001 §5.2: 派生 Initial 报文保护密钥套件
///
/// 从 DCID 计算出 client/server 双向的 key / iv / hp。
/// 全部通过 CryptoProvider 接口执行，不直接调用任何加密库。
pub fn deriveInitialSecrets(provider: CryptoProvider, dcid: []const u8) !InitialSecrets {
    // 1. initial_secret = HKDF-Extract(salt, dcid)
    var initial_secret: [32]u8 = undefined;
    _ = try provider.hkdfExtract(.sha256, &initial_secret, &QUIC_V1_INITIAL_SALT, dcid);

    // 2. client_initial_secret 与 server_initial_secret
    var client_secret: [32]u8 = undefined;
    var server_secret: [32]u8 = undefined;
    try hkdfExpandLabel(provider, &client_secret, &initial_secret, "client in", "");
    try hkdfExpandLabel(provider, &server_secret, &initial_secret, "server in", "");

    var result: InitialSecrets = undefined;

    // 3. 客户端 Key、IV、HP
    try hkdfExpandLabel(provider, &result.client_key, &client_secret, "quic key", "");
    try hkdfExpandLabel(provider, &result.client_iv, &client_secret, "quic iv", "");
    try hkdfExpandLabel(provider, &result.client_hp, &client_secret, "quic hp", "");

    // 4. 服务端 Key、IV、HP
    try hkdfExpandLabel(provider, &result.server_key, &server_secret, "quic key", "");
    try hkdfExpandLabel(provider, &result.server_iv, &server_secret, "quic iv", "");
    try hkdfExpandLabel(provider, &result.server_hp, &server_secret, "quic hp", "");

    return result;
}

/// 使用预计算 AES key schedule 的 GCM 加密（避免每次调用重新构造 key schedule）（P1-1）
/// 复刻 std.crypto.aead.aes_gcm.AesGcm.encrypt 的逻辑，但接收已构造的 AesEncCtx
const Ghash = std.crypto.onetimeauth.Ghash;
const modes = std.crypto.core.modes;
const zeros: [16]u8 = [_]u8{0} ** 16;

fn gcmEncryptWithCtx(
    comptime AesEnc: type,
    aes_ctx: AesEnc,
    h: [16]u8,
    ghash_tmpl: ?Ghash,
    c: []u8,
    tag: *[16]u8,
    m: []const u8,
    ad: []const u8,
    npub: [12]u8,
) void {
    std.debug.assert(c.len == m.len);

    var t: [16]u8 = undefined;
    var j: [16]u8 = undefined;
    j[0..12].* = npub;
    std.mem.writeInt(u32, j[12..][0..4], 1, .big);
    aes_ctx.encrypt(&t, &j);

    var mac = if (ghash_tmpl) |tmpl| tmpl else Ghash.initForBlockCount(&h, 128);
    mac.update(ad);
    mac.pad();

    std.mem.writeInt(u32, j[12..][0..4], 2, .big);
    modes.ctr(AesEnc, aes_ctx, c, m, j, .big);
    mac.update(c[0..m.len][0..]);
    mac.pad();

    var final_block = h;
    std.mem.writeInt(u64, final_block[0..8], @as(u64, ad.len) * 8, .big);
    std.mem.writeInt(u64, final_block[8..16], @as(u64, m.len) * 8, .big);
    mac.update(&final_block);
    mac.final(tag);
    for (t, 0..) |x, i| {
        tag[i] ^= x;
    }
}

fn gcmDecryptWithCtx(
    comptime AesEnc: type,
    aes_ctx: AesEnc,
    h: [16]u8,
    ghash_tmpl: ?Ghash,
    m: []u8,
    c: []const u8,
    tag: [16]u8,
    ad: []const u8,
    npub: [12]u8,
) !void {
    std.debug.assert(c.len == m.len);

    var t: [16]u8 = undefined;
    var j: [16]u8 = undefined;
    j[0..12].* = npub;
    std.mem.writeInt(u32, j[12..][0..4], 1, .big);
    aes_ctx.encrypt(&t, &j);

    var mac = if (ghash_tmpl) |tmpl| tmpl else Ghash.initForBlockCount(&h, 128);
    mac.update(ad);
    mac.pad();
    mac.update(c[0..m.len][0..]);
    mac.pad();

    var final_block = h;
    std.mem.writeInt(u64, final_block[0..8], @as(u64, ad.len) * 8, .big);
    std.mem.writeInt(u64, final_block[8..16], @as(u64, m.len) * 8, .big);
    mac.update(&final_block);
    var computed_tag: [16]u8 = undefined;
    mac.final(&computed_tag);
    for (t, 0..) |x, i| {
        computed_tag[i] ^= x;
    }

    if (!std.crypto.timing_safe.eql([16]u8, computed_tag, tag)) {
        return error.AuthenticationFailed;
    }

    std.mem.writeInt(u32, j[12..][0..4], 2, .big);
    modes.ctr(AesEnc, aes_ctx, m, c, j, .big);
}

/// 基于 Zig 标准库 (std.crypto) 的默认/测试用 CryptoProvider 实现
pub const DefaultCryptoProvider = struct {
    allocator: std.mem.Allocator,

    pub const Aes128Enc = std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes128);

    pub const AeadCtxImpl = struct {
        key: [32]u8,
        key_len: usize,
        algo: AeadAlgorithm,
        // P0-3: 缓存 AES key schedule 与 GHASH 子密钥 H = E_K(0)，避免每次加解密重新计算
        aes128_ctx: ?Aes128Enc = null,
        aes256_ctx: ?Aes256Enc = null,
        h: [16]u8 = [_]u8{0} ** 16,
        ghash: ?Ghash = null,
    };

    pub const HpAlgo = enum { aes_128_ecb, aes_256_ecb };
    pub const Aes256Enc = std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes256);
    pub const HpCtxImpl = struct {
        algo: HpAlgo,
        aes_ctx: Aes128Enc = undefined,
        aes256_ctx: Aes256Enc = undefined,
    };

    pub fn init(allocator: std.mem.Allocator) DefaultCryptoProvider {
        return .{ .allocator = allocator };
    }

    pub fn create(allocator: std.mem.Allocator) !*DefaultCryptoProvider {
        const self = try allocator.create(DefaultCryptoProvider);
        self.* = init(allocator);
        return self;
    }

    pub fn destroy(self: *DefaultCryptoProvider) void {
        self.allocator.destroy(self);
    }

    pub fn provider(self: *DefaultCryptoProvider) CryptoProvider {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable = CryptoProvider.VTable{
        .aeadCreate = aeadCreate,
        .aeadEncrypt = aeadEncrypt,
        .aeadDecrypt = aeadDecrypt,
        .aeadDestroy = aeadDestroy,
        .hkdfExtract = hkdfExtract,
        .hkdfExpand = hkdfExpand,
        .hpCreate = hpCreate,
        .hpMask = hpMask,
        .hpDestroy = hpDestroy,
        .randomBytes = randomBytes,
    };

    fn aeadCreate(ptr: *anyopaque, algo: AeadAlgorithm, key: []const u8, iv: []const u8) anyerror!AeadCtx {
        _ = iv;
        const self: *DefaultCryptoProvider = @ptrCast(@alignCast(ptr));
        const ctx = try self.allocator.create(AeadCtxImpl);
        ctx.* = .{
            .key = undefined,
            .key_len = key.len,
            .algo = algo,
        };
        @memcpy(ctx.key[0..key.len], key);
        // P0-3: 预计算 AES key schedule，避免每次 encrypt/decrypt 重新构造
        switch (algo) {
            .aes_128_gcm => {
                const k16: [16]u8 = ctx.key[0..16].*;
                const enc = Aes128Enc.init(k16);
                enc.encrypt(&ctx.h, &zeros);
                ctx.aes128_ctx = enc;
                ctx.ghash = Ghash.initForBlockCount(&ctx.h, 128);
            },
            .aes_256_gcm => {
                const k32: [32]u8 = ctx.key[0..32].*;
                const enc = Aes256Enc.init(k32);
                enc.encrypt(&ctx.h, &zeros);
                ctx.aes256_ctx = enc;
                ctx.ghash = Ghash.initForBlockCount(&ctx.h, 128);
            },
            .chacha20_poly1305 => {
                // ChaCha20Poly1305 不需要预计算 key schedule
            },
        }
        return @ptrCast(ctx);
    }

    fn aeadEncrypt(ptr: *anyopaque, ctx: AeadCtx, out: []u8, plaintext: []const u8, aad: []const u8, nonce: []const u8) anyerror!usize {
        _ = ptr;
        const c_impl: *AeadCtxImpl = @ptrCast(@alignCast(ctx));
        if (out.len < plaintext.len + TAG_LEN) return error.BufferTooSmall;

        var nonce_fixed: [12]u8 = [_]u8{0} ** 12;
        @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);
        var tag: [16]u8 = undefined;

        switch (c_impl.algo) {
            .aes_128_gcm => {
                // P1-1: 复用预计算的 AES key schedule 与 GHASH 子密钥 H，避免每次加解密重新计算
                if (c_impl.aes128_ctx) |aes_ctx| {
                    gcmEncryptWithCtx(Aes128Enc, aes_ctx, c_impl.h, c_impl.ghash, out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed);
                } else {
                    const key: [16]u8 = c_impl.key[0..16].*;
                    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed, key);
                }
            },
            .aes_256_gcm => {
                if (c_impl.aes256_ctx) |aes_ctx| {
                    gcmEncryptWithCtx(Aes256Enc, aes_ctx, c_impl.h, c_impl.ghash, out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed);
                } else {
                    const key: [32]u8 = c_impl.key[0..32].*;
                    std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed, key);
                }
            },
            .chacha20_poly1305 => {
                const key: [32]u8 = c_impl.key[0..32].*;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed, key);
            },
        }
        @memcpy(out[plaintext.len .. plaintext.len + TAG_LEN], &tag);
        return plaintext.len + TAG_LEN;
    }

    fn aeadDecrypt(ptr: *anyopaque, ctx: AeadCtx, out: []u8, ciphertext: []const u8, aad: []const u8, nonce: []const u8) anyerror!usize {
        _ = ptr;
        const c_impl: *AeadCtxImpl = @ptrCast(@alignCast(ctx));
        if (ciphertext.len < TAG_LEN) return error.CiphertextTooShort;
        const plaintext_len = ciphertext.len - TAG_LEN;
        if (out.len < plaintext_len) return error.BufferTooSmall;

        const tag_slice = ciphertext[plaintext_len .. plaintext_len + TAG_LEN];
        var tag: [16]u8 = undefined;
        @memcpy(&tag, tag_slice[0..16]);
        var nonce_fixed: [12]u8 = [_]u8{0} ** 12;
        @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);

        switch (c_impl.algo) {
            .aes_128_gcm => {
                // P1-1: 复用预计算的 AES key schedule 与 GHASH 子密钥 H
                if (c_impl.aes128_ctx) |aes_ctx| {
                    gcmDecryptWithCtx(Aes128Enc, aes_ctx, c_impl.h, c_impl.ghash, out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed) catch return error.AuthenticationFailed;
                } else {
                    const key: [16]u8 = c_impl.key[0..16].*;
                    std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed, key) catch return error.AuthenticationFailed;
                }
            },
            .aes_256_gcm => {
                if (c_impl.aes256_ctx) |aes_ctx| {
                    gcmDecryptWithCtx(Aes256Enc, aes_ctx, c_impl.h, c_impl.ghash, out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed) catch return error.AuthenticationFailed;
                } else {
                    const key: [32]u8 = c_impl.key[0..32].*;
                    std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed, key) catch return error.AuthenticationFailed;
                }
            },
            .chacha20_poly1305 => {
                const key: [32]u8 = c_impl.key[0..32].*;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed, key) catch return error.AuthenticationFailed;
            },
        }
        return plaintext_len;
    }

    fn aeadDestroy(ptr: *anyopaque, ctx: AeadCtx) void {
        const self: *DefaultCryptoProvider = @ptrCast(@alignCast(ptr));
        const c_impl: *AeadCtxImpl = @ptrCast(@alignCast(ctx));
        // 安全清零密钥材料，防止内存残留泄露
        @memset(&c_impl.key, 0);
        c_impl.key_len = 0;
        self.allocator.destroy(c_impl);
    }

    fn hkdfExtract(ptr: *anyopaque, algo: HashAlgorithm, out: []u8, salt: []const u8, ikm: []const u8) anyerror!usize {
        _ = ptr;
        switch (algo) {
            .sha256 => {
                const prk = std.crypto.kdf.hkdf.HkdfSha256.extract(salt, ikm);
                @memcpy(out[0..32], &prk);
                return 32;
            },
            .sha384 => {
                const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
                const prk = HkdfSha384.extract(salt, ikm);
                @memcpy(out[0..48], &prk);
                return 48;
            },
            .sha512 => {
                const prk = std.crypto.kdf.hkdf.HkdfSha512.extract(salt, ikm);
                @memcpy(out[0..64], &prk);
                return 64;
            },
        }
    }

    fn hkdfExpand(ptr: *anyopaque, algo: HashAlgorithm, out: []u8, prk: []const u8, info: []const u8, len: usize) anyerror!usize {
        _ = ptr;
        switch (algo) {
            .sha256 => {
                std.crypto.kdf.hkdf.HkdfSha256.expand(out[0..len], info, prk[0..32].*);
                return len;
            },
            .sha384 => {
                const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
                HkdfSha384.expand(out[0..len], info, prk[0..48].*);
                return len;
            },
            .sha512 => {
                std.crypto.kdf.hkdf.HkdfSha512.expand(out[0..len], info, prk[0..64].*);
                return len;
            },
        }
    }

    fn hpCreate(ptr: *anyopaque, hp_key: []const u8) anyerror!HpCtx {
        const self: *DefaultCryptoProvider = @ptrCast(@alignCast(ptr));
        const ctx = try self.allocator.create(HpCtxImpl);
        // RFC 9001 §5.4.3：HP 密钥长度 = AEAD 密钥长度（AES-128 或 AES-256）；
        // ChaCha20-Poly1305 HP 走 ChaCha20 keystream，本 provider 暂不支持，交由外部 provider 处理。
        switch (hp_key.len) {
            16 => {
                var k: [16]u8 = [_]u8{0} ** 16;
                @memcpy(&k, hp_key);
                ctx.* = .{
                    .algo = .aes_128_ecb,
                    .aes_ctx = std.crypto.core.aes.Aes128.initEnc(k),
                };
            },
            32 => {
                var k: [32]u8 = [_]u8{0} ** 32;
                @memcpy(&k, hp_key);
                ctx.* = .{
                    .algo = .aes_256_ecb,
                    .aes256_ctx = std.crypto.core.aes.Aes256.initEnc(k),
                };
            },
            else => return error.InvalidKeyLength,
        }
        return @ptrCast(ctx);
    }

    fn hpMask(ptr: *anyopaque, ctx: HpCtx, sample: []const u8, out: *[5]u8) anyerror!void {
        _ = ptr;
        const c_impl: *HpCtxImpl = @ptrCast(@alignCast(ctx));
        if (sample.len < 16) return error.SampleTooShort;
        var encrypted: [16]u8 = undefined;
        const s_arr: *const [16]u8 = sample[0..16];
        switch (c_impl.algo) {
            .aes_128_ecb => c_impl.aes_ctx.encrypt(&encrypted, s_arr),
            .aes_256_ecb => c_impl.aes256_ctx.encrypt(&encrypted, s_arr),
        }
        @memcpy(out, encrypted[0..5]);
    }

    fn hpDestroy(ptr: *anyopaque, ctx: HpCtx) void {
        const self: *DefaultCryptoProvider = @ptrCast(@alignCast(ptr));
        const c_impl: *HpCtxImpl = @ptrCast(@alignCast(ctx));
        // 安全清零 HP 密钥上下文（AES 轮密钥展开驻留在结构中，两块都覆盖）
        @memset(std.mem.asBytes(&c_impl.aes_ctx), 0);
        @memset(std.mem.asBytes(&c_impl.aes256_ctx), 0);
        self.allocator.destroy(c_impl);
    }

    fn randomBytes(ptr: *anyopaque, out: []u8) void {
        _ = ptr;
        // vtable 返回类型为 void（zlcore 侧同一接口），无法传播错误；
        // 走 fillRandomBestEffort：失败时降级填充 + 打错误日志，绝不静默留下未初始化字节。
        _ = fillRandomBestEffort(out);
    }
};

/// 熵源不可用。可传播错误的边界（如 ngtcp2 回调返回码）应据此判定失败，
/// 而不是带着低质量随机数继续跑协议。
pub const EntropyError = error{EntropyUnavailable};

/// 用内核 CSPRNG 填满 buf：处理短读与 EINTR，其余 errno 归为熵源不可用。
/// 旧实现是 `_ = getrandom(out.ptr, out.len, 0)` —— 返回值被丢弃，短读时 out 尾部
/// 保持 undefined 字节并被当作密钥/IV 使用（静默弱随机），属密码学硬缺陷。
pub fn fillRandom(buf: []u8) EntropyError!void {
    var i: usize = 0;
    while (i < buf.len) {
        const rest = buf[i..];
        const rc = std.os.linux.getrandom(rest.ptr, rest.len, 0);
        const err = std.os.linux.errno(rc);
        if (err == .INTR) continue; // 信号打断：原地重试，不算失败
        if (err != .SUCCESS) return error.EntropyUnavailable;
        if (rc == 0) return error.EntropyUnavailable; // 请求长度 > 0 时内核不应返回 0
        i += @intCast(rc);
    }
}

var entropy_fallback_seq: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

/// 熵源降级日志的进程级限流器：getrandom 失败是进程级状况（不隶属某个引擎），
/// 而每次新建连接都会取随机数，叠加连接风暴时这条 err 会按对端速率刷屏。
var entropy_fallback_log: logging.LogThrottle = .{};

inline fn splitmix64(x: *u64) u64 {
    x.* +%= 0x9E3779B97F4A7C15;
    var z = x.*;
    z = (z ^ (z >> 30)) *% 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) *% 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

/// 降级填充：仅在无法传播错误的边界（void 返回的 C 回调）使用。
/// 目标不是密码学强度，而是对冲两种更坏结果 —— 把未初始化字节送进协议，
/// 或在 C 栈帧里 panic 直接 abort 整个进程。调用方必须记日志（本函数已记）。
fn fillRandomFallback(buf: []u8) void {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    var state: u64 = @as(u64, @intCast(ts.sec)) *% 1_000_000_000 +% @as(u64, @intCast(ts.nsec));
    state ^= @intFromPtr(buf.ptr);
    state ^= @as(u64, @intCast(std.os.linux.getpid()));
    state +%= entropy_fallback_seq.fetchAdd(1, .monotonic) *% 0x9E3779B97F4A7C15;
    var i: usize = 0;
    while (i < buf.len) {
        const v = splitmix64(&state);
        const n = @min(buf.len - i, @sizeOf(u64));
        const bytes = std.mem.asBytes(&v);
        @memcpy(buf[i..][0..n], bytes[0..n]);
        i += n;
    }
}

/// 尽力而为的填充：返回 true 表示内核熵源可用；false 表示已降级填充（并已打 err 日志）。
pub fn fillRandomBestEffort(buf: []u8) bool {
    fillRandom(buf) catch |err| {
        entropy_fallback_log.log(.err, "[ENTROPY_FALLBACK] getrandom 失败({s})，本次 {} 字节使用降级填充；" ++
            "连接 ID / 密钥 / PATH_CHALLENGE 的可预测性风险已上升，请检查内核熵源", .{ @errorName(err), buf.len });
        fillRandomFallback(buf);
        return false;
    };
    return true;
}

// ============================================================================
// 单元测试
// ============================================================================
test "crypto_provider: fillRandom 填满请求长度且跨调用不复用同一字节" {
    // 旧实现丢弃 getrandom 返回值：短读时尾部保持未初始化。用整段哨兵值锁定
    // "缓冲区每个位置都必须被改写"（32 字节全同的概率约 2^-220，不会造成 flaky）。
    var a: [32]u8 = [_]u8{0xA5} ** 32;
    var b: [32]u8 = [_]u8{0x5A} ** 32;
    try fillRandom(&a);
    try fillRandom(&b);
    try std.testing.expect(!std.mem.allEqual(u8, &a, 0xA5));
    try std.testing.expect(!std.mem.allEqual(u8, &b, 0x5A));
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
    try fillRandom(&[_]u8{}); // 零长度：不进循环，直接成功
    // 边界入口：内核熵源可用时应返回 true（false 分支代表已降级填充，只允许出现在日志里）
    var c: [16]u8 = [_]u8{0xEE} ** 16;
    try std.testing.expect(fillRandomBestEffort(&c));
    try std.testing.expect(!std.mem.allEqual(u8, &c, 0xEE));
}

test "crypto_provider: DefaultCryptoProvider RFC 9001 Appendix A Initial Secrets Vector" {
    const allocator = std.testing.allocator;
    var dcp = DefaultCryptoProvider.init(allocator);
    const provider = dcp.provider();

    // RFC 9001 §A.1：8 字节客户端 chosen DCID
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };

    // 中间值 1：initial_secret = HKDF-Extract(initial_salt, cid)
    // 锁住 salt 常量本身 —— salt 抄错时末端 key 也会错，但错误定位会困难得多。
    var initial_secret: [32]u8 = undefined;
    _ = try provider.hkdfExtract(.sha256, &initial_secret, &QUIC_V1_INITIAL_SALT, &dcid);
    const exp_initial_secret = [_]u8{
        0x7d, 0xb5, 0xdf, 0x06, 0xe7, 0xa6, 0x9e, 0x43, 0x24, 0x96, 0xad, 0xed, 0xb0, 0x08, 0x51, 0x92,
        0x35, 0x95, 0x22, 0x15, 0x96, 0xae, 0x2a, 0xe9, 0xfb, 0x81, 0x15, 0xc1, 0xe9, 0xed, 0x0a, 0x44,
    };
    try std.testing.expectEqualSlices(u8, &exp_initial_secret, &initial_secret);

    // 中间值 2/3：client/server initial secret。这两个值只在 deriveInitialSecrets
    // 内部出现，单独派生一次可以把"HKDF-Expand-Label 的 HkdfLabel 构造"与
    // "末端 key/iv/hp 长度"两类错误分开定位。
    var client_secret: [32]u8 = undefined;
    var server_secret: [32]u8 = undefined;
    try hkdfExpandLabel(provider, &client_secret, &initial_secret, "client in", "");
    try hkdfExpandLabel(provider, &server_secret, &initial_secret, "server in", "");
    const exp_client_secret = [_]u8{
        0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75, 0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03, 0x23, 0xc4,
        0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a, 0xf4, 0x00, 0x8f, 0x1f, 0x6c, 0x35, 0x7a, 0xea,
    };
    const exp_server_secret = [_]u8{
        0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd, 0x21, 0x6c, 0x15, 0x5a, 0xd8, 0x44, 0xcc, 0x81,
        0xfb, 0x82, 0xfa, 0x8d, 0x74, 0x46, 0xfa, 0x7d, 0x78, 0xbe, 0x80, 0x3a, 0xcd, 0xda, 0x95, 0x1b,
    };
    try std.testing.expectEqualSlices(u8, &exp_client_secret, &client_secret);
    try std.testing.expectEqualSlices(u8, &exp_server_secret, &server_secret);

    var sec = try deriveInitialSecrets(provider, &dcid);

    // 客户端 key / iv / hp
    const exp_client_key = [_]u8{
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
        0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d,
    };
    const exp_client_iv = [_]u8{
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
    };
    const exp_client_hp = [_]u8{
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10,
        0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2,
    };
    // 服务端 key / iv / hp
    const exp_server_key = [_]u8{
        0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c,
        0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37,
    };
    const exp_server_iv = [_]u8{
        0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e,
    };
    const exp_server_hp = [_]u8{
        0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76,
        0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3, 0x14,
    };
    try std.testing.expectEqualSlices(u8, &exp_client_key, &sec.client_key);
    try std.testing.expectEqualSlices(u8, &exp_client_iv, &sec.client_iv);
    try std.testing.expectEqualSlices(u8, &exp_client_hp, &sec.client_hp);
    try std.testing.expectEqualSlices(u8, &exp_server_key, &sec.server_key);
    try std.testing.expectEqualSlices(u8, &exp_server_iv, &sec.server_iv);
    try std.testing.expectEqualSlices(u8, &exp_server_hp, &sec.server_hp);

    // 派生结果不得与对侧相同：client/server 密钥混淆是静默故障，只能靠断言挡住
    try std.testing.expect(!std.mem.eql(u8, &sec.client_key, &sec.server_key));
    sec.secureClear();
    try std.testing.expect(std.mem.allEqual(u8, &sec.client_key, 0));
    try std.testing.expect(std.mem.allEqual(u8, &sec.server_hp, 0));
}

test "crypto_provider: DefaultCryptoProvider AEAD and HP mask roundtrip" {
    const allocator = std.testing.allocator;
    var dcp = DefaultCryptoProvider.init(allocator);
    const provider = dcp.provider();

    const key = [_]u8{0x55} ** 16;
    const iv = [_]u8{0x11} ** 12;
    const nonce = [_]u8{0x22} ** 12;
    const aad = "aad_test_data";
    const plaintext = "hello quic encrypted payload";

    const aead_ctx = try provider.aeadCreate(.aes_128_gcm, &key, &iv);
    defer provider.aeadDestroy(aead_ctx);

    var ct: [128]u8 = undefined;
    const enc_len = try provider.aeadEncrypt(aead_ctx, &ct, plaintext, aad, &nonce);
    try std.testing.expectEqual(plaintext.len + TAG_LEN, enc_len);

    var pt: [128]u8 = undefined;
    const dec_len = try provider.aeadDecrypt(aead_ctx, &pt, ct[0..enc_len], aad, &nonce);
    try std.testing.expectEqualStrings(plaintext, pt[0..dec_len]);

    // HP
    const hp_key = [_]u8{0x77} ** 16;
    const hp_ctx = try provider.hpCreate(&hp_key);
    defer provider.hpDestroy(hp_ctx);

    const sample = [_]u8{0x88} ** 16;
    var mask: [5]u8 = undefined;
    try provider.hpMask(hp_ctx, &sample, &mask);
    var has_nonzero = false;
    for (mask) |b| {
        if (b != 0) has_nonzero = true;
    }
    try std.testing.expect(has_nonzero);
}

// ============================================================================
// 已知答案测试（KAT）：锁定手工 AES-128-GCM 与 HP 掩码实现的正确性
// 参考：NIST SP 800-38D Appendix C.3 Test Case 2/3；FIPS-197 C.1 AES-128 ECB
// ============================================================================

test "crypto_provider: DefaultCryptoProvider AES-128-GCM NIST SP 800-38D KAT Case 2 (empty PT)" {
    const allocator = std.testing.allocator;
    var dcp = DefaultCryptoProvider.init(allocator);
    const provider = dcp.provider();

    const key = [_]u8{0x00} ** 16;
    const iv = [_]u8{0x00} ** 12; // aeadCreate 忽略 iv，此处仅为语义完整
    const nonce = [_]u8{0x00} ** 12;
    const aad = [_]u8{};

    const ctx = try provider.aeadCreate(.aes_128_gcm, &key, &iv);
    defer provider.aeadDestroy(ctx);

    var out: [16]u8 = undefined;
    const n = try provider.aeadEncrypt(ctx, &out, &[_]u8{}, &aad, &nonce);
    try std.testing.expectEqual(@as(usize, 16), n);

    const expected_tag = [_]u8{
        0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61,
        0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7, 0x45, 0x5a,
    };
    try std.testing.expectEqualSlices(u8, &expected_tag, out[0..16]);
}

test "crypto_provider: DefaultCryptoProvider AES-128-GCM NIST SP 800-38D KAT Case 3 (16B zero PT)" {
    const allocator = std.testing.allocator;
    var dcp = DefaultCryptoProvider.init(allocator);
    const provider = dcp.provider();

    const key = [_]u8{0x00} ** 16;
    const iv = [_]u8{0x00} ** 12;
    const nonce = [_]u8{0x00} ** 12;
    const aad = [_]u8{};
    const pt = [_]u8{0x00} ** 16;

    const ctx = try provider.aeadCreate(.aes_128_gcm, &key, &iv);
    defer provider.aeadDestroy(ctx);

    var out: [32]u8 = undefined;
    const n = try provider.aeadEncrypt(ctx, &out, &pt, &aad, &nonce);
    try std.testing.expectEqual(@as(usize, 32), n);
    // NIST SP 800-38D Case 3 只锚定 Tag；CT 是 keystream 输出，已由下方
    // "与 std.crypto 差分一致" 测试覆盖。
    const expected_tag = [_]u8{
        0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd,
        0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf,
    };
    try std.testing.expectEqualSlices(u8, &expected_tag, out[16..32]);

    // 反向：解密同一 CT 应还原 PT
    var back: [16]u8 = undefined;
    const dn = try provider.aeadDecrypt(ctx, &back, out[0..32], &aad, &nonce);
    try std.testing.expectEqual(@as(usize, 16), dn);
    try std.testing.expectEqualSlices(u8, &pt, back[0..16]);
}

test "crypto_provider: DefaultCryptoProvider AES-128-GCM 与 std.crypto 差分一致（覆盖 0..64B PT/AAD 长度）" {
    // 用 std 的参考实现对拍我们的手工实现，锁定 Ghash/CTR/tag 组合的位级一致
    const allocator = std.testing.allocator;
    var dcp = DefaultCryptoProvider.init(allocator);
    const provider = dcp.provider();
    const StdGcm = std.crypto.aead.aes_gcm.Aes128Gcm;

    const key = [_]u8{
        0x2b, 0x2e, 0x6f, 0x81, 0x1a, 0x1c, 0x23, 0x25,
        0x41, 0x4a, 0x4e, 0x52, 0x55, 0x59, 0x5c, 0x5f,
    };
    const iv = [_]u8{0x01} ** 12;

    var prng = std.Random.DefaultPrng.init(0xC0FFEE);
    const rng = prng.random();

    const ctx = try provider.aeadCreate(.aes_128_gcm, &key, &iv);
    defer provider.aeadDestroy(ctx);

    var pt_len: usize = 0;
    while (pt_len <= 64) : (pt_len += 7) {
        var aad_len: usize = 0;
        while (aad_len <= 32) : (aad_len += 11) {
            var pt_buf: [128]u8 = undefined;
            var aad_buf: [128]u8 = undefined;
            rng.bytes(pt_buf[0..pt_len]);
            rng.bytes(aad_buf[0..aad_len]);
            var nonce: [12]u8 = undefined;
            rng.bytes(&nonce);

            // 手工实现
            var out_self: [256]u8 = undefined;
            const n_self = try provider.aeadEncrypt(ctx, &out_self, pt_buf[0..pt_len], aad_buf[0..aad_len], &nonce);

            // std.crypto 参考实现
            var out_std: [256]u8 = undefined;
            var tag_std: [16]u8 = undefined;
            StdGcm.encrypt(out_std[0..pt_len], &tag_std, pt_buf[0..pt_len], aad_buf[0..aad_len], nonce, key);
            @memcpy(out_std[pt_len .. pt_len + 16], &tag_std);

            try std.testing.expectEqual(pt_len + 16, n_self);
            try std.testing.expectEqualSlices(u8, out_std[0 .. pt_len + 16], out_self[0..n_self]);
        }
    }
}

test "crypto_provider: DefaultCryptoProvider HP mask FIPS-197 zero-key AES-128 ECB" {
    // AES-128 ECB，key=0^16，block=0^16 → 66e94bd4 ef8a2c3b 884cfa59 ca342b2e
    // HP mask 取前 5 字节：66 e9 4b d4 ef
    const allocator = std.testing.allocator;
    var dcp = DefaultCryptoProvider.init(allocator);
    const provider = dcp.provider();

    const hp_key = [_]u8{0x00} ** 16;
    const ctx = try provider.hpCreate(&hp_key);
    defer provider.hpDestroy(ctx);

    const sample = [_]u8{0x00} ** 16;
    var mask: [5]u8 = undefined;
    try provider.hpMask(ctx, &sample, &mask);

    const expected = [_]u8{ 0x66, 0xe9, 0x4b, 0xd4, 0xef };
    try std.testing.expectEqualSlices(u8, &expected, &mask);
}

test "crypto_provider: DefaultCryptoProvider AEAD 解密错误 tag 必须 fail-closed" {
    const allocator = std.testing.allocator;
    var dcp = DefaultCryptoProvider.init(allocator);
    const provider = dcp.provider();

    const key = [_]u8{0x42} ** 16;
    const iv = [_]u8{0x00} ** 12;
    const nonce = [_]u8{0x11} ** 12;
    const pt = "hello zlquic";
    const aad = "hdr";

    const ctx = try provider.aeadCreate(.aes_128_gcm, &key, &iv);
    defer provider.aeadDestroy(ctx);

    var ct: [128]u8 = undefined;
    const enc_len = try provider.aeadEncrypt(ctx, &ct, pt, aad, &nonce);

    // 篡改密文最后一字节（tag 内部） → 认证失败
    ct[enc_len - 1] ^= 0x01;
    var out: [128]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, provider.aeadDecrypt(ctx, &out, ct[0..enc_len], aad, &nonce));
}
