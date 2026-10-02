// crypto_provider.zig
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
        // === AEAD ===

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

        // === HKDF ===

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

        // === Header Protection ===

        /// 创建 Header Protection 上下文
        /// - `hp_key` : HP 密钥（16/32 字节）
        hpCreate: *const fn (*anyopaque, hp_key: []const u8) anyerror!HpCtx,

        /// 生成 Header Protection 掩码
        /// - `sample` : 16 字节采样
        /// - `out`    : 5 字节掩码输出
        hpMask: *const fn (*anyopaque, HpCtx, sample: []const u8, out: *[5]u8) anyerror!void,

        /// 销毁 HP 上下文
        hpDestroy: *const fn (*anyopaque, HpCtx) void,

        // === 随机数 ===

        /// 生成密码学安全的随机字节
        randomBytes: *const fn (*anyopaque, out: []u8) void,
    };

    // === 便捷方法 ===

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

/// RFC 9001 §5.2: QUIC v1 Initial Salt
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
};

/// RFC 8446 §7.1 / RFC 9001 §5.1: HKDF-Expand-Label
///
/// 通过 CryptoProvider 接口执行 HKDF-Expand-Label。
pub fn hkdfExpandLabel(
    provider: CryptoProvider,
    out: []u8,
    secret: []const u8,
    label: []const u8,
    context: []const u8,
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
    _ = try provider.hkdfExpand(.sha256, out, secret, info, out.len);
}

/// RFC 9001 §5.2: 派生 Initial 报文保护密钥套件
///
/// 从 DCID 计算出 client/server 双向的 key / iv / hp。
/// 全部通过 CryptoProvider 接口执行，不直接调用任何加密库。
pub fn deriveInitialSecrets(provider: CryptoProvider, dcid: []const u8) !InitialSecrets {
    // 1. initial_secret = HKDF-Extract(salt, dcid)
    var initial_secret: [32]u8 = undefined;
    _ = try provider.hkdfExtract(.sha256, &initial_secret, &QUIC_V1_INITIAL_SALT, dcid);

    // 2. client_initial_secret & server_initial_secret
    var client_secret: [32]u8 = undefined;
    var server_secret: [32]u8 = undefined;
    try hkdfExpandLabel(provider, &client_secret, &initial_secret, "client in", "");
    try hkdfExpandLabel(provider, &server_secret, &initial_secret, "server in", "");

    var result: InitialSecrets = undefined;

    // 3. Client Key, IV, HP
    try hkdfExpandLabel(provider, &result.client_key, &client_secret, "quic key", "");
    try hkdfExpandLabel(provider, &result.client_iv, &client_secret, "quic iv", "");
    try hkdfExpandLabel(provider, &result.client_hp, &client_secret, "quic hp", "");

    // 4. Server Key, IV, HP
    try hkdfExpandLabel(provider, &result.server_key, &server_secret, "quic key", "");
    try hkdfExpandLabel(provider, &result.server_iv, &server_secret, "quic iv", "");
    try hkdfExpandLabel(provider, &result.server_hp, &server_secret, "quic hp", "");

    return result;
}
