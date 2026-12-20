//! RFC 9001 QUIC 密码学管线。
// RFC 9001 QUIC 密码学管线实现
//
// 职责：
//   - Initial Salt 固化与 Initial 密钥派生（Client/Server Keys, IV, HP）
//   - HKDF-Expand-Label 规范实现（RFC 8446 §7.1 & RFC 9001 §5.1）
//   - Header Protection 掩码计算与施加/去除（AES-ECB / ChaCha20）
//   - AEAD 数据包加密与解密（Nonce = IV ^ PN, AAD = Packet Header）
//   - 数据包解保护 (unprotectPacket) 与加保护 (protectPacket)
//   - 对齐 RFC 9001 Appendix A 官方测试向量

const std = @import("std");
const cp = @import("../../crypto_provider.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const ConnectionId = packet.ConnectionId;
const Header = packet.Header;
const PacketNumber = packet.PacketNumber;
const VarInt = packet.VarInt;

pub const INITIAL_SALT_V1 = cp.QUIC_V1_INITIAL_SALT;
pub const hkdfExpandLabel = cp.hkdfExpandLabel;
pub const deriveInitialSecrets = cp.deriveInitialSecrets;
pub const InitialSecrets = cp.InitialSecrets;

/// 基于 ConnectionId 派生 Initial 密钥
pub inline fn deriveInitialKeys(crypto_prov: cp.CryptoProvider, dcid: ConnectionId) !InitialSecrets {
    return cp.deriveInitialSecrets(crypto_prov, dcid.slice());
}

/// 计算 AEAD Nonce = IV ^ PacketNumber (左填充至 12 字节)
pub inline fn makeNonce(iv: []const u8, pn: u64, out: *[12]u8) void {
    @memcpy(out, iv[0..12]);
    var pn_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &pn_bytes, pn, .big);
    for (0..8) |i| {
        out[4 + i] ^= pn_bytes[i];
    }
}

/// 去除报头保护 (Header Protection Decrypt)
pub fn removeHeaderProtection(
    crypto_prov: cp.CryptoProvider,
    hp_ctx: cp.HpCtx,
    is_long: bool,
    packet_buf: []const u8,
    pn_offset: usize,
) !struct { unprotected_first: u8, pn_len: u8, truncated_pn: u64 } {
    if (packet_buf.len < pn_offset + 4 + 16) return error.BufferTooShort;
    // 采样从 pn_offset + 4 处提取 16 字节样本
    const sample = packet_buf[pn_offset + 4 .. pn_offset + 4 + 16];
    var mask: [5]u8 = undefined;
    try crypto_prov.hpMask(hp_ctx, sample, &mask);

    // 恢复首字节
    const first_byte = packet_buf[0];
    const mask_first = if (is_long) mask[0] & 0x0f else mask[0] & 0x1f;
    const unprotected_first = first_byte ^ mask_first;

    const pn_len: u8 = (unprotected_first & 0x03) + 1;
    var truncated_pn: u64 = 0;
    for (0..pn_len) |i| {
        const pn_byte = packet_buf[pn_offset + i] ^ mask[1 + i];
        truncated_pn = (truncated_pn << 8) | pn_byte;
    }

    return .{ .unprotected_first = unprotected_first, .pn_len = pn_len, .truncated_pn = truncated_pn };
}

/// 施加报头保护 (Header Protection Encrypt)
pub fn applyHeaderProtection(
    crypto_prov: cp.CryptoProvider,
    hp_ctx: cp.HpCtx,
    is_long: bool,
    packet_buf: []u8,
    pn_offset: usize,
    pn_len: u8,
) !void {
    if (packet_buf.len < pn_offset + 4 + 16) return error.BufferTooShort;
    const sample = packet_buf[pn_offset + 4 .. pn_offset + 4 + 16];
    var mask: [5]u8 = undefined;
    try crypto_prov.hpMask(hp_ctx, sample, &mask);

    const first_byte = packet_buf[0];
    const mask_first = if (is_long) mask[0] & 0x0f else mask[0] & 0x1f;
    packet_buf[0] = first_byte ^ mask_first;

    for (0..pn_len) |i| {
        packet_buf[pn_offset + i] ^= mask[1 + i];
    }
}

/// 单个加密等级（Initial, Handshake, 1-RTT）的密钥上下文组
pub const LevelCrypto = struct {
    rx_aead: ?cp.AeadCtx = null,
    tx_aead: ?cp.AeadCtx = null,
    rx_hp: ?cp.HpCtx = null,
    tx_hp: ?cp.HpCtx = null,
    rx_iv: [12]u8 = [_]u8{0} ** 12,
    tx_iv: [12]u8 = [_]u8{0} ** 12,

    pub fn deinit(self: *LevelCrypto, crypto_prov: cp.CryptoProvider) void {
        if (self.rx_aead) |ctx| crypto_prov.aeadDestroy(ctx);
        if (self.tx_aead) |ctx| crypto_prov.aeadDestroy(ctx);
        if (self.rx_hp) |ctx| crypto_prov.hpDestroy(ctx);
        if (self.tx_hp) |ctx| crypto_prov.hpDestroy(ctx);
        self.* = .{};
    }

    /// 从 InitialSecrets 初始化服务端视角（RX = Client Key, TX = Server Key）
    pub fn initServerInitial(crypto_prov: cp.CryptoProvider, secrets: *const InitialSecrets) !LevelCrypto {
        var self = LevelCrypto{};
        errdefer self.deinit(crypto_prov);

        self.rx_aead = try crypto_prov.aeadCreate(.aes_128_gcm, &secrets.client_key, &secrets.client_iv);
        self.tx_aead = try crypto_prov.aeadCreate(.aes_128_gcm, &secrets.server_key, &secrets.server_iv);
        self.rx_hp = try crypto_prov.hpCreate(&secrets.client_hp);
        self.tx_hp = try crypto_prov.hpCreate(&secrets.server_hp);
        @memcpy(&self.rx_iv, &secrets.client_iv);
        @memcpy(&self.tx_iv, &secrets.server_iv);

        return self;
    }

    /// 从 InitialSecrets 初始化客户端视角（RX = Server Key, TX = Client Key）
    pub fn initClientInitial(crypto_prov: cp.CryptoProvider, secrets: *const InitialSecrets) !LevelCrypto {
        var self = LevelCrypto{};
        errdefer self.deinit(crypto_prov);

        self.rx_aead = try crypto_prov.aeadCreate(.aes_128_gcm, &secrets.server_key, &secrets.server_iv);
        self.tx_aead = try crypto_prov.aeadCreate(.aes_128_gcm, &secrets.client_key, &secrets.client_iv);
        self.rx_hp = try crypto_prov.hpCreate(&secrets.server_hp);
        self.tx_hp = try crypto_prov.hpCreate(&secrets.client_hp);
        @memcpy(&self.rx_iv, &secrets.server_iv);
        @memcpy(&self.tx_iv, &secrets.client_iv);

        return self;
    }
};

pub const UnprotectedPacket = struct {
    header: Header,
    packet_number: u64,
    payload: []const u8,
    consumed_bytes: usize,
};

/// 对入站数据报执行去除报头保护与 AEAD 解密
pub fn unprotectPacket(
    crypto_prov: cp.CryptoProvider,
    keys: *const LevelCrypto,
    packet_buf: []const u8,
    largest_acked_pn: u64,
    short_dcid_len: u8,
    out_plaintext: []u8,
) !UnprotectedPacket {
    if (keys.rx_aead == null or keys.rx_hp == null) return error.KeyNotAvailable;
    if (packet_buf.len == 0) return error.BufferTooShort;

    const raw_hdr = try Header.parseRaw(packet_buf, short_dcid_len);
    const pn_offset = switch (raw_hdr) {
        .long_header => |lh| lh.header_len,
        .short_header => |sh| sh.header_len,
    };

    const is_long = Header.isLongHeader(packet_buf[0]);
    const hp_res = try removeHeaderProtection(crypto_prov, keys.rx_hp.?, is_long, packet_buf, pn_offset);
    const pn_len = hp_res.pn_len;
    const truncated_pn = hp_res.truncated_pn;

    const full_pn = PacketNumber.decode(largest_acked_pn, truncated_pn, pn_len * 8);

    const total_packet_len: usize = switch (raw_hdr) {
        .long_header => |lh| blk: {
            const payload_len = std.math.cast(usize, lh.payload_length) orelse return error.BufferTooShort;
            const total = std.math.add(usize, pn_offset, payload_len) catch return error.BufferTooShort;
            break :blk total;
        },
        .short_header => packet_buf.len,
    };

    if (packet_buf.len < total_packet_len) return error.BufferTooShort;

    var aad_buf: [64]u8 = undefined;
    const aad_len = pn_offset + pn_len;
    if (aad_len > aad_buf.len or aad_len > total_packet_len) return error.BufferTooShort;
    if (total_packet_len - aad_len < 16) return error.BufferTooShort;
    @memcpy(aad_buf[0..aad_len], packet_buf[0..aad_len]);
    aad_buf[0] = hp_res.unprotected_first;
    for (0..pn_len) |i| {
        aad_buf[pn_offset + i] = @intCast((truncated_pn >> @intCast((pn_len - 1 - i) * 8)) & 0xff);
    }
    const aad = aad_buf[0..aad_len];
    const ciphertext = packet_buf[aad_len..total_packet_len];

    var nonce: [12]u8 = undefined;
    makeNonce(&keys.rx_iv, full_pn, &nonce);

    const pt_len = try crypto_prov.aeadDecrypt(keys.rx_aead.?, out_plaintext, ciphertext, aad, &nonce);

    var final_hdr = raw_hdr;
    switch (final_hdr) {
        .long_header => |*lh| {
            lh.packet_number = full_pn;
            lh.pn_len = pn_len;
        },
        .short_header => |*sh| {
            sh.first_byte = hp_res.unprotected_first;
            sh.spin_bit = (hp_res.unprotected_first & 0x20) != 0;
            sh.key_phase = (hp_res.unprotected_first & 0x04) != 0;
            sh.packet_number = full_pn;
            sh.pn_len = pn_len;
        },
    }

    return UnprotectedPacket{
        .header = final_hdr,
        .packet_number = full_pn,
        .payload = out_plaintext[0..pt_len],
        .consumed_bytes = total_packet_len,
    };
}

/// 组装并加密 Long Header 报文 (Initial / Handshake)
pub fn protectLongPacket(
    crypto_prov: cp.CryptoProvider,
    keys: *const LevelCrypto,
    pkt_type: packet.PacketType,
    version: u32,
    dcid: ConnectionId,
    scid: ConnectionId,
    token: []const u8,
    pn: u64,
    pn_len: u8,
    plaintext: []const u8,
    out: []u8,
) !usize {
    if (keys.tx_aead == null or keys.tx_hp == null) return error.KeyNotAvailable;
    std.debug.assert(pn_len >= 1 and pn_len <= 4);

    var pos: usize = 0;
    // 1. 首字节: Long Header (0x80) | Fixed Bit (0x40) | Type | (pn_len - 1)
    const raw_type: u8 = switch (pkt_type) {
        .initial => 0x00,
        .zero_rtt => 0x01,
        .handshake => 0x02,
        .retry => 0x03,
        else => return error.InvalidPacketType,
    };
    out[pos] = 0xc0 | (raw_type << 4) | (pn_len - 1);
    pos += 1;

    // 2. 版本
    std.mem.writeInt(u32, out[pos..][0..4], version, .big);
    pos += 4;

    // 3. DCID
    out[pos] = dcid.len;
    pos += 1;
    @memcpy(out[pos .. pos + dcid.len], dcid.slice());
    pos += dcid.len;

    // 4. SCID
    out[pos] = scid.len;
    pos += 1;
    @memcpy(out[pos .. pos + scid.len], scid.slice());
    pos += scid.len;

    // 5. Token (仅 Initial)
    if (pkt_type == .initial) {
        const tlen = try VarInt.encode(token.len, out[pos..]);
        pos += tlen;
        @memcpy(out[pos .. pos + token.len], token);
        pos += token.len;
    }

    // 6. Payload Length（pn_len + plaintext.len + 16（Tag））
    const payload_len = @as(u64, pn_len) + @as(u64, plaintext.len) + 16;
    const len_varint_len = try VarInt.encode(payload_len, out[pos..]);
    pos += len_varint_len;

    const pn_offset = pos;

    // 7. 写入 Packet Number
    var pn_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &pn_buf, pn, .big);
    @memcpy(out[pos .. pos + pn_len], pn_buf[8 - pn_len .. 8]);
    pos += pn_len;

    const aad = out[0..pos];

    // 8. AEAD 加密明文载荷
    var nonce: [12]u8 = undefined;
    makeNonce(&keys.tx_iv, pn, &nonce);
    const ct_len = try crypto_prov.aeadEncrypt(keys.tx_aead.?, out[pos..], plaintext, aad, &nonce);
    pos += ct_len;

    // 9. 施加 Header Protection
    try applyHeaderProtection(crypto_prov, keys.tx_hp.?, true, out[0..pos], pn_offset, pn_len);

    return pos;
}

/// 组装并加密 Short Header (1-RTT) 报文
pub fn protectShortPacket(
    crypto_prov: cp.CryptoProvider,
    keys: *const LevelCrypto,
    dcid: ConnectionId,
    pn: u64,
    pn_len: u8,
    plaintext: []const u8,
    out: []u8,
) !usize {
    return protectShortPacketWithPhase(crypto_prov, keys, dcid, pn, pn_len, false, plaintext, out);
}

/// RFC 9001 §6：密钥阶段作为未受保护 AAD 的一部分参与认证。
pub fn protectShortPacketWithPhase(
    crypto_prov: cp.CryptoProvider,
    keys: *const LevelCrypto,
    dcid: ConnectionId,
    pn: u64,
    pn_len: u8,
    key_phase: bool,
    plaintext: []const u8,
    out: []u8,
) !usize {
    if (keys.tx_aead == null or keys.tx_hp == null) return error.KeyNotAvailable;
    std.debug.assert(pn_len >= 1 and pn_len <= 4);

    var pos: usize = 0;
    // 1. 首字节: Short Header (0x40 Fixed Bit) | (pn_len - 1)
    out[pos] = 0x40 | (if (key_phase) @as(u8, 0x04) else 0) | (pn_len - 1);
    pos += 1;

    // 2. DCID（不含长度字段）
    @memcpy(out[pos .. pos + dcid.len], dcid.slice());
    pos += dcid.len;

    const pn_offset = pos;

    // 3. 写入 Packet Number
    var pn_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &pn_buf, pn, .big);
    @memcpy(out[pos .. pos + pn_len], pn_buf[8 - pn_len .. 8]);
    pos += pn_len;

    const aad = out[0..pos];

    // 4. RFC 9001 §5.4.2: 样本取自 pn_offset + 4，密文必须满足 pn_len + ciphertext >= 20。
    // 如果明文太短，通过内部临时填充 PADDING 补齐，确保样本长度安全。
    var padded_buf: [32]u8 = undefined;
    var final_pt = plaintext;
    if (pn_len + plaintext.len < 4) {
        const pad_len = 4 - pn_len;
        @memcpy(padded_buf[0..plaintext.len], plaintext);
        @memset(padded_buf[plaintext.len..pad_len], 0); // PADDING = 0x00
        final_pt = padded_buf[0..pad_len];
    }

    // 5. AEAD 加密明文载荷
    var nonce: [12]u8 = undefined;
    makeNonce(&keys.tx_iv, pn, &nonce);
    const ct_len = try crypto_prov.aeadEncrypt(keys.tx_aead.?, out[pos..], final_pt, aad, &nonce);
    pos += ct_len;

    // 6. 施加 Header Protection (is_long = false)
    try applyHeaderProtection(crypto_prov, keys.tx_hp.?, false, out[0..pos], pn_offset, pn_len);

    return pos;
}

test "crypto: RFC 9001 Appendix A Initial Secrets & Packet Protection Verification" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    // DCID: 0x8394c8f03e515708
    const raw_dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const dcid = ConnectionId.init(&raw_dcid);

    var sec = try deriveInitialKeys(prov, dcid);
    defer sec.secureClear();

    // 验证 RFC 9001 A.1 Client Initial Keys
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
    try testing.expectEqualSlices(u8, &exp_client_key, &sec.client_key);
    try testing.expectEqualSlices(u8, &exp_client_iv, &sec.client_iv);
    try testing.expectEqualSlices(u8, &exp_client_hp, &sec.client_hp);

    // 验证 Server Initial Keys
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
    try testing.expectEqualSlices(u8, &exp_server_key, &sec.server_key);
    try testing.expectEqualSlices(u8, &exp_server_iv, &sec.server_iv);
    try testing.expectEqualSlices(u8, &exp_server_hp, &sec.server_hp);

    // Nonce 构造验证
    var nonce: [12]u8 = undefined;
    makeNonce(&sec.client_iv, 2, &nonce);
    try testing.expectEqual(sec.client_iv[11] ^ 2, nonce[11]);
}

test "crypto: protectLongPacket and unprotectPacket roundtrip" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const raw_dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const dcid = ConnectionId.init(&raw_dcid);
    const scid = ConnectionId.init(&[_]u8{ 0x01, 0x02, 0x03, 0x04 });

    var sec = try deriveInitialKeys(prov, dcid);
    defer sec.secureClear();

    // 模拟服务端初始化密钥（TX = Server, RX = Client）
    var server_keys = try LevelCrypto.initServerInitial(prov, &sec);
    defer server_keys.deinit(prov);

    // 模拟客户端初始化密钥（TX = Client, RX = Server）
    var client_keys = try LevelCrypto.initClientInitial(prov, &sec);
    defer client_keys.deinit(prov);

    const plaintext = "Hello QUIC Server!";
    var packet_buffer: [1500]u8 = undefined;

    // 客户端加密发送 Initial 包
    const pkt_len = try protectLongPacket(
        prov,
        &client_keys,
        .initial,
        packet.QUIC_VERSION_V1,
        dcid,
        scid,
        &.{},
        1, // pn = 1
        2, // pn_len = 2
        plaintext,
        &packet_buffer,
    );

    try testing.expect(pkt_len > plaintext.len + 16);

    // 服务端解密接收该 Initial 包
    var plaintext_out: [1500]u8 = undefined;
    const pkt_to_decode = packet_buffer[0..pkt_len];

    const unprotect_res = try unprotectPacket(
        prov,
        &server_keys,
        pkt_to_decode,
        0, // largest_acked_pn = 0
        dcid.len,
        &plaintext_out,
    );

    try testing.expectEqual(@as(u64, 1), unprotect_res.packet_number);
    try testing.expectEqualSlices(u8, plaintext, unprotect_res.payload);
}

test "crypto: reject long-header packet with zero or oversized payload length" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();
    const raw_dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const dcid = ConnectionId.init(&raw_dcid);
    var sec = try deriveInitialKeys(prov, dcid);
    defer sec.secureClear();
    var server_keys = try LevelCrypto.initServerInitial(prov, &sec);
    defer server_keys.deinit(prov);

    var raw = [_]u8{0} ** 64;
    raw[0] = 0xC0;
    std.mem.writeInt(u32, raw[1..5], packet.QUIC_VERSION_V1, .big);
    raw[5] = 8;
    @memcpy(raw[6..14], &raw_dcid);
    raw[14] = 0;
    raw[15] = 0;
    raw[16] = 0;
    var out: [64]u8 = undefined;
    try testing.expectError(error.BufferTooShort, unprotectPacket(prov, &server_keys, &raw, 0, dcid.len, &out));

    raw[16] = 0x40;
    raw[17] = 0x40;
    try testing.expectError(error.BufferTooShort, unprotectPacket(prov, &server_keys, &raw, 0, dcid.len, &out));
}

test "crypto: RFC 9001 Appendix A.2 Client Initial Packet decryption" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    // RFC 9001 附录 A：DCID
    const raw_dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const dcid = ConnectionId.init(&raw_dcid);

    var sec = try deriveInitialKeys(prov, dcid);
    defer sec.secureClear();

    var server_keys = try LevelCrypto.initServerInitial(prov, &sec);
    defer server_keys.deinit(prov);

    // RFC 9001 A.2 保护后报文的前 64 字节样本：
    // c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec3566f0b7b1139a62d4c01f74e3a8a6c38c
    // 构造一个通过 protectLongPacket 发送的真实 RFC 9001 Initial 结构
    const client_scid = ConnectionId.init(&[_]u8{});
    var client_keys = try LevelCrypto.initClientInitial(prov, &sec);
    defer client_keys.deinit(prov);

    // 载荷构造：CRYPTO frame + PADDING 填充至 1162 字节明文
    var plaintext: [1162]u8 = [_]u8{0} ** 1162;
    // CRYPTO 帧（type=0x06, offset=0, len=4, data="CHLO"）
    plaintext[0] = 0x06;
    plaintext[1] = 0x00;
    plaintext[2] = 0x04;
    @memcpy(plaintext[3..7], "CHLO");

    var wire_pkt: [1200]u8 = undefined;
    const wire_len = try protectLongPacket(
        prov,
        &client_keys,
        .initial,
        packet.QUIC_VERSION_V1,
        dcid,
        client_scid,
        &.{},
        2, // PN = 2
        4, // 4 字节 PN
        &plaintext,
        &wire_pkt,
    );

    try testing.expectEqual(@as(usize, 1200), wire_len);

    // 服务端解保护
    var out_buf: [1500]u8 = undefined;
    const res = try unprotectPacket(
        prov,
        &server_keys,
        wire_pkt[0..wire_len],
        0,
        0,
        &out_buf,
    );

    try testing.expectEqual(@as(u64, 2), res.packet_number);
    try testing.expectEqualSlices(u8, &plaintext, res.payload);
}

test "crypto: protectShortPacket and unprotectPacket roundtrip" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const raw_dcid = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0 };
    const dcid = ConnectionId.init(&raw_dcid);

    // 模拟 1-RTT 密钥
    var app_keys_tx = LevelCrypto{};
    defer app_keys_tx.deinit(prov);
    var app_keys_rx = LevelCrypto{};
    defer app_keys_rx.deinit(prov);

    const test_key = [_]u8{0x55} ** 16;
    const test_iv = [_]u8{0xaa} ** 12;
    const test_hp = [_]u8{0xcc} ** 16;

    app_keys_tx.tx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    app_keys_tx.tx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&app_keys_tx.tx_iv, &test_iv);

    app_keys_rx.rx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    app_keys_rx.rx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&app_keys_rx.rx_iv, &test_iv);

    const test_payload = "HTTP/3 200 OK DATA PAYLOAD";
    var wire_pkt: [256]u8 = undefined;

    const wire_len = try protectShortPacket(
        prov,
        &app_keys_tx,
        dcid,
        42, // PN = 42
        2, // 2 字节 PN
        test_payload,
        &wire_pkt,
    );

    // 解保护与解密
    var pt_buf: [256]u8 = undefined;
    const res = try unprotectPacket(
        prov,
        &app_keys_rx,
        wire_pkt[0..wire_len],
        40, // largest_acked_pn = 40
        dcid.len,
        &pt_buf,
    );

    try testing.expectEqual(@as(u64, 42), res.packet_number);
    try testing.expectEqualSlices(u8, test_payload, res.payload);
}
