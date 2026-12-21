//! 客户端 TLS 握手报文与密钥调度实现。
const std = @import("std");
const crypto = std.crypto;
const tls = crypto.tls;
const Sha256 = crypto.hash.sha2.Sha256;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const X25519 = crypto.dh.X25519;
const MLKem768 = crypto.kem.ml_kem.MLKem768;
const MLDSA65 = crypto.sign.mldsa.MLDSA65;
const peer_verify = @import("client_peer_verify.zig");

const client_cert_verify_context = " " ** 64 ++ "TLS 1.3, client CertificateVerify\x00";
/// 客户端认证飞行（Certificate + CertificateVerify + Finished）单记录明文上限。
const max_client_auth_flight: usize = 16384; // allow-hardcoded: TLS 1.3 握手记录明文上限

pub fn fillRandom(buf: []u8) !void {
    var filled: usize = 0;
    while (filled < buf.len) {
        const rc = std.os.linux.getrandom(buf[filled..].ptr, buf.len - filled, 0);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.RandomFailed;
        const n: usize = @intCast(rc);
        if (n == 0) return error.RandomFailed;
        filled += n;
    }
}

pub const QuicKeySet = struct {
    key: [16]u8 = undefined,
    iv: [12]u8 = undefined,
    hp: [16]u8 = undefined,
};

/// 客户端认证签名结果：TL SignatureScheme 与签名长度。
pub const ClientSignature = struct {
    scheme: u16,
    len: usize,
};

/// 回源 mTLS 客户端凭据：证书链 + 签名回调（跨模块注入，避免 zlquic 依赖 zlcore）。
pub const ClientAuth = struct {
    /// TLS Certificate 消息体：1 字节 context 长度(0) + u24 证书列表长度 + 条目。
    /// 必须覆盖客户端在 `QuicClientTls` 生命周期内的使用。
    cert_chain: []const u8,
    sign_ctx: *anyopaque,
    /// 对 message（client CertificateVerify 上下文串 || Transcript-Hash）签名。
    /// 将签名写入 out，返回 scheme 与签名长度。
    signFn: *const fn (ctx: *anyopaque, message: []const u8, out: []u8) anyerror!ClientSignature,
};

fn readU24(in: []const u8) usize {
    return (@as(usize, in[0]) << 16) | (@as(usize, in[1]) << 8) | in[2];
}

fn writeU24(dst: []u8, value: usize) void {
    dst[0] = @intCast((value >> 16) & 0xFF);
    dst[1] = @intCast((value >> 8) & 0xFF);
    dst[2] = @intCast(value & 0xFF);
}

const EncryptedExtensionsInfo = struct {
    params: ?[]const u8 = null,
    early_data: bool = false,
};

fn parseEncryptedExtensions(
    data: []const u8,
    expected_alpn: ?[]const u8,
    require_transport_params: bool,
) !EncryptedExtensionsInfo {
    if (data.len < 2) return error.InvalidEncryptedExtensions;
    const ext_len = std.mem.readInt(u16, data[0..2], .big);
    if (ext_len != data.len - 2) return error.InvalidEncryptedExtensions;
    var pos: usize = 2;
    var has_alpn = false;
    var matched_alpn = false;
    var params: ?[]const u8 = null;
    var early_data = false;
    while (pos < data.len) {
        if (data.len - pos < 4) return error.InvalidEncryptedExtensions;
        const ty = std.mem.readInt(u16, data[pos..][0..2], .big);
        const len = std.mem.readInt(u16, data[pos + 2 ..][0..2], .big);
        pos += 4;
        if (len > data.len - pos) return error.InvalidEncryptedExtensions;
        const value = data[pos..][0..len];
        if (ty == 0x10) {
            if (has_alpn or value.len < 2) return error.InvalidAlpn;
            has_alpn = true;
            const list_len = std.mem.readInt(u16, value[0..2], .big);
            if (@as(usize, list_len) + 2 != value.len) return error.InvalidAlpn;
            var apos: usize = 2;
            while (apos < value.len) {
                const proto_len = value[apos];
                apos += 1;
                if (proto_len == 0 or apos + proto_len > value.len) return error.InvalidAlpn;
                if (expected_alpn) |want| {
                    if (want.len == proto_len and std.mem.eql(u8, value[apos..][0..proto_len], want))
                        matched_alpn = true;
                }
                apos += proto_len;
            }
        } else if (ty == 0x39 or ty == 0xffa5) {
            if (params != null) return error.InvalidEncryptedExtensions;
            params = value;
        } else if (ty == 0x002a) {
            if (value.len != 0) return error.InvalidEncryptedExtensions;
            early_data = true;
        }
        pos += len;
    }
    if (expected_alpn) |want| {
        if (want.len > 0 and (!has_alpn or !matched_alpn)) return error.InvalidAlpn;
    }
    if (require_transport_params and params == null) return error.MissingTransportParameters;
    return .{ .params = params, .early_data = early_data };
}

/// 客户端保存的会话票据（最多 256B identity，覆盖常见服务端实现）。
pub const SessionTicket = struct {
    identity: [256]u8 = undefined,
    identity_len: usize = 0,
    psk: [32]u8 = undefined,
    age_add: u32 = 0,
    lifetime_sec: u32 = 0,
    received_ms: u64 = 0,
    max_early_data: u32 = 0,
};

pub const QuicClientTls = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    ca_file: ?[]const u8 = null,
    trust: ?*const peer_verify.TrustStore = null,
    verify_tls: bool = false,
    alpn: []const u8 = "doq",
    /// QUIC 必须收到 transport parameters；TLS-over-TCP 模式应关闭该要求。
    require_transport_params: bool = true,
    /// 为 false 时允许服务端不选择 ALPN（DoT/DoH over TCP）。
    require_alpn: bool = true,
    /// 为 false 时 ClientHello 不携带 ALPN；DoT 默认不协商 ALPN 以兼容旧服务端。
    include_alpn: bool = true,
    policy: peer_verify.Policy = .{},
    peer_name: []const u8 = "",
    priv_key: [32]u8 = undefined,
    pub_key: [32]u8 = undefined,
    mlkem_kp: MLKem768.KeyPair = undefined,
    server_hello_done: bool = false,
    /// 最近一次 ServerHello 选中的 key_share group（0x11ec=MLKEM768, 0x001d=X25519）。
    last_server_group: u16 = 0,
    /// 最近一次 ServerHello 选中的密码套件（0xCCA8=后量子混合, 0x1301=AES-128-GCM）。
    negotiated_suite: u16 = 0,
    transcript: Sha256,
    empty_hash: [32]u8 = undefined,
    zero_32: [32]u8 = [_]u8{0} ** 32,

    handshake_secret: [32]u8 = undefined,
    c_hs_traffic: [32]u8 = undefined,
    s_hs_traffic: [32]u8 = undefined,
    c_finished_key: [32]u8 = undefined,
    master_secret: [32]u8 = undefined,
    c_ap_traffic: [32]u8 = undefined,
    s_ap_traffic: [32]u8 = undefined,

    hs_tx: QuicKeySet = .{},
    hs_rx: QuicKeySet = .{},
    app_tx: QuicKeySet = .{},
    app_rx: QuicKeySet = .{},

    client_finished_buf: [36]u8 = undefined,
    server_transport_params: ?[]const u8 = null,
    /// 服务端发送 CertificateRequest 时使用的客户端证书凭据（回源 mTLS）。
    client_auth: ?ClientAuth = null,
    client_auth_buf: [max_client_auth_flight]u8 = undefined,

    // ── TLS 1.3 会话恢复（NewSessionTicket 解析与缓存）──
    resumption_master_secret: [32]u8 = undefined,
    resumption_ready: bool = false,
    session_ticket: ?SessionTicket = null,
    offered_psk: [32]u8 = undefined,
    offered_psk_valid: bool = false,
    using_psk: bool = false,
    /// 是否愿意在票据授权时发送 0-RTT early data。
    enable_early_data: bool = false,
    early_data_offered: bool = false,
    early_data_accepted: bool = false,
    c_early_traffic: [32]u8 = undefined,
    early_tx: QuicKeySet = .{},
    /// 每次收到/更新 NewSessionTicket 递增，供上层判断是否需要同步缓存。
    ticket_seq: u32 = 0,
    post_hs_buf: [2048]u8 = undefined,
    post_hs_len: usize = 0,

    pub fn init(io: std.Io, allocator: std.mem.Allocator, ca_file: ?[]const u8, verify_tls: bool) !QuicClientTls {
        var self = QuicClientTls{
            .io = io,
            .allocator = allocator,
            .ca_file = ca_file,
            .verify_tls = verify_tls,
            .transcript = Sha256.init(.{}),
        };
        try self.generateKeys();
        return self;
    }

    pub fn initBare() !QuicClientTls {
        return init(std.Io.Threaded.global_single_threaded.io(), std.heap.page_allocator, null, false);
    }

    fn generateKeys(self: *QuicClientTls) !void {
        var seed: [32]u8 = undefined;
        try fillRandom(&seed);
        const pair = X25519.KeyPair.generateDeterministic(seed) catch return error.TlsKeyGenFailed;
        self.priv_key = pair.secret_key;
        self.pub_key = pair.public_key;
        var mlkem_seed: [MLKem768.seed_length]u8 = undefined;
        try fillRandom(&mlkem_seed);
        self.mlkem_kp = MLKem768.KeyPair.generateDeterministic(mlkem_seed) catch return error.TlsKeyGenFailed;

        // 计算 empty hash
        Sha256.hash(&.{}, &self.empty_hash, .{});
    }

    pub fn hasUsableTicket(self: *const QuicClientTls) bool {
        const t = self.session_ticket orelse return false;
        if (t.identity_len == 0 or t.lifetime_sec == 0) return false;
        const now = self.nowMs();
        return now <= t.received_ms + @as(u64, t.lifetime_sec) * 1000;
    }

    /// 处理 1-RTT CRYPTO 投递的后握手消息（RFC 8446 §4.6.1 NewSessionTicket）。
    /// 支持跨多次回调的分片重组；未知消息类型忽略。
    pub fn processPostHandshakeCrypto(self: *QuicClientTls, data: []const u8) !void {
        if (data.len > self.post_hs_buf.len - self.post_hs_len) return error.PostHandshakeCryptoTooLarge;
        @memcpy(self.post_hs_buf[self.post_hs_len..][0..data.len], data);
        self.post_hs_len += data.len;

        var off: usize = 0;
        while (off + 4 <= self.post_hs_len) {
            const mlen = readU24(self.post_hs_buf[off + 1 .. off + 4]);
            if (self.post_hs_len - off - 4 < mlen) break;
            const msg = self.post_hs_buf[off .. off + 4 + mlen];
            if (msg[0] == 0x04) {
                self.parseNewSessionTicket(msg) catch |err| switch (err) {
                    error.TicketTooLarge => {},
                    else => return err,
                };
            }
            off += 4 + mlen;
        }
        if (off > 0) {
            std.mem.copyForwards(u8, self.post_hs_buf[0 .. self.post_hs_len - off], self.post_hs_buf[off..self.post_hs_len]);
            self.post_hs_len -= off;
        }
    }

    fn parseNewSessionTicket(self: *QuicClientTls, msg: []const u8) !void {
        if (msg.len < 4 + 4 + 4 + 1 + 2 + 2) return error.MalformedTicket;
        if (!self.resumption_ready) return error.NoResumptionSecret;
        var p: usize = 4;
        const lifetime_sec = std.mem.readInt(u32, msg[p..][0..4], .big);
        p += 4;
        const age_add = std.mem.readInt(u32, msg[p..][0..4], .big);
        p += 4;
        const nonce_len = msg[p];
        p += 1;
        if (p + nonce_len + 2 > msg.len) return error.MalformedTicket;
        const nonce = msg[p .. p + nonce_len];
        p += nonce_len;
        const ticket_len = std.mem.readInt(u16, msg[p..][0..2], .big);
        p += 2;
        if (p + ticket_len + 2 > msg.len) return error.MalformedTicket;
        const ticket = msg[p .. p + ticket_len];
        p += ticket_len;
        const ext_len = std.mem.readInt(u16, msg[p..][0..2], .big);
        p += 2;
        if (p + ext_len != msg.len) return error.MalformedTicket;

        var max_early_data: u32 = 0;
        var q = p;
        while (q + 4 <= msg.len) {
            const ext_type = std.mem.readInt(u16, msg[q..][0..2], .big);
            const e_len = std.mem.readInt(u16, msg[q + 2 ..][0..2], .big);
            q += 4;
            if (q + e_len > msg.len) return error.MalformedTicket;
            if (ext_type == 0x002a and e_len == 4) {
                max_early_data = std.mem.readInt(u32, msg[q..][0..4], .big);
            }
            q += e_len;
        }
        if (q != msg.len) return error.MalformedTicket;
        if (ticket_len == 0) return error.MalformedTicket;
        if (ticket_len > 256) return error.TicketTooLarge;

        var t = SessionTicket{
            .identity_len = ticket_len,
            .age_add = age_add,
            .lifetime_sec = lifetime_sec,
            .received_ms = self.nowMs(),
            .max_early_data = max_early_data,
        };
        @memcpy(t.identity[0..ticket_len], ticket);
        t.psk = tls.hkdfExpandLabel(HkdfSha256, self.resumption_master_secret, "resumption", nonce, 32);
        self.session_ticket = t;
        self.ticket_seq +%= 1;
    }

    fn nowMs(self: *const QuicClientTls) u64 {
        const now = std.Io.Clock.real.now(self.io);
        const ns = now.nanoseconds;
        if (ns <= 0) return 0;
        return @intCast(@divTrunc(ns, 1_000_000));
    }

    /// 构造包含 QUIC Transport Parameters 的 TLS 1.3 ClientHello 消息
    pub fn buildClientHello(
        self: *QuicClientTls,
        buf: []u8,
        host: []const u8,
        local_tp: []const u8,
    ) !usize {
        if (host.len > 0xFFFF or local_tp.len > 0xFFFF) return error.BufferTooSmall;
        if (buf.len < 1024) return error.BufferTooSmall;
        var p: usize = 0;

        // Handshake Header: Type=0x01 (ClientHello), Length=3 bytes (先留空待回填)
        buf[0] = 0x01;
        p = 4;

        // Legacy Version：0x0303（TLS 1.2）
        buf[p] = 0x03;
        buf[p + 1] = 0x03;
        p += 2;

        // Client Random（32 字节）
        try fillRandom(buf[p .. p + 32]);
        p += 32;

        // Legacy Session ID（TLS 1.3 要求为空，否则服务端拒绝）
        buf[p] = 0;
        p += 1;

        // Cipher Suites：后量子混合套件 0xCCA8 优先，经典 0x1301 作为可选回退
        std.mem.writeInt(u16, buf[p..][0..2], 4, .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 0xCCA8, .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 0x1301, .big);
        p += 2;

        // Legacy Compression：1 字节（0x00）
        buf[p] = 1;
        p += 1;
        buf[p] = 0;
        p += 1;

        // Extensions 长度留空待回填
        const ext_len_offset = p;
        p += 2;
        const ext_start = p;

        // 1. supported_versions（0x002b）-> TLS 1.3（0x0304）
        if (p + 7 > buf.len) return error.BufferTooSmall;
        std.mem.writeInt(u16, buf[p..][0..2], 0x002b, .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 3, .big); // 扩展长度
        p += 2;
        buf[p] = 2; // 版本列表长度
        p += 1;
        std.mem.writeInt(u16, buf[p..][0..2], 0x0304, .big);
        p += 2;

        // 2. supported_groups（0x000a）：先 X25519MLKEM768，后 X25519
        if (p + 10 > buf.len) return error.BufferTooSmall;
        std.mem.writeInt(u16, buf[p..][0..2], 0x000a, .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 6, .big); // 扩展长度
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 4, .big); // 组列表长度
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 0x11ec, .big); // X25519MLKEM768
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 0x001d, .big); // X25519
        p += 2;

        // 3. key_share（0x0033）：混合 X25519MLKEM768 与 X25519
        const hybrid_share = MLKem768.PublicKey.encoded_length + 32;
        const shares_len = 4 + hybrid_share + 4 + 32;
        const key_share_ext_len = 2 + shares_len;
        if (p + 4 + key_share_ext_len > buf.len) return error.BufferTooSmall;
        std.mem.writeInt(u16, buf[p..][0..2], 0x0033, .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], @intCast(key_share_ext_len), .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], @intCast(shares_len), .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 0x11ec, .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], @intCast(hybrid_share), .big);
        p += 2;
        const mlkem_public = self.mlkem_kp.public_key.toBytes();
        @memcpy(buf[p..][0..MLKem768.PublicKey.encoded_length], &mlkem_public);
        p += MLKem768.PublicKey.encoded_length;
        @memcpy(buf[p..][0..32], &self.pub_key);
        p += 32;
        std.mem.writeInt(u16, buf[p..][0..2], 0x001d, .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], 32, .big);
        p += 2;
        @memcpy(buf[p..][0..32], &self.pub_key);
        p += 32;

        // 4. server_name（SNI = 0x0000）
        if (host.len > 0) {
            if (p + 9 + host.len > buf.len) return error.BufferTooSmall;
            std.mem.writeInt(u16, buf[p..][0..2], 0x0000, .big);
            p += 2;
            const sni_list_len = host.len + 3;
            std.mem.writeInt(u16, buf[p..][0..2], @intCast(sni_list_len + 2), .big);
            p += 2;
            std.mem.writeInt(u16, buf[p..][0..2], @intCast(sni_list_len), .big);
            p += 2;
            buf[p] = 0; // host_name
            p += 1;
            std.mem.writeInt(u16, buf[p..][0..2], @intCast(host.len), .big);
            p += 2;
            @memcpy(buf[p .. p + host.len], host);
            p += host.len;
        }

        // 5. ALPN（0x0010）
        if (self.include_alpn) {
            const alpn_name = self.alpn;
            const alpn_ext_len = 2 + 1 + alpn_name.len;
            if (alpn_name.len == 0 or alpn_name.len > 255 or p + 4 + alpn_ext_len > buf.len) return error.BufferTooSmall;
            std.mem.writeInt(u16, buf[p..][0..2], 0x0010, .big);
            p += 2;
            std.mem.writeInt(u16, buf[p..][0..2], @intCast(alpn_ext_len), .big);
            p += 2;
            std.mem.writeInt(u16, buf[p..][0..2], @intCast(1 + alpn_name.len), .big);
            p += 2;
            buf[p] = @intCast(alpn_name.len);
            p += 1;
            @memcpy(buf[p..][0..alpn_name.len], alpn_name);
            p += alpn_name.len;
        }

        // 6. signature_algorithms (0x000d)：TLS 1.3 服务端据此选择 CertificateVerify 算法
        //    证书不校验，但必须声明支持集合，否则服务端直接握手失败
        if (p + 18 > buf.len) return error.BufferTooSmall;
        const sig_algs = [_]u16{ 0x0804, 0x0401, 0x0403, 0x0503, 0x0805, 0x0905 }; // ... + draft-ietf-tls-mldsa 的 mldsa65（0x0905）
        std.mem.writeInt(u16, buf[p..][0..2], 0x000d, .big);
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], @intCast(2 + sig_algs.len * 2), .big); // 扩展长度
        p += 2;
        std.mem.writeInt(u16, buf[p..][0..2], @intCast(sig_algs.len * 2), .big); // 向量长度
        p += 2;
        for (sig_algs) |alg| {
            std.mem.writeInt(u16, buf[p..][0..2], alg, .big);
            p += 2;
        }

        // 7. quic_transport_parameters（0x39）
        if (local_tp.len > 0) {
            if (p + 4 + local_tp.len > buf.len) return error.BufferTooSmall;
            std.mem.writeInt(u16, buf[p..][0..2], 0x0039, .big);
            p += 2;
            std.mem.writeInt(u16, buf[p..][0..2], @intCast(local_tp.len), .big);
            p += 2;
            @memcpy(buf[p .. p + local_tp.len], local_tp);
            p += local_tp.len;
        }

        // 8. 会话恢复：psk_key_exchange_modes + pre_shared_key（必须最后）。
        self.offered_psk_valid = false;
        self.early_data_offered = false;
        var psk_binder_off: usize = 0;
        var psk_trunc_len: usize = 0;
        if (self.session_ticket) |t| {
            if (self.hasUsableTicket()) {
                // early_data（0x002a，空扩展）：仅在票据允许且配置开启时提供 0-RTT。
                if (self.enable_early_data and t.max_early_data > 0) {
                    if (p + 4 > buf.len) return error.BufferTooSmall;
                    std.mem.writeInt(u16, buf[p..][0..2], 0x002a, .big);
                    p += 2;
                    std.mem.writeInt(u16, buf[p..][0..2], 0, .big);
                    p += 2;
                    self.early_data_offered = true;
                } else {
                    self.early_data_offered = false;
                }

                // psk_key_exchange_modes (0x002d): [psk_dhe_ke=1]
                if (p + 6 > buf.len) return error.BufferTooSmall;
                std.mem.writeInt(u16, buf[p..][0..2], 0x002d, .big);
                p += 2;
                std.mem.writeInt(u16, buf[p..][0..2], 2, .big);
                p += 2;
                buf[p] = 1;
                p += 1;
                buf[p] = 1;
                p += 1;

                const psk_ext_len = 2 + 2 + t.identity_len + 4 + 2 + 1 + 32;
                if (p + 4 + psk_ext_len > buf.len) return error.BufferTooSmall;
                std.mem.writeInt(u16, buf[p..][0..2], 0x0029, .big);
                p += 2;
                std.mem.writeInt(u16, buf[p..][0..2], @intCast(psk_ext_len), .big);
                p += 2;
                const identities_len: u16 = @intCast(2 + t.identity_len + 4);
                std.mem.writeInt(u16, buf[p..][0..2], identities_len, .big);
                p += 2;
                std.mem.writeInt(u16, buf[p..][0..2], @intCast(t.identity_len), .big);
                p += 2;
                @memcpy(buf[p..][0..t.identity_len], t.identity[0..t.identity_len]);
                p += t.identity_len;
                const now = self.nowMs();
                const age_ms = now -| t.received_ms;
                const obf: u32 = @as(u32, @truncate(age_ms)) +% t.age_add;
                std.mem.writeInt(u32, buf[p..][0..4], obf, .big);
                p += 4;
                // binders 之前即为 truncated ClientHello。
                psk_trunc_len = p;
                std.mem.writeInt(u16, buf[p..][0..2], 33, .big); // binders<33..>: 1 个 32B binder
                p += 2;
                buf[p] = 32;
                p += 1;
                psk_binder_off = p;
                @memset(buf[p .. p + 32], 0);
                p += 32;
                self.offered_psk = t.psk;
                self.offered_psk_valid = true;
            }
        }

        // 回填 extensions 长度
        const ext_len = p - ext_start;
        std.mem.writeInt(u16, buf[ext_len_offset..][0..2], @intCast(ext_len), .big);

        // 回填 ClientHello 长度 (不含 4 字节握手头部)
        const msg_len = p - 4;
        buf[1] = @intCast((msg_len >> 16) & 0xFF);
        buf[2] = @intCast((msg_len >> 8) & 0xFF);
        buf[3] = @intCast(msg_len & 0xFF);

        // pre_shared_key binder：对 truncated ClientHello 的 transcript 计算 HMAC。
        if (self.offered_psk_valid) {
            const early_secret = HkdfSha256.extract(&self.zero_32, &self.offered_psk);
            const binder_key = tls.hkdfExpandLabel(HkdfSha256, early_secret, "res binder", &self.empty_hash, 32);
            const finished_key = tls.hkdfExpandLabel(HkdfSha256, binder_key, "finished", &.{}, 32);
            var ch_hash: [32]u8 = undefined;
            Sha256.hash(buf[0..psk_trunc_len], &ch_hash, .{});
            var binder: [32]u8 = undefined;
            HmacSha256.create(&binder, &ch_hash, &finished_key);
            @memcpy(buf[psk_binder_off..][0..32], &binder);
        }

        // 累加到 transcript 滚动哈希
        self.transcript.update(buf[0..p]);

        // 0-RTT：c e traffic 使用完整 ClientHello transcript（含 binder）。
        if (self.early_data_offered) {
            const early_secret = HkdfSha256.extract(&self.zero_32, &self.offered_psk);
            var ch_hash: [32]u8 = undefined;
            Sha256.hash(buf[0..p], &ch_hash, .{});
            self.c_early_traffic = tls.hkdfExpandLabel(HkdfSha256, early_secret, "c e traffic", &ch_hash, 32);
            self.early_tx.key = tls.hkdfExpandLabel(HkdfSha256, self.c_early_traffic, "quic key", &.{}, 16);
            self.early_tx.iv = tls.hkdfExpandLabel(HkdfSha256, self.c_early_traffic, "quic iv", &.{}, 12);
            self.early_tx.hp = tls.hkdfExpandLabel(HkdfSha256, self.c_early_traffic, "quic hp", &.{}, 16);
        }

        return p;
    }

    /// 解析 ServerHello 并派生 Handshake 密钥
    pub fn processServerHello(self: *QuicClientTls, sh: []const u8) !void {
        if (self.server_hello_done) return;
        if (sh.len < 4 + 2 + 32) return error.ServerHelloTooShort;
        if (sh[0] != 0x02) return error.NotServerHello;
        const hs_len = (@as(usize, sh[1]) << 16) | (@as(usize, sh[2]) << 8) | sh[3];
        if (hs_len != sh.len - 4 or sh[4] != 3 or sh[5] != 3) return error.ServerHelloMalformed;

        // 在 ServerHello 中定位 key_share extension (0x0033) 获取服务端的 X25519 公钥
        var pos: usize = 4 + 2 + 32; // 跳过 header + version + random
        if (pos >= sh.len) return error.ServerHelloMalformed;
        const session_id_len = sh[pos];
        pos += 1;
        if (session_id_len != 0 or sh.len - pos < 3) return error.ServerHelloMalformed;
        const selected_suite = std.mem.readInt(u16, sh[pos..][0..2], .big);
        if ((selected_suite != 0x1301 and selected_suite != 0xCCA8) or sh[pos + 2] != 0) return error.ServerHelloMalformed;
        self.negotiated_suite = selected_suite;
        pos += 3;

        if (pos + 2 > sh.len) return error.ServerHelloMalformed;
        const ext_len = std.mem.readInt(u16, sh[pos..][0..2], .big);
        pos += 2;
        if (ext_len != sh.len - pos) return error.ServerHelloMalformed;
        const ext_end = sh.len;

        var server_group: u16 = 0;
        var server_x25519: [32]u8 = undefined;
        var server_mlkem_ct: [MLKem768.ciphertext_length]u8 = undefined;
        var has_server_share = false;
        var tls13 = false;
        var selected_psk = false;

        while (pos + 4 <= ext_end) {
            const ext_type = std.mem.readInt(u16, sh[pos..][0..2], .big);
            const e_len = std.mem.readInt(u16, sh[pos + 2 ..][0..2], .big);
            pos += 4;
            if (pos + e_len > ext_end) return error.ServerHelloMalformed;

            if (ext_type == 0x0033) { // key_share
                const ks_data = sh[pos .. pos + e_len];
                if (has_server_share or ks_data.len < 4) return error.ServerHelloMalformed;
                const group = std.mem.readInt(u16, ks_data[0..2], .big);
                const key_len = std.mem.readInt(u16, ks_data[2..4], .big);
                if (@as(usize, key_len) + 4 != ks_data.len) return error.ServerHelloMalformed;
                if (group == 0x11ec and key_len == MLKem768.ciphertext_length + 32) {
                    @memcpy(&server_mlkem_ct, ks_data[4..][0..MLKem768.ciphertext_length]);
                    @memcpy(&server_x25519, ks_data[4 + MLKem768.ciphertext_length ..][0..32]);
                    server_group = 0x11ec;
                    has_server_share = true;
                } else if (group == 0x001d and key_len == 32) {
                    @memcpy(&server_x25519, ks_data[4..][0..32]);
                    server_group = 0x001d;
                    has_server_share = true;
                }
            } else if (ext_type == 0x002b) {
                if (tls13 or e_len != 2 or !std.mem.eql(u8, sh[pos..][0..2], &.{ 3, 4 })) return error.ServerHelloMalformed;
                tls13 = true;
            } else if (ext_type == 0x0029) {
                if (selected_psk or e_len != 2) return error.ServerHelloMalformed;
                if (std.mem.readInt(u16, sh[pos..][0..2], .big) != 0) return error.ServerHelloMalformed;
                selected_psk = true;
            } else {
                return error.ServerHelloMalformed;
            }
            pos += e_len;
        }
        if (pos != ext_end or !tls13 or !has_server_share) return error.ServerHelloMalformed;
        self.transcript.update(sh);

        self.last_server_group = server_group;
        // RFC 10024 §4.3：共享密钥是 mlkem_ss || x25519_ss 的 64B 拼接，
        // 直接作为 HKDF-Extract 的 IKM；不能再做 SHA-256。
        var shared_secret_buf: [64]u8 = undefined;
        const shared_secret: []const u8 = if (server_group == 0x11ec) blk: {
            const mlkem_ss = self.mlkem_kp.secret_key.decaps(&server_mlkem_ct) catch return error.TlsKeyExchangeFailed;
            const x25519_ss = X25519.scalarmult(self.priv_key, server_x25519) catch return error.TlsKeyExchangeFailed;
            @memcpy(shared_secret_buf[0..32], &mlkem_ss);
            @memcpy(shared_secret_buf[32..64], &x25519_ss);
            break :blk shared_secret_buf[0..64];
        } else if (server_group == 0x001d) blk: {
            const x25519_ss = X25519.scalarmult(self.priv_key, server_x25519) catch return error.TlsKeyExchangeFailed;
            @memcpy(shared_secret_buf[0..32], &x25519_ss);
            break :blk shared_secret_buf[0..32];
        } else return error.NoServerKeyShare;

        // ============================================================================
        // 派生 Handshake Secret (RFC 8446 §7.1)
        // ============================================================================
        // Early Secret：PSK 恢复时 IKM=PSK，否则全 0（RFC 8446 §7.1）。
        const early_secret = if (selected_psk) blk: {
            if (!self.offered_psk_valid) return error.UnexpectedPsk;
            self.using_psk = true;
            break :blk HkdfSha256.extract(&self.zero_32, &self.offered_psk);
        } else blk: {
            self.using_psk = false;
            break :blk HkdfSha256.extract(&self.zero_32, &self.zero_32);
        };
        // Derived Secret = HKDF-Expand-Label(Early Secret, "derived", empty_hash, 32)
        const derived_secret = tls.hkdfExpandLabel(HkdfSha256, early_secret, "derived", &self.empty_hash, 32);
        // Handshake Secret = HKDF-Extract(salt=Derived, IKM=shared_secret)
        self.handshake_secret = HkdfSha256.extract(&derived_secret, shared_secret);

        // 锁定此时的 transcript hash (ClientHello..ServerHello)
        var t_sh = self.transcript;
        var digest_sh: [32]u8 = undefined;
        t_sh.final(&digest_sh);

        // 派生 client/server handshake traffic secret
        self.c_hs_traffic = tls.hkdfExpandLabel(HkdfSha256, self.handshake_secret, "c hs traffic", &digest_sh, 32);
        self.s_hs_traffic = tls.hkdfExpandLabel(HkdfSha256, self.handshake_secret, "s hs traffic", &digest_sh, 32);

        // 派生客户端 Finished 密钥
        self.c_finished_key = tls.hkdfExpandLabel(HkdfSha256, self.c_hs_traffic, "finished", &.{}, 32);

        // ============================================================================
        // 派生 QUIC Handshake 数据面密钥 (RFC 9001 §5.1)
        // ============================================================================
        // Client：tx = c_hs_traffic，rx = s_hs_traffic
        self.hs_tx.key = tls.hkdfExpandLabel(HkdfSha256, self.c_hs_traffic, "quic key", &.{}, 16);
        self.hs_tx.iv = tls.hkdfExpandLabel(HkdfSha256, self.c_hs_traffic, "quic iv", &.{}, 12);
        self.hs_tx.hp = tls.hkdfExpandLabel(HkdfSha256, self.c_hs_traffic, "quic hp", &.{}, 16);

        self.hs_rx.key = tls.hkdfExpandLabel(HkdfSha256, self.s_hs_traffic, "quic key", &.{}, 16);
        self.hs_rx.iv = tls.hkdfExpandLabel(HkdfSha256, self.s_hs_traffic, "quic iv", &.{}, 12);
        self.hs_rx.hp = tls.hkdfExpandLabel(HkdfSha256, self.s_hs_traffic, "quic hp", &.{}, 16);
        self.server_hello_done = true;
    }

    /// 解析服务端 Handshake Flight (EE + Cert + CV + Finished) 并构建 Client Finished
    pub fn processHandshakeFlight(self: *QuicClientTls, flight: []const u8) ![]const u8 {
        // 第一遍扫描：确认 Finished (0x14) 消息已完整到达，避免分片时提前更新 transcript
        var scan_pos: usize = 0;
        var has_finished = false;
        while (scan_pos + 4 <= flight.len) {
            const m_type = flight[scan_pos];
            const m_len = (@as(usize, flight[scan_pos + 1]) << 16) | (@as(usize, flight[scan_pos + 2]) << 8) | flight[scan_pos + 3];
            if (scan_pos + 4 + m_len > flight.len) break;
            scan_pos += 4 + m_len;
            if (m_type == 0x14) {
                has_finished = true;
                break;
            }
        }
        if (!has_finished) return error.ServerFinishedNotFound;

        const Stage = enum { encrypted_extensions, after_encrypted_extensions, certificate_verify, finished };
        var pos: usize = 0;
        var stage: Stage = .encrypted_extensions;
        var certificate: ?[]const u8 = null;
        var saw_cert_request = false;

        while (pos + 4 <= flight.len) {
            const msg_type = flight[pos];
            const msg_len = (@as(usize, flight[pos + 1]) << 16) | (@as(usize, flight[pos + 2]) << 8) | flight[pos + 3];
            if (pos + 4 + msg_len > flight.len) break;

            const msg_data = flight[pos .. pos + 4 + msg_len];

            if (stage == .after_encrypted_extensions and self.using_psk and msg_type == 0x14) {
                stage = .finished;
            } else switch (stage) {
                .encrypted_extensions => {
                    if (msg_type != 0x08) return error.InvalidHandshakeOrder;
                    const ee_info = try parseEncryptedExtensions(
                        msg_data[4..],
                        if (self.require_alpn) self.alpn else null,
                        self.require_transport_params,
                    );
                    if (ee_info.early_data and (!self.early_data_offered or !self.using_psk)) {
                        return error.UnexpectedEarlyData;
                    }
                    self.server_transport_params = ee_info.params;
                    self.early_data_accepted = ee_info.early_data;
                    stage = .after_encrypted_extensions;
                },
                .after_encrypted_extensions => {
                    if (msg_type == 0x0d) {
                        // CertificateRequest（回源 mTLS）：记录后继续等待服务端 Certificate。
                        saw_cert_request = true;
                    } else if (msg_type == 0x0b) {
                        certificate = msg_data[4..];
                        stage = .certificate_verify;
                    } else {
                        return error.InvalidHandshakeOrder;
                    }
                },
                .certificate_verify => {
                    if (msg_type != 0x0f) return error.InvalidHandshakeOrder;
                    stage = .finished;
                },
                .finished => {
                    if (msg_type != 0x14) return error.InvalidHandshakeOrder;
                },
            }
            if (msg_type == 0x0f and self.verify_tls) {
                var snapshot = self.transcript;
                var digest: [32]u8 = undefined;
                snapshot.final(&digest);
                if (self.trust) |trust| {
                    const now = std.Io.Clock.real.now(self.io);
                    const now_sec: i64 = @intCast(@divTrunc(now.nanoseconds, 1_000_000_000));
                    peer_verify.verifyTrusted(trust, certificate orelse return error.InvalidHandshakeOrder, msg_data[4..], self.peer_name, digest, now_sec, self.policy) catch |err| {
                        std.log.debug("peer verify error: {s}", .{@errorName(err)});
                        return err;
                    };
                } else {
                    peer_verify.verify(
                        self.io,
                        self.allocator,
                        self.ca_file,
                        certificate orelse return error.InvalidHandshakeOrder,
                        msg_data[4..],
                        self.peer_name,
                        digest,
                        self.policy,
                    ) catch |err| {
                        std.log.debug("peer verify error: {s}", .{@errorName(err)});
                        return err;
                    };
                }
            }

            // 1. 如果收到 Finished (0x14)，先校验 Server Finished 的 verify_data (RFC 8446 §4.4.4)
            if (msg_type == 0x14) {
                var t_before_sf = self.transcript;
                var digest_before_sf: [32]u8 = undefined;
                t_before_sf.final(&digest_before_sf);

                const s_finished_key = tls.hkdfExpandLabel(HkdfSha256, self.s_hs_traffic, "finished", &.{}, 32);
                var expected_server_vd: [32]u8 = undefined;
                HmacSha256.create(&expected_server_vd, &digest_before_sf, &s_finished_key);

                const actual_server_vd = if (msg_data.len == 36) msg_data[4..36] else return error.InvalidServerFinished;
                if (!std.mem.eql(u8, &expected_server_vd, actual_server_vd)) {
                    return error.TlsFinishedVerificationFailed;
                }
            }

            // 累加到 transcript 哈希
            self.transcript.update(msg_data);

            // 2. 如果收到 Finished (0x14)，握手服务端阶段结束，派生 1-RTT 密钥
            if (msg_type == 0x14) {
                var t_after_sf = self.transcript;
                var digest_after_sf: [32]u8 = undefined;
                t_after_sf.final(&digest_after_sf);

                // Master Secret = HKDF-Extract(salt=derived(Handshake Secret), IKM=0)
                const derived_hs = tls.hkdfExpandLabel(HkdfSha256, self.handshake_secret, "derived", &self.empty_hash, 32);
                self.master_secret = HkdfSha256.extract(&derived_hs, &self.zero_32);

                // 派生 1-RTT 应用流量密钥 (Client: tx = c_ap, rx = s_ap)
                self.c_ap_traffic = tls.hkdfExpandLabel(HkdfSha256, self.master_secret, "c ap traffic", &digest_after_sf, 32);
                self.s_ap_traffic = tls.hkdfExpandLabel(HkdfSha256, self.master_secret, "s ap traffic", &digest_after_sf, 32);

                self.app_tx.key = tls.hkdfExpandLabel(HkdfSha256, self.c_ap_traffic, "quic key", &.{}, 16);
                self.app_tx.iv = tls.hkdfExpandLabel(HkdfSha256, self.c_ap_traffic, "quic iv", &.{}, 12);
                self.app_tx.hp = tls.hkdfExpandLabel(HkdfSha256, self.c_ap_traffic, "quic hp", &.{}, 16);

                self.app_rx.key = tls.hkdfExpandLabel(HkdfSha256, self.s_ap_traffic, "quic key", &.{}, 16);
                self.app_rx.iv = tls.hkdfExpandLabel(HkdfSha256, self.s_ap_traffic, "quic iv", &.{}, 12);
                self.app_rx.hp = tls.hkdfExpandLabel(HkdfSha256, self.s_ap_traffic, "quic hp", &.{}, 16);

                // 客户端证书（仅当服务端明确请求）：Certificate + CertificateVerify。
                var out_buf: []u8 = undefined;
                var out_used: usize = 0;
                if (self.client_auth != null and saw_cert_request) {
                    out_buf = self.client_auth_buf[0..];
                    out_used = try self.buildClientAuthFlight(out_buf);
                } else {
                    out_buf = self.client_finished_buf[0..];
                }

                // Client Finished 基于当前 transcript（含 client Cert/CV 时已更新）。
                var t_fin = self.transcript;
                var digest_fin: [32]u8 = undefined;
                t_fin.final(&digest_fin);
                var verify_data: [32]u8 = undefined;
                HmacSha256.create(&verify_data, &digest_fin, &self.c_finished_key);
                const fin = out_buf[out_used..][0..36];
                fin[0] = 0x14;
                fin[1] = 0x00;
                fin[2] = 0x00;
                fin[3] = 0x20;
                @memcpy(fin[4..36], &verify_data);

                // 累加 Client Finished 到 transcript
                self.transcript.update(fin);

                // RFC 8446 §7.5：resumption_master_secret = Derive-Secret(master_secret,
                // "res master", ClientHello..client Finished)。
                var t_res = self.transcript;
                var digest_res: [32]u8 = undefined;
                t_res.final(&digest_res);
                self.resumption_master_secret = tls.hkdfExpandLabel(
                    HkdfSha256,
                    self.master_secret,
                    "res master",
                    &digest_res,
                    32,
                );
                self.resumption_ready = true;

                return out_buf[0 .. out_used + 36];
            }

            pos += 4 + msg_len;
        }

        return error.ServerFinishedNotFound;
    }

    /// 构造客户端 Certificate + CertificateVerify，返回写入长度；同时推进 transcript。
    /// 调用前 transcript 已包含服务端 Finished 与 CertificateRequest。
    fn buildClientAuthFlight(self: *QuicClientTls, out: []u8) !usize {
        const auth = self.client_auth orelse return 0;
        const chain = auth.cert_chain;
        const cert_total = 4 + chain.len;
        if (cert_total > out.len) return error.BufferTooSmall;
        out[0] = 0x0b;
        writeU24(out[1..4], chain.len);
        @memcpy(out[4..][0..chain.len], chain);
        self.transcript.update(out[0..cert_total]);

        var digest: [32]u8 = undefined;
        var snap = self.transcript;
        snap.final(&digest);
        var message: [client_cert_verify_context.len + 32]u8 = undefined;
        @memcpy(message[0..client_cert_verify_context.len], client_cert_verify_context);
        @memcpy(message[client_cert_verify_context.len..], &digest);

        var sig_buf: [MLDSA65.Signature.encoded_length]u8 = undefined;
        const sig = try auth.signFn(auth.sign_ctx, &message, &sig_buf);
        if (sig.len > sig_buf.len) return error.BufferTooSmall;
        const cv_body = 4 + sig.len;
        const cv_total = 4 + cv_body;
        if (cert_total + cv_total > out.len) return error.BufferTooSmall;
        out[cert_total] = 0x0f;
        writeU24(out[cert_total + 1 ..][0..3], cv_body);
        std.mem.writeInt(u16, out[cert_total + 4 ..][0..2], sig.scheme, .big);
        std.mem.writeInt(u16, out[cert_total + 6 ..][0..2], @intCast(sig.len), .big);
        @memcpy(out[cert_total + 8 ..][0..sig.len], sig_buf[0..sig.len]);
        self.transcript.update(out[cert_total .. cert_total + cv_total]);
        return cert_total + cv_total;
    }
};

test "quic_client_tls: builds a doq ClientHello" {
    var client = try QuicClientTls.init(std.testing.io, std.testing.allocator, null, false);
    var buf: [4096]u8 = undefined;
    const len = try client.buildClientHello(&buf, "localhost", &.{ 0x04, 0x04, 0x80, 0x10, 0x00, 0x00 });
    try std.testing.expect(len > 100);
    try std.testing.expectEqual(@as(u8, 0x01), buf[0]);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..len], "doq") != null);

    var small: [512]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, client.buildClientHello(&small, "localhost", &.{}));

    var no_alpn_client = try QuicClientTls.init(std.testing.io, std.testing.allocator, null, false);
    no_alpn_client.include_alpn = false;
    var no_alpn_buf: [4096]u8 = undefined;
    const no_alpn_len = try no_alpn_client.buildClientHello(&no_alpn_buf, "localhost", &.{});
    try std.testing.expect(std.mem.indexOf(u8, no_alpn_buf[0..no_alpn_len], "doq") == null);
}

test "quic_client_tls: encrypted extensions require doq ALPN and transport parameters" {
    const valid = [_]u8{ 0, 15, 0, 0x10, 0, 6, 0, 4, 3, 'd', 'o', 'q', 0, 0x39, 0, 1, 0 };
    try std.testing.expectEqualSlices(u8, &.{0}, (try parseEncryptedExtensions(&valid, "doq", true)).params.?);
    var bad = valid;
    bad[10] = 'h';
    try std.testing.expectError(error.InvalidAlpn, parseEncryptedExtensions(&bad, "doq", true));
    const missing_tp = [_]u8{ 0, 10, 0, 0x10, 0, 6, 0, 4, 3, 'd', 'o', 'q' };
    try std.testing.expectError(error.MissingTransportParameters, parseEncryptedExtensions(&missing_tp, "doq", true));
}

test "quic_client_tls: tls-over-tcp accepts ALPN without transport parameters" {
    const http11 = [_]u8{ 0, 15, 0, 0x10, 0, 0x0b, 0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    try std.testing.expectEqual(@as(?[]const u8, null), (try parseEncryptedExtensions(&http11, "http/1.1", false)).params);
    const empty = [_]u8{ 0, 0 };
    try std.testing.expectEqual(@as(?[]const u8, null), (try parseEncryptedExtensions(&empty, null, false)).params);
    try std.testing.expectError(error.MissingTransportParameters, parseEncryptedExtensions(&empty, null, true));
}

test "quic_client_tls: parses fragmented NewSessionTicket and derives PSK" {
    const testing = std.testing;
    var client = try QuicClientTls.init(testing.io, testing.allocator, null, false);
    client.resumption_master_secret = [_]u8{0x5a} ** 32;
    client.resumption_ready = true;

    const TicketBuilder = struct {
        fn build(buf: []u8, ticket: []const u8, nonce: []const u8, age_add: u32, lifetime: u32, early: u32) usize {
            const body_len = 4 + 4 + 1 + nonce.len + 2 + ticket.len + 2 + 8;
            buf[0] = 0x04;
            buf[1] = @intCast((body_len >> 16) & 0xFF);
            buf[2] = @intCast((body_len >> 8) & 0xFF);
            buf[3] = @intCast(body_len & 0xFF);
            var p: usize = 4;
            std.mem.writeInt(u32, buf[p..][0..4], lifetime, .big);
            p += 4;
            std.mem.writeInt(u32, buf[p..][0..4], age_add, .big);
            p += 4;
            buf[p] = @intCast(nonce.len);
            p += 1;
            @memcpy(buf[p..][0..nonce.len], nonce);
            p += nonce.len;
            std.mem.writeInt(u16, buf[p..][0..2], @intCast(ticket.len), .big);
            p += 2;
            @memcpy(buf[p..][0..ticket.len], ticket);
            p += ticket.len;
            std.mem.writeInt(u16, buf[p..][0..2], 8, .big);
            p += 2;
            std.mem.writeInt(u16, buf[p..][0..2], 0x002a, .big);
            p += 2;
            std.mem.writeInt(u16, buf[p..][0..2], 4, .big);
            p += 2;
            std.mem.writeInt(u32, buf[p..][0..4], early, .big);
            p += 4;
            return p;
        }
    };

    const nonce = [_]u8{ 0x01, 0x02, 0x03 };
    const ticket = "ticket-abc";
    var msg: [128]u8 = undefined;
    const msg_len = TicketBuilder.build(&msg, ticket, &nonce, 0x12345678, 3600, 4096);

    // 分片投递：先给 3 字节（不足握手头），再给剩余部分。
    try client.processPostHandshakeCrypto(msg[0..3]);
    try testing.expect(!client.hasUsableTicket());
    try client.processPostHandshakeCrypto(msg[3..msg_len]);
    try testing.expect(client.hasUsableTicket());

    const st = client.session_ticket.?;
    try testing.expectEqualStrings(ticket, st.identity[0..st.identity_len]);
    try testing.expectEqual(@as(u32, 0x12345678), st.age_add);
    try testing.expectEqual(@as(u32, 3600), st.lifetime_sec);
    try testing.expectEqual(@as(u32, 4096), st.max_early_data);
    const expected_psk = tls.hkdfExpandLabel(HkdfSha256, client.resumption_master_secret, "resumption", &nonce, 32);
    try testing.expectEqualSlices(u8, &expected_psk, &st.psk);

    // 新票据覆盖旧票据；第二个分片边界落在消息中间。
    var msg2: [128]u8 = undefined;
    const msg2_len = TicketBuilder.build(&msg2, "ticket-new", &nonce, 7, 7200, 0);
    try client.processPostHandshakeCrypto(msg2[0 .. msg2_len - 4]);
    try testing.expectEqualStrings(ticket, client.session_ticket.?.identity[0..client.session_ticket.?.identity_len]);
    try client.processPostHandshakeCrypto(msg2[msg2_len - 4 .. msg2_len]);
    try testing.expectEqualStrings("ticket-new", client.session_ticket.?.identity[0..client.session_ticket.?.identity_len]);
    try testing.expectEqual(@as(u32, 0), client.session_ticket.?.max_early_data);
}
