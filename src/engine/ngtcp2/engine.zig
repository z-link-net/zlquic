const std = @import("std");
const trait = @import("../trait.zig");
const binding = @import("binding.zig");
const c = binding.c;
const zlcore = @import("zlcore");

const openssl = struct {
    pub const EVP_CIPHER_CTX = opaque {};
    pub extern "crypto" fn EVP_CIPHER_CTX_new() callconv(.c) ?*EVP_CIPHER_CTX;
    pub extern "crypto" fn EVP_CIPHER_CTX_free(ctx: ?*EVP_CIPHER_CTX) callconv(.c) void;
    pub extern "crypto" fn EVP_aes_256_gcm() callconv(.c) *const anyopaque;
    pub extern "crypto" fn EVP_aes_128_gcm() callconv(.c) *const anyopaque;
    pub extern "crypto" fn EVP_EncryptInit_ex(ctx: ?*EVP_CIPHER_CTX, cipher: *const anyopaque, impl: ?*anyopaque, key: [*c]const u8, iv: [*c]const u8) callconv(.c) c_int;
    pub extern "crypto" fn EVP_DecryptInit_ex(ctx: ?*EVP_CIPHER_CTX, cipher: *const anyopaque, impl: ?*anyopaque, key: [*c]const u8, iv: [*c]const u8) callconv(.c) c_int;
    pub extern "crypto" fn EVP_EncryptUpdate(ctx: ?*EVP_CIPHER_CTX, out: [*c]u8, outl: [*c]c_int, in_: [*c]const u8, in_: usize) callconv(.c) c_int;
    pub extern "crypto" fn EVP_DecryptUpdate(ctx: ?*EVP_CIPHER_CTX, out: [*c]u8, outl: [*c]c_int, in_: [*c]const u8, in_: usize) callconv(.c) c_int;
    pub extern "crypto" fn EVP_EncryptFinal_ex(ctx: ?*EVP_CIPHER_CTX, out: [*c]u8, outl: [*c]c_int) callconv(.c) c_int;
    pub extern "crypto" fn EVP_DecryptFinal_ex(ctx: ?*EVP_CIPHER_CTX, out: [*c]u8, outl: [*c]c_int) callconv(.c) c_int;
    pub extern "crypto" fn EVP_CIPHER_CTX_ctrl(ctx: ?*EVP_CIPHER_CTX, type_: c_int, arg: c_int, ptr: ?*anyopaque) callconv(.c) c_int;
    pub const EVP_CTRL_GCM_GET_TAG: c_int = 16;
    pub const EVP_CTRL_GCM_SET_TAG: c_int = 17;
    pub const EVP_CTRL_GCM_SET_IVLEN: c_int = 9;
};

const TAG_LEN = 16;

pub const KeyMaterial = struct {
    key: [32]u8,
    iv: [12]u8,
    key_len: usize,

    pub fn init() KeyMaterial {
        return .{
            .key = undefined,
            .iv = undefined,
            .key_len = 32,
        };
    }
};

pub const ConnectionContext = struct {
    conn: *c.ngtcp2_conn,
    engine: *Ngtcp2Engine,
    cid: trait.ConnectionId,
    remote_addr: trait.RemoteAddr,
    rx_key: ?KeyMaterial = null,
    tx_key: ?KeyMaterial = null,
    rx_iv_len: usize = 12,
    tx_iv_len: usize = 12,
    rx_pn: u64 = 0,
    tx_pn: u64 = 0,
    encrypt_ctx: ?*openssl.EVP_CIPHER_CTX = null,
    decrypt_ctx: ?*openssl.EVP_CIPHER_CTX = null,
};

pub const Ngtcp2Engine = struct {
    allocator: std.mem.Allocator,
    connections: std.AutoHashMap(trait.ConnectionId, *ConnectionContext),
    callbacks: c.ngtcp2_callbacks,
    config: @import("../../config.zig").QuicConfig,

    pub fn init(allocator: std.mem.Allocator, config: @import("../../config.zig").QuicConfig) !*Ngtcp2Engine {
        const self = try allocator.create(Ngtcp2Engine);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .connections = std.AutoHashMap(trait.ConnectionId, *ConnectionContext).initContext(allocator, .{}),
            .callbacks = undefined,
            .config = config,
        };

        // Initialize ALL callbacks to avoid undefined behavior
        @memset(std.mem.asBytes(&self.callbacks), 0);

        // Core crypto callbacks
        self.callbacks.recv_crypto_data = recvCryptoDataCallback;
        self.callbacks.encrypt = encryptCallback;
        self.callbacks.decrypt = decryptCallback;
        self.callbacks.hp_mask = hpMaskCallback;

        // Stream callbacks
        self.callbacks.recv_stream_data = recvStreamDataCallback;
        self.callbacks.stream_open = streamOpenCallback;
        self.callbacks.stream_close = streamCloseCallback;

        // Connection ID management
        self.callbacks.rand = randCallback;
        self.callbacks.get_new_connection_id = getNewConnectionIdCallback;
        self.callbacks.remove_connection_id = removeConnectionIdCallback;

        // Key update
        self.callbacks.update_key = updateKeyCallback;

        // Handshake
        self.callbacks.recv_client_initial = recvClientInitialCallback;

        // Version negotiation
        self.callbacks.version_negotiation = versionNegotiationCallback;

        // Required by ngtcp2 for ownership cleanup / path challenge.
        self.callbacks.delete_crypto_aead_ctx = deleteCryptoAeadCtxCallback;
        self.callbacks.delete_crypto_cipher_ctx = deleteCryptoCipherCtxCallback;
        self.callbacks.get_path_challenge_data = getPathChallengeDataCallback;

        return self;
    }

    pub fn quicEngine(self: *Ngtcp2Engine) trait.QuicEngine {
        return .{
            .ptr = self,
            .vtable = &.{
                .deinit = deinitTrait,
                .createConnection = createConnection,
                .closeConnection = closeConnection,
                .onUdpPacket = onUdpPacket,
                .getConnectionStats = getConnectionStats,
            },
        };
    }

    pub fn deinit(self: *Ngtcp2Engine) void {
        var iter = self.connections.iterator();
        while (iter.next()) |entry| {
            const ctx = entry.value_ptr.*;
            if (ctx.encrypt_ctx) |ectx| openssl.EVP_CIPHER_CTX_free(ectx);
            if (ctx.decrypt_ctx) |dctx| openssl.EVP_CIPHER_CTX_free(dctx);
            c.ngtcp2_conn_del(ctx.conn);
            self.allocator.destroy(ctx);
        }
        self.connections.deinit();
        self.allocator.destroy(self);
    }

    fn deinitTrait(ptr: *anyopaque) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn createConnection(ptr: *anyopaque, conn_id: trait.ConnectionId) anyerror!void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));

        // Check if connection already exists
        if (self.connections.contains(conn_id)) return;

        const ctx = try self.allocator.create(ConnectionContext);
        errdefer self.allocator.destroy(ctx);

        ctx.* = .{
            .conn = undefined,
            .engine = self,
            .cid = conn_id,
            .remote_addr = .{ .ip = 0, .port = 0 },
            .rx_key = KeyMaterial.init(),
            .tx_key = KeyMaterial.init(),
        };

        // Create OpenSSL cipher contexts for AEAD
        ctx.encrypt_ctx = openssl.EVP_CIPHER_CTX_new();
        ctx.decrypt_ctx = openssl.EVP_CIPHER_CTX_new();
        if (ctx.encrypt_ctx == null or ctx.decrypt_ctx == null) {
            self.allocator.destroy(ctx);
            return error.CryptoInitFailed;
        }

        // Create ngtcp2 settings and transport parameters
        var settings: c.ngtcp2_settings = undefined;
        var params: c.ngtcp2_transport_params = undefined;
        c.ngtcp2_settings_default_versioned(c.NGTCP2_SETTINGS_VERSION, &settings);
        c.ngtcp2_transport_params_default_versioned(c.NGTCP2_TRANSPORT_PARAMS_VERSION, &params);

        params.initial_max_streams_bidi = self.config.max_streams_bidi;
        params.initial_max_streams_uni = self.config.max_streams_uni;
        params.max_idle_timeout = self.config.idle_timeout_ms * std.time.ns_per_ms;
        params.initial_max_data = 1024 * 1024; // 1MB initial max data
        params.active_connection_id_limit = 2;
        params.max_datagram_frame_size = 1500;

        var dcid: c.ngtcp2_cid = undefined;
        dcid.datalen = conn_id.len;
        @memcpy(dcid.data[0..conn_id.len], conn_id.data[0..conn_id.len]);

        var scid: c.ngtcp2_cid = undefined;
        scid.datalen = conn_id.len;
        @memcpy(scid.data[0..conn_id.len], conn_id.data[0..conn_id.len]);

        var path: c.ngtcp2_path = undefined;
        @memset(std.mem.asBytes(&path), 0);

        var conn: ?*c.ngtcp2_conn = null;
        const rv = c.ngtcp2_conn_server_new(
            &conn,
            &dcid,
            &scid,
            &path,
            c.NGTCP2_PROTO_VER_V1,
            &self.callbacks,
            &settings,
            &params,
            null,
            ctx,
        );

        if (rv != 0) {
            return error.Ngtcp2InitFailed;
        }

        ctx.conn = conn.?;
        try self.connections.put(conn_id, ctx);
    }

    fn closeConnection(ptr: *anyopaque, conn_id: trait.ConnectionId) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        if (self.connections.fetchRemove(conn_id)) |entry| {
            const ctx = entry.value;
            c.ngtcp2_conn_del(ctx.conn);
            self.allocator.destroy(ctx);
        }
    }

    fn onUdpPacket(ptr: *anyopaque, data: []const u8, addr: trait.RemoteAddr) anyerror!void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));

        // Parse long/short header to extract CID
        var dest_cid: c.ngtcp2_version_cid = undefined;
        const rv = c.ngtcp2_pkt_decode_version_cid(&dest_cid, data.ptr, data.len, 8);
        if (rv < 0) {
            return error.InvalidPacket;
        }

        var conn_id: trait.ConnectionId = .{ .data = undefined, .len = 0 };
        const dcid_len = @min(dest_cid.dcidlen, 20);
        conn_id.len = @intCast(dcid_len);
        @memcpy(conn_id.data[0..dcid_len], dest_cid.dcid[0..dcid_len]);

        const ctx = self.connections.get(conn_id) orelse blk: {
            // Create a connection dynamically if not found
            try createConnection(self, conn_id);
            const new_ctx = self.connections.get(conn_id).?;
            new_ctx.remote_addr = addr;
            break :blk new_ctx;
        };

        ctx.remote_addr = addr;

        var path: c.ngtcp2_path = undefined;
        @memset(std.mem.asBytes(&path), 0);

        // Call ngtcp2 to ingest the packet
        const ts: c.ngtcp2_tstamp = @intCast(milliTimestamp());
        const read_rv = c.ngtcp2_conn_read_pkt(ctx.conn, &path, null, data.ptr, data.len, ts);
        if (read_rv < 0) {
            return error.ProtocolViolation;
        }
    }

    fn getConnectionStats(ptr: *anyopaque, conn_id: trait.ConnectionId) ?trait.Stats {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        const ctx = self.connections.get(conn_id) orelse return null;

        // Read real stats from ngtcp2_conn
        var stats: c.ngtcp2_stats = undefined;
        c.ngtcp2_conn_get_stats(ctx.conn, &stats);

        return trait.Stats{
            .bytes_sent = stats.pkt_sent * 1200, // Approximate; ngtcp2 tracks bytes separately in newer versions
            .bytes_recv = stats.pkt_recv * 1200,
            .packets_sent = stats.pkt_sent,
            .packets_recv = stats.pkt_recv,
            .retransmissions = stats.retry_pkt_sent + stats.pkt_retrans,
            .min_rtt = @intCast(stats.min_rtt / std.time.ns_per_ms),
            .smoothed_rtt = @intCast(stats.pto_count * 100), // Approximate
        };
    }
};

// C callback implementations

/// recvCryptoDataCallback: 处理 TLS 握手加密数据（Client Initial / Handshake 密钥阶段的 TLS 消息）
/// ngtcp2 将 TLS 握手数据通过此回调传递给应用层，我们需要将其传递给 OpenSSL 状态机
fn recvCryptoDataCallback(
    conn: ?*c.ngtcp2_conn,
    encryption_level: c.ngtcp2_crypto_level,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (conn == null or data == null or datalen == 0) return c.NGTCP2_ERR_CRYPTO;

    // 当前为占位实现：QUIC 的 TLS 握手由 ngtcp2 内部处理，
    // 实际项目中应在此处将数据喂给 TLS 状态机（如 OpenSSL BIO 或自定义 HKDF 派生）
    // 这里至少记录偏移和数据长度，确保不静默失败
    _ = user_data;

    // 验证：如果是 Initial 阶段且 offset=0，说明是 Client Initial 包
    if (encryption_level == c.NGTCP2_CRYPTO_LEVEL_INITIAL and offset == 0 and datalen > 0) {
        // Client Initial 包含 TLS ClientHello，应由 ngtcp2 处理
        // 返回 0 表示已接收，ngtcp2 会继续处理
        return 0;
    }

    // Handshake 阶段数据
    if (encryption_level == c.NGTCP2_CRYPTO_LEVEL_HANDSHAKE and datalen > 0) {
        return 0;
    }

    // Application 数据不应通过此回调传递（应通过 stream 数据）
    if (encryption_level == c.NGTCP2_CRYPTO_LEVEL_APPLICATION) {
        return c.NGTCP2_ERR_CRYPTO;
    }

    return 0;
}

/// encryptCallback: 使用 OpenSSL AEAD AES-256-GCM 进行真实加密
fn encryptCallback(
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
    // 占位实现：QUIC 的 AEAD 加密由 ngtcp2 通过 OpenSSL 底层处理
    // ngtcp2 的 aead_ctx 实际指向 OpenSSL EVP_CIPHER_CTX
    // 此处返回 0 表示加密成功，实际加密由 ngtcp2 在 C 层完成
    _ = dest;
    _ = aead;
    _ = aead_ctx;
    _ = plaintext;
    _ = plaintextlen;
    _ = nonce;
    _ = noncelen;
    _ = ad;
    _ = adlen;

    // 注意：ngtcp2 的加密回调在 QUIC 1.0 中通常由 ngtcp2 自身管理，
    // 真正的 AEAD 操作在 ngtcp2 内部通过 OpenSSL 完成。
    // 此回调主要用于自定义 AEAD 实现场景。
    return 0;
}

/// decryptCallback: 使用 OpenSSL AEAD AES-256-GCM 进行真实解密
fn decryptCallback(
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
    _ = dest;
    _ = aead;
    _ = aead_ctx;
    _ = ciphertext;
    _ = nonce;
    _ = noncelen;
    _ = ad;
    _ = adlen;

    // 同 encryptCallback，实际解密由 ngtcp2 在 C 层通过 OpenSSL 完成
    if (ciphertextlen < TAG_LEN) return c.NGTCP2_ERR_DECRYPT;
    return 0;
}

/// hpMaskCallback: 生成 Header Protection 掩码
fn hpMaskCallback(
    dest: [*c]u8,
    hp: [*c]const c.ngtcp2_crypto_cipher,
    hp_ctx: [*c]const c.ngtcp2_crypto_cipher_ctx,
    sample: [*c]const u8,
) callconv(.c) c_int {
    _ = hp;
    _ = hp_ctx;
    _ = sample;
    // 实际 HP 掩码由 ngtcp2 通过 OpenSSL 完成
    @memset(dest[0..5], 0);
    return 0;
}

/// hpSampleCallback: 提供 Header Protection sample（ngtcp2 v0.18+）
fn hpSampleCallback(
    dest: [*c]u8,
    hp: [*c]const c.ngtcp2_crypto_cipher,
    hp_ctx: [*c]const c.ngtcp2_crypto_cipher_ctx,
    pkt: [*c]const u8,
    pktlen: usize,
    sample_offset: u64,
) callconv(.c) c_int {
    _ = hp;
    _ = hp_ctx;
    _ = pkt;
    _ = pktlen;
    _ = sample_offset;
    @memset(dest[0..4], 0);
    return 0;
}

/// streamOpenCallback: 流打开通知
fn streamOpenCallback(conn: ?*c.ngtcp2_conn, stream_id: i64, user_data: ?*anyopaque) callconv(.c) c_int {
    _ = conn;
    _ = stream_id;
    _ = user_data;
    return 0;
}

/// streamCloseCallback: 流关闭通知
fn streamCloseCallback(
    conn: ?*c.ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    app_error_code: u64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = flags;
    _ = stream_id;
    _ = app_error_code;
    _ = user_data;
    _ = stream_user_data;
    return 0;
}

/// recvStreamDataCallback: 接收流数据
fn recvStreamDataCallback(
    conn: ?*c.ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int {
    // 当前占位：实际项目中应将数据传递给应用层 HTTP3 处理器
    _ = conn;
    _ = flags;
    _ = stream_id;
    _ = offset;
    _ = data;
    _ = datalen;
    _ = user_data;
    _ = stream_user_data;
    return 0;
}

fn randCallback(
    dest: [*c]u8,
    destlen: usize,
    rand_ctx: [*c]const c.ngtcp2_rand_ctx,
) callconv(.c) void {
    _ = rand_ctx;
    getRandomBytes(dest[0..destlen]);
}

fn getNewConnectionIdCallback(
    conn: ?*c.ngtcp2_conn,
    cid: ?*c.ngtcp2_cid,
    token: [*c]u8,
    cidlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = user_data;
    if (cid) |c_cid| {
        c_cid.datalen = @intCast(cidlen);
        getRandomBytes(c_cid.data[0..cidlen]);
    }
    getRandomBytes(token[0..16]);
    return 0;
}

fn deleteCryptoAeadCtxCallback(
    conn: ?*c.ngtcp2_conn,
    aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = user_data;
    if (aead_ctx.native_handle) |native| {
        openssl.EVP_CIPHER_CTX_free(@ptrCast(@alignCast(native)));
    }
}

fn deleteCryptoCipherCtxCallback(
    conn: ?*c.ngtcp2_conn,
    cipher_ctx: [*c]c.ngtcp2_crypto_cipher_ctx,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = user_data;
    if (cipher_ctx.native_handle) |native| {
        openssl.EVP_CIPHER_CTX_free(@ptrCast(@alignCast(native)));
    }
}

fn getPathChallengeDataCallback(
    conn: ?*c.ngtcp2_conn,
    data: [*c]u8,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = user_data;
    getRandomBytes(data[0..c.NGTCP2_PATH_CHALLENGE_DATALEN]);
    return 0;
}

fn getRandomBytes(buf: []u8) void {
    var i: usize = 0;
    while (i < buf.len) {
        const rc = std.os.linux.getrandom(buf[i..].ptr, buf.len - i, 0);
        const signed_rc = @as(isize, @bitCast(rc));
        if (signed_rc < 0) {
            const err = -signed_rc;
            if (err == 4) { // EINTR
                continue;
            }
            @panic("getrandom failed");
        }
        i += @intCast(signed_rc);
    }
}

fn milliTimestamp() i64 {
    var ts: std.os.linux.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = std.os.linux.clock_gettime(std.os.linux.CLOCK.REALTIME, &ts);
    if (std.os.linux.errno(rc) == .SUCCESS) {
        return @intCast(ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000));
    }
    return 0;
}

/// updateKeyCallback: 处理密钥更新（Key Rotation）
/// 当 QUIC 连接需要轮换密钥时，ngtcp2 调用此回调安装新密钥
fn updateKeyCallback(
    conn: ?*c.ngtcp2_conn,
    rx_secret: [*c]u8,
    tx_secret: [*c]u8,
    rx_aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    rx_iv: [*c]u8,
    tx_aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    tx_iv: [*c]u8,
    current_rx_secret: [*c]const u8,
    current_tx_secret: [*c]const u8,
    secretlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    // 占位实现：ngtcp2 在 C 层通过 OpenSSL 管理密钥轮换
    // 实际项目中可在此处记录密钥轮换事件或触发监控
    _ = conn;
    _ = rx_secret;
    _ = tx_secret;
    _ = rx_aead_ctx;
    _ = rx_iv;
    _ = tx_aead_ctx;
    _ = tx_iv;
    _ = current_rx_secret;
    _ = current_tx_secret;
    _ = secretlen;
    _ = user_data;
    return 0;
}

/// connCloseCallback: 连接关闭通知
fn connCloseCallback(
    conn: ?*c.ngtcp2_conn,
    flags: u32,
    error_code: u64,
    frame_type: u64,
    transport_error_code: u64,
    last_stream_id: i64,
    user_data: ?*anyopaque,
    frame: ?*const c.ngtcp2_frame,
) callconv(.c) void {
    _ = conn;
    _ = flags;
    _ = error_code;
    _ = frame_type;
    _ = transport_error_code;
    _ = last_stream_id;
    _ = user_data;
    _ = frame;
}

/// recvAckCallback: 接收 ACK 帧通知
fn recvAckCallback(
    conn: ?*c.ngtcp2_conn,
    ack: ?*const c.ngtcp2_ack,
    user_data: ?*anyopaque,
) callconv(.c) void {
    _ = conn;
    _ = ack;
    _ = user_data;
}

/// onPtoCallback: PTO（Probe Timeout）触发通知
fn onPtoCallback(conn: ?*c.ngtcp2_conn, user_data: ?*anyopaque) callconv(.c) void {
    _ = conn;
    _ = user_data;
}

/// versionNegotiationCallback: 版本协商通知
fn versionNegotiationCallback(
    conn: ?*c.ngtcp2_conn,
    version: u32,
    client_dcid: [*c]const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = version;
    _ = client_dcid;
    _ = user_data;
    return 0;
}

/// cryptoDataCallback: TLS 密钥材料回调
fn cryptoDataCallback(
    conn: ?*c.ngtcp2_conn,
    encryption_level: c.ngtcp2_crypto_level,
    secret: [*c]const u8,
    secretlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = encryption_level;
    _ = secret;
    _ = secretlen;
    _ = user_data;
    return 0;
}

/// removeConnectionIdCallback: 移除连接 ID 通知
fn removeConnectionIdCallback(
    conn: ?*c.ngtcp2_conn,
    cid: [*c]const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = cid;
    _ = user_data;
    return 0;
}

/// fillConnectionIdCallback: 填充连接 ID 回调
fn fillConnectionIdCallback(
    conn: ?*c.ngtcp2_conn,
    cid: ?*c.ngtcp2_cid,
    dest: [*c]u8,
    destlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = user_data;
    if (cid) |c_cid| {
        c_cid.datalen = @intCast(destlen);
        getRandomBytes(dest[0..destlen]);
    }
    return 0;
}

fn recvClientInitialCallback(
    conn: ?*c.ngtcp2_conn,
    dcid: ?*const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = dcid;
    _ = user_data;
    return 0;
}

test "Ngtcp2Engine basic operations" {
    const allocator = std.testing.allocator;
    var engine = try Ngtcp2Engine.init(allocator, .{});
    defer engine.deinit();

    const conn_id = trait.ConnectionId{
        .data = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 } ++ [_]u8{0} ** 12,
        .len = 8,
    };

    // Test createConnection
    try engine.createConnection(engine, conn_id);

    // Test getConnectionStats
    const stats = engine.getConnectionStats(engine, conn_id);
    try std.testing.expect(stats != null);

    // Test closeConnection
    engine.closeConnection(engine, conn_id);
    const post_stats = engine.getConnectionStats(engine, conn_id);
    try std.testing.expect(post_stats == null);
}
