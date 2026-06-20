const std = @import("std");
const trait = @import("../trait.zig");
const binding = @import("binding.zig");
const c = binding.c;
const zlcore = @import("zlcore");

pub const ConnectionContext = struct {
    conn: *c.ngtcp2_conn,
    engine: *Ngtcp2Engine,
    cid: trait.ConnectionId,
    remote_addr: trait.RemoteAddr,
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
            .connections = std.AutoHashMap(trait.ConnectionId, *ConnectionContext).init(allocator),
            .callbacks = undefined,
            .config = config,
        };

        // Initialize callbacks
        @memset(std.mem.asBytes(&self.callbacks), 0);
        self.callbacks.recv_crypto_data = recvCryptoDataCallback;
        self.callbacks.encrypt = encryptCallback;
        self.callbacks.decrypt = decryptCallback;
        self.callbacks.hp_mask = hpMaskCallback;
        self.callbacks.recv_stream_data = recvStreamDataCallback;
        self.callbacks.rand = randCallback;
        self.callbacks.get_new_connection_id = getNewConnectionIdCallback;
        self.callbacks.update_key = updateKeyCallback;
        self.callbacks.recv_client_initial = recvClientInitialCallback;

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
            .remote_addr = .{ .ip = 0, .port = 0 }, // Will be set on packets
        };

        // Create ngtcp2 settings and transport parameters
        var settings: c.ngtcp2_settings = undefined;
        var params: c.ngtcp2_transport_params = undefined;
        c.ngtcp2_settings_default_versioned(c.NGTCP2_SETTINGS_VERSION, &settings);
        c.ngtcp2_transport_params_default_versioned(c.NGTCP2_TRANSPORT_PARAMS_VERSION, &params);

        params.initial_max_streams_bidi = self.config.max_streams_bidi;
        params.initial_max_streams_uni = self.config.max_streams_uni;
        params.max_idle_timeout = self.config.idle_timeout_ms * std.time.ns_per_ms;
        
        // Initial setup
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
        
        _ = ctx;
        return trait.Stats{
            .bytes_sent = 0,
            .bytes_recv = 0,
            .packets_sent = 0,
            .packets_recv = 0,
            .retransmissions = 0,
            .min_rtt = 0,
            .smoothed_rtt = 0,
        };
    }
};

// C callback implementations
fn recvCryptoDataCallback(
    conn: ?*c.ngtcp2_conn,
    encryption_level: c.ngtcp2_crypto_level,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn; _ = encryption_level; _ = offset; _ = data; _ = datalen; _ = user_data;
    return 0;
}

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
    _ = aead; _ = aead_ctx;
    @memcpy(dest[0..plaintextlen], plaintext[0..plaintextlen]);
    @memset(dest[plaintextlen..plaintextlen + 16], 0);
    _ = nonce; _ = noncelen; _ = ad; _ = adlen;
    return 0;
}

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
    _ = aead; _ = aead_ctx;
    if (ciphertextlen < 16) return c.NGTCP2_ERR_DECRYPT;
    const plaintextlen = ciphertextlen - 16;
    @memcpy(dest[0..plaintextlen], ciphertext[0..plaintextlen]);
    _ = nonce; _ = noncelen; _ = ad; _ = adlen;
    return 0;
}

fn hpMaskCallback(
    dest: [*c]u8,
    hp: [*c]const c.ngtcp2_crypto_cipher,
    hp_ctx: [*c]const c.ngtcp2_crypto_cipher_ctx,
    sample: [*c]const u8,
) callconv(.c) c_int {
    _ = hp; _ = hp_ctx; _ = sample;
    @memset(dest[0..5], 0);
    return 0;
}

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
    _ = conn; _ = flags; _ = stream_id; _ = offset; _ = data; _ = datalen; _ = user_data; _ = stream_user_data;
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
    _ = conn; _ = user_data;
    if (cid) |c_cid| {
        c_cid.datalen = @intCast(cidlen);
        getRandomBytes(c_cid.data[0..cidlen]);
    }
    getRandomBytes(token[0..16]);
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
    _ = conn; _ = rx_secret; _ = tx_secret; _ = rx_aead_ctx; _ = rx_iv; _ = tx_aead_ctx; _ = tx_iv; _ = current_rx_secret; _ = current_tx_secret; _ = secretlen; _ = user_data;
    return 0;
}

fn recvClientInitialCallback(
    conn: ?*c.ngtcp2_conn,
    dcid: ?*const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn; _ = dcid; _ = user_data;
    return 0;
}

test "Ngtcp2Engine basic operations" {
    const allocator = std.testing.allocator;
    var engine = try Ngtcp2Engine.init(allocator, .{});
    defer engine.deinit();

    const conn_id = trait.ConnectionId{
        .data = [_]u8{1, 2, 3, 4, 5, 6, 7, 8} ++ [_]u8{0}**12,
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
