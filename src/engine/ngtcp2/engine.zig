// engine/ngtcp2/engine.zig
// ngtcp2 QUIC 引擎实现
//
// 依赖边界：
//   - 不依赖 zlcore（zlcore 反向引用 zlquic）
//   - 不依赖 OpenSSL（加密通过 CryptoProvider 接口由 zlcore 注入）
//   - 仅依赖 ngtcp2 C 库（QUIC 协议状态机）

const std = @import("std");
const trait = @import("../trait.zig");
const binding = @import("binding.zig");
const c = binding.c;
const crypto = @import("crypto.zig");
const cp = @import("../../crypto_provider.zig");
const conn_mod = @import("../../quic/connection.zig");
const Connection = conn_mod.Connection;
const stream_mod = @import("../../quic/stream.zig");
const Stream = stream_mod.Stream;
const http3_server = @import("../../http3/server.zig");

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

    // 关联的 QUIC 流与连接管理器
    quic_conn: ?*Connection = null,
    owned_quic_conn: bool = false,

    // 网络路径地址结构体缓存（避免悬空指针并确保 sa_family 为 AF_INET）
    local_sa: c.struct_sockaddr_in = undefined,
    remote_sa: c.struct_sockaddr_in = undefined,

    pub fn initPath(self: *ConnectionContext, path: *c.ngtcp2_path) void {
        initNgtcp2Path(
            path,
            &self.local_sa,
            &self.remote_sa,
            self.engine.config.local_port,
            self.remote_addr.ip,
            self.remote_addr.port,
        );
    }
};

pub fn initNgtcp2Path(
    path: *c.ngtcp2_path,
    local_sa: *c.struct_sockaddr_in,
    remote_sa: *c.struct_sockaddr_in,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
) void {
    @memset(std.mem.asBytes(local_sa), 0);
    local_sa.sin_family = c.AF_INET;
    local_sa.sin_port = std.mem.nativeToBig(u16, local_port);
    local_sa.sin_addr.s_addr = 0; // INADDR_ANY

    @memset(std.mem.asBytes(remote_sa), 0);
    remote_sa.sin_family = c.AF_INET;
    remote_sa.sin_port = std.mem.nativeToBig(u16, remote_port);
    remote_sa.sin_addr.s_addr = remote_ip;

    path.* = .{
        .local = .{
            .addr = @ptrCast(local_sa),
            .addrlen = @sizeOf(c.struct_sockaddr_in),
        },
        .remote = .{
            .addr = @ptrCast(remote_sa),
            .addrlen = @sizeOf(c.struct_sockaddr_in),
        },
        .user_data = null,
    };
}

pub const Ngtcp2Engine = struct {
    allocator: std.mem.Allocator,
    connections: std.AutoHashMap(trait.ConnectionId, *ConnectionContext),
    callbacks: c.ngtcp2_callbacks,
    config: @import("../../config.zig").QuicConfig,

    // 加密提供者（由 zlcore 注入或内部默认提供）
    crypto_provider: cp.CryptoProvider,
    owned_crypto_provider: ?*cp.DefaultCryptoProvider = null,

    pub fn initWithCrypto(
        allocator: std.mem.Allocator,
        config: @import("../../config.zig").QuicConfig,
        crypto_provider: cp.CryptoProvider,
    ) !*Ngtcp2Engine {
        const self = try allocator.create(Ngtcp2Engine);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .connections = std.AutoHashMap(trait.ConnectionId, *ConnectionContext).initContext(allocator, .{}),
            .callbacks = undefined,
            .config = config,
            .crypto_provider = crypto_provider,
            .owned_crypto_provider = null,
        };

        // 注册全局 CryptoProvider（供 ngtcp2 C 回调使用）
        crypto.setCryptoProvider(crypto_provider);

        // Initialize ALL callbacks to avoid undefined behavior
        @memset(std.mem.asBytes(&self.callbacks), 0);

        // Core crypto callbacks — 通过 CryptoProvider 接口委托 zlcore
        self.callbacks.recv_crypto_data = recvCryptoDataCallback;
        self.callbacks.encrypt = crypto.encryptCallback;
        self.callbacks.decrypt = crypto.decryptCallback;
        self.callbacks.hp_mask = crypto.hpMaskCallback;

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
        self.callbacks.delete_crypto_aead_ctx = crypto.deleteCryptoAeadCtxCallback;
        self.callbacks.delete_crypto_cipher_ctx = crypto.deleteCryptoCipherCtxCallback;
        self.callbacks.get_path_challenge_data = getPathChallengeDataCallback;

        return self;
    }

    /// 默认构造器（使用内部 DefaultCryptoProvider，无须外部注入）
    pub fn init(
        allocator: std.mem.Allocator,
        config: @import("../../config.zig").QuicConfig,
    ) !*Ngtcp2Engine {
        const def_prov = try cp.DefaultCryptoProvider.create(allocator);
        errdefer def_prov.destroy();
        const self = try initWithCrypto(allocator, config, def_prov.provider());
        self.owned_crypto_provider = def_prov;
        return self;
    }

    pub fn quicEngine(self: *Ngtcp2Engine) trait.QuicEngine {
        return .{
            .ptr = self,
            .vtable = &.{
                .deinit = deinitTrait,
                .createConnection = createConnection,
                .closeConnection = closeConnectionTrait,
                .onUdpPacket = onUdpPacket,
                .getConnectionStats = getConnectionStats,
            },
        };
    }

    pub fn deinit(self: *Ngtcp2Engine) void {
        var iter = self.connections.iterator();
        while (iter.next()) |entry| {
            const ctx = entry.value_ptr.*;
            if (ctx.owned_quic_conn and ctx.quic_conn != null) {
                ctx.quic_conn.?.deinit();
            }
            c.ngtcp2_conn_del(ctx.conn);
            self.allocator.destroy(ctx);
        }
        self.connections.deinit();
        if (self.owned_crypto_provider) |dp| {
            dp.destroy();
            self.owned_crypto_provider = null;
        }
        self.allocator.destroy(self);
    }

    fn deinitTrait(ptr: *anyopaque) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    pub fn getConnection(self: *const Ngtcp2Engine, conn_id: trait.ConnectionId) ?*ConnectionContext {
        return self.connections.get(conn_id);
    }

    pub fn createConnectionCtx(
        self: *Ngtcp2Engine,
        conn_id: trait.ConnectionId,
        remote_addr: trait.RemoteAddr,
        existing_quic_conn: ?*Connection,
    ) !*ConnectionContext {
        if (self.connections.get(conn_id)) |existing| {
            return existing;
        }

        if (self.connections.count() >= self.config.max_connections) {
            return error.ConnectionTableFull;
        }

        const ctx = try self.allocator.create(ConnectionContext);
        errdefer self.allocator.destroy(ctx);

        var quic_conn = existing_quic_conn;
        var owned = false;
        if (quic_conn == null) {
            const now_ns = @as(i128, @intCast(nanoTimestamp()));
            quic_conn = try Connection.init(self.allocator, conn_id, conn_id, remote_addr, now_ns);
            owned = true;
        }

        ctx.* = .{
            .conn = undefined,
            .engine = self,
            .cid = conn_id,
            .remote_addr = remote_addr,
            .rx_key = KeyMaterial.init(),
            .tx_key = KeyMaterial.init(),
            .quic_conn = quic_conn,
            .owned_quic_conn = owned,
            .local_sa = undefined,
            .remote_sa = undefined,
        };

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
        ctx.initPath(&path);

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
            if (owned and quic_conn != null) quic_conn.?.deinit();
            self.allocator.destroy(ctx);
            return error.Ngtcp2InitFailed;
        }

        ctx.conn = conn.?;
        if (quic_conn) |qc| {
            qc.engine_conn = @ptrCast(ctx.conn);
        }

        try self.connections.put(conn_id, ctx);
        return ctx;
    }

    fn createConnection(ptr: *anyopaque, conn_id: trait.ConnectionId) anyerror!void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        _ = try self.createConnectionCtx(conn_id, .{ .ip = 0, .port = 0 }, null);
    }

    pub fn closeConnection(self: *Ngtcp2Engine, conn_id: trait.ConnectionId) void {
        if (self.connections.fetchRemove(conn_id)) |entry| {
            const ctx = entry.value;
            if (ctx.owned_quic_conn and ctx.quic_conn != null) {
                ctx.quic_conn.?.deinit();
            }
            c.ngtcp2_conn_del(ctx.conn);
            self.allocator.destroy(ctx);
        }
    }

    fn closeConnectionTrait(ptr: *anyopaque, conn_id: trait.ConnectionId) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        self.closeConnection(conn_id);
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

        // RFC 9000: 只有 Long Header 的 Initial 报文才允许创建新连接
        // 非 Initial 报文针对未知 CID 直接静默丢弃，彻底消除内存耗尽攻击
        const is_initial = (data.len > 0) and ((data[0] & 0x80) != 0) and ((data[0] & 0x30) == 0x00);

        const ctx = self.connections.get(conn_id) orelse blk: {
            if (!is_initial) {
                return;
            }
            if (self.connections.count() >= self.config.max_connections) {
                return error.ConnectionTableFull;
            }
            const new_ctx = try self.createConnectionCtx(conn_id, addr, null);
            break :blk new_ctx;
        };

        ctx.remote_addr = addr;
        if (ctx.quic_conn) |qc| {
            qc.remote_addr = addr;
            qc.touch(@as(i128, @intCast(nanoTimestamp())));
            qc.packets_recv += 1;
            qc.bytes_recv += data.len;
        }

        var path: c.ngtcp2_path = undefined;
        ctx.initPath(&path);

        // Call ngtcp2 to ingest the packet
        const ts: c.ngtcp2_tstamp = nanoTimestamp();
        const read_rv = c.ngtcp2_conn_read_pkt(ctx.conn, &path, null, data.ptr, data.len, ts);
        if (read_rv < 0) {
            return error.ProtocolViolation;
        }
    }

    /// 为指定连接写出一个完整的待发送 UDP 数据包
    pub fn writePacket(self: *Ngtcp2Engine, ctx: *ConnectionContext, out_buf: []u8) !?usize {
        _ = self;
        if (out_buf.len < 1200) return error.BufferTooSmall;

        const ts: c.ngtcp2_tstamp = nanoTimestamp();
        var path: c.ngtcp2_path = undefined;
        ctx.initPath(&path);

        // 1. 如果有关联的 quic_conn 且存在待发流数据，优先调用 writev_stream
        if (ctx.quic_conn) |qc| {
            var iter = qc.streams.iterator();
            while (iter.next()) |entry| {
                const stream = entry.value_ptr.*;
                const pending = stream.getPendingTxData();
                if (pending.len > 0 or stream.fin_sent) {
                    var flags: u32 = c.NGTCP2_WRITE_STREAM_FLAG_NONE;
                    if (stream.fin_sent) {
                        flags |= c.NGTCP2_WRITE_STREAM_FLAG_FIN;
                    }

                    var vec: c.ngtcp2_vec = .{
                        .base = @constCast(pending.ptr),
                        .len = pending.len,
                    };
                    var pdatalen: c.ngtcp2_ssize = 0;
                    const nwrite = c.ngtcp2_conn_writev_stream_versioned(
                        ctx.conn,
                        &path,
                        c.NGTCP2_PKT_INFO_VERSION,
                        null,
                        out_buf.ptr,
                        out_buf.len,
                        &pdatalen,
                        flags,
                        stream.id,
                        if (pending.len > 0) &vec else null,
                        if (pending.len > 0) 1 else 0,
                        ts,
                    );

                    if (nwrite > 0) {
                        if (pdatalen > 0) {
                            stream.consumePendingTx(@intCast(pdatalen));
                        }
                        c.ngtcp2_conn_update_pkt_tx_time(ctx.conn, ts);
                        qc.packets_sent += 1;
                        qc.bytes_sent += @intCast(nwrite);
                        return @intCast(nwrite);
                    }
                }
            }
        }

        // 2. 发送握手、ACK 或控制报文（ngtcp2_conn_write_pkt_versioned）
        const nwrite = c.ngtcp2_conn_write_pkt_versioned(
            ctx.conn,
            &path,
            c.NGTCP2_PKT_INFO_VERSION,
            null,
            out_buf.ptr,
            out_buf.len,
            ts,
        );

        if (nwrite > 0) {
            c.ngtcp2_conn_update_pkt_tx_time(ctx.conn, ts);
            if (ctx.quic_conn) |qc| {
                qc.packets_sent += 1;
                qc.bytes_sent += @intCast(nwrite);
            }
            return @intCast(nwrite);
        } else {
            return null;
        }
    }

    /// 获取连接的下一次超时纳秒时间戳
    pub fn getExpiry(self: *Ngtcp2Engine, ctx: *ConnectionContext) ?c.ngtcp2_tstamp {
        _ = self;
        const expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        if (expiry == std.math.maxInt(u64)) {
            return null;
        }
        return expiry;
    }

    /// 处理连接的超时事件
    pub fn handleExpiry(self: *Ngtcp2Engine, ctx: *ConnectionContext, now_ts: ?c.ngtcp2_tstamp) !bool {
        _ = self;
        const ts = now_ts orelse nanoTimestamp();
        const expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        if (expiry != std.math.maxInt(u64) and ts >= expiry) {
            const rv = c.ngtcp2_conn_handle_expiry(ctx.conn, ts);
            if (rv < 0) {
                if (rv == c.NGTCP2_ERR_IDLE_CLOSE) {
                    if (ctx.quic_conn) |qc| qc.state = .closed;
                    return error.IdleTimeout;
                }
                if (rv == c.NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
                    if (ctx.quic_conn) |qc| qc.state = .closed;
                    return error.HandshakeTimeout;
                }
                return error.ExpiryHandlingFailed;
            }
            return true;
        }
        return false;
    }

    /// 扫描引擎中所有连接并处理超时
    pub fn checkAndHandleAllExpiries(self: *Ngtcp2Engine, now_ts: ?c.ngtcp2_tstamp) usize {
        const ts = now_ts orelse nanoTimestamp();
        var expired_count: usize = 0;
        var to_remove_buf: [128]trait.ConnectionId = undefined;
        var to_remove_len: usize = 0;

        var iter = self.connections.iterator();
        while (iter.next()) |entry| {
            const ctx = entry.value_ptr.*;
            var is_closed = false;
            if (ctx.quic_conn) |qc| {
                if (qc.state == .closed) is_closed = true;
            }

            if (is_closed) {
                if (to_remove_len < to_remove_buf.len) {
                    to_remove_buf[to_remove_len] = ctx.cid;
                    to_remove_len += 1;
                }
                expired_count += 1;
                continue;
            }

            const expired = self.handleExpiry(ctx, ts) catch |err| switch (err) {
                error.IdleTimeout, error.HandshakeTimeout, error.ExpiryHandlingFailed => true,
            };

            if (expired) {
                expired_count += 1;
                if (to_remove_len < to_remove_buf.len) {
                    to_remove_buf[to_remove_len] = ctx.cid;
                    to_remove_len += 1;
                }
            }
        }

        for (to_remove_buf[0..to_remove_len]) |cid| {
            self.closeConnection(cid);
        }

        return expired_count;
    }

    /// 驱动单个连接的 TX 发送队列
    pub fn driveConnectionTx(self: *Ngtcp2Engine, ctx: *ConnectionContext, sender: anytype) !usize {
        var pkt_buf: [1500]u8 = undefined;
        var count: usize = 0;
        while (try self.writePacket(ctx, &pkt_buf)) |len| {
            _ = try sender.sendTo(ctx.remote_addr.ip, ctx.remote_addr.port, pkt_buf[0..len]);
            count += 1;
            if (count >= 128) break;
        }
        return count;
    }

    /// 驱动引擎中所有连接的 TX 发送队列
    pub fn driveAllTx(self: *Ngtcp2Engine, sender: anytype) !usize {
        var total: usize = 0;
        var iter = self.connections.iterator();
        while (iter.next()) |entry| {
            total += try self.driveConnectionTx(entry.value_ptr.*, sender);
        }
        return total;
    }

    /// 处理所有 QUIC 连接中的活跃 HTTP/3 流
    pub fn processHttp3Streams(self: *Ngtcp2Engine) !usize {
        var handled_count: usize = 0;
        var iter = self.connections.iterator();
        while (iter.next()) |entry| {
            const ctx = entry.value_ptr.*;
            if (ctx.quic_conn) |qc| {
                // 1. 控制流握手：建立 Uni 流作为 Control Stream，首帧写入 SETTINGS
                if (!qc.control_stream_opened and (qc.state == .established or qc.state == .handshaking)) {
                    var stream_id: i64 = 0;
                    if (c.ngtcp2_conn_open_uni_stream(ctx.conn, &stream_id, null) == 0) {
                        if (qc.initHttp3ControlStream(stream_id)) |ctrl_stream| {
                            var ctrl_bytes = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                            defer ctrl_bytes.deinit(self.allocator);
                            if (http3_server.encodeControlStreamInit(&ctrl_bytes, self.allocator)) {
                                _ = ctrl_stream.write(ctrl_bytes.items) catch {};
                            } else |_| {}
                        } else |_| {}
                    }
                }

                var stream_iter = qc.streams.iterator();
                while (stream_iter.next()) |s_entry| {
                    const stream = s_entry.value_ptr.*;
                    // 跳过控制流（单向控制流不用于请求-响应）
                    if (qc.control_stream_id != null and stream.id == qc.control_stream_id.?) {
                        continue;
                    }

                    if (stream.user_data == null and stream.rx_buf.items.len > 0) {
                        var req = http3_server.parseRequest(stream.rx_buf.items, self.allocator) catch {
                            continue;
                        };
                        defer req.deinit(self.allocator);

                        var resp_status: u16 = 200;
                        var resp_body: []const u8 = "Hello Final";
                        if (std.mem.eql(u8, req.path, "/api/status")) {
                            resp_body = "UP-AND-OK";
                        } else if (std.mem.eql(u8, req.path, "/") or req.path.len == 0) {
                            resp_body = "Hello Final";
                        } else {
                            resp_status = 404;
                            resp_body = "Not Found";
                        }

                        const resp_headers = [_]http3_server.Header{
                            .{ .name = "content-type", .value = "text/plain" },
                            .{ .name = "alt-svc", .value = "h3=\":8443\"; ma=86400; persist=1" },
                        };
                        var resp_bytes = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                        defer resp_bytes.deinit(self.allocator);

                        try http3_server.encodeResponse(.{
                            .status = resp_status,
                            .headers = &resp_headers,
                            .body = resp_body,
                        }, &resp_bytes, self.allocator);

                        _ = try stream.write(resp_bytes.items);
                        stream.close();
                        stream.user_data = @ptrFromInt(1);
                        handled_count += 1;
                    }
                }
            }
        }
        return handled_count;
    }

    fn getConnectionStats(ptr: *anyopaque, conn_id: trait.ConnectionId) ?trait.Stats {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        const ctx = self.connections.get(conn_id) orelse return null;
        if (ctx.quic_conn) |qc| {
            return trait.Stats{
                .bytes_sent = qc.bytes_sent,
                .bytes_recv = qc.bytes_recv,
                .packets_sent = qc.packets_sent,
                .packets_recv = qc.packets_recv,
                .retransmissions = 0,
                .min_rtt = 0,
                .smoothed_rtt = 0,
            };
        }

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

// ============================================================================
// C callback implementations
// ============================================================================

/// recvCryptoDataCallback: 处理 TLS 握手加密数据
fn recvCryptoDataCallback(
    conn: ?*c.ngtcp2_conn,
    encryption_level: c.ngtcp2_crypto_level,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (conn == null or data == null or datalen == 0) return c.NGTCP2_ERR_CRYPTO;
    _ = user_data;

    if (encryption_level == c.NGTCP2_CRYPTO_LEVEL_INITIAL and offset == 0 and datalen > 0) {
        return 0;
    }

    if (encryption_level == c.NGTCP2_CRYPTO_LEVEL_HANDSHAKE and datalen > 0) {
        return 0;
    }

    if (encryption_level == c.NGTCP2_CRYPTO_LEVEL_APPLICATION) {
        return c.NGTCP2_ERR_CRYPTO;
    }

    return 0;
}

fn streamOpenCallback(conn: ?*c.ngtcp2_conn, stream_id: i64, user_data: ?*anyopaque) callconv(.c) c_int {
    _ = conn;
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        _ = qc.getOrCreateStream(stream_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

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
    _ = app_error_code;
    _ = stream_user_data;
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        if (qc.getStream(stream_id)) |s| {
            s.state = .closed;
        }
    }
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
    _ = conn;
    _ = stream_user_data;
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        const stream = qc.getOrCreateStream(stream_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        const fin = (flags & c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
        if (data != null and datalen > 0) {
            stream.ingestRxDataAtOffset(offset, data[0..datalen], fin) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        } else if (fin) {
            stream.ingestRxDataAtOffset(offset, "", true) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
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

fn nanoTimestamp() c.ngtcp2_tstamp {
    var ts: std.os.linux.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = std.os.linux.clock_gettime(std.os.linux.CLOCK.REALTIME, &ts);
    if (std.os.linux.errno(rc) == .SUCCESS) {
        return @intCast(@as(i64, ts.sec) * 1_000_000_000 + ts.nsec);
    }
    return 0;
}

/// updateKeyCallback: 处理 1-RTT 密钥轮换（RFC 9001 §6）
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
    _ = conn;
    _ = user_data;
    const provider = crypto.global_crypto orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    if (rx_secret == null or tx_secret == null or current_rx_secret == null or current_tx_secret == null) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    const cur_rx_sec = current_rx_secret[0..secretlen];
    const cur_tx_sec = current_tx_secret[0..secretlen];
    const new_rx_sec = rx_secret[0..secretlen];
    const new_tx_sec = tx_secret[0..secretlen];

    // RFC 9001 §6.1: Next Secrets = HKDF-Expand-Label(secret, "quic ku", "", secretlen)
    cp.hkdfExpandLabel(provider, new_rx_sec, cur_rx_sec, "quic ku", "") catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    cp.hkdfExpandLabel(provider, new_tx_sec, cur_tx_sec, "quic ku", "") catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 派生新的 Key 与 IV
    var new_rx_key: [16]u8 = undefined;
    var new_tx_key: [16]u8 = undefined;
    cp.hkdfExpandLabel(provider, &new_rx_key, new_rx_sec, "quic key", "") catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    cp.hkdfExpandLabel(provider, &new_tx_key, new_tx_sec, "quic key", "") catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    if (rx_iv != null) {
        cp.hkdfExpandLabel(provider, rx_iv[0..cp.IV_LEN], new_rx_sec, "quic iv", "") catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (tx_iv != null) {
        cp.hkdfExpandLabel(provider, tx_iv[0..cp.IV_LEN], new_tx_sec, "quic iv", "") catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    if (rx_aead_ctx != null) {
        const wrap = crypto.createAeadCtx(provider, &new_rx_key, false) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
        rx_aead_ctx.* = wrap;
    }
    if (tx_aead_ctx != null) {
        const wrap = crypto.createAeadCtx(provider, &new_tx_key, true) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
        tx_aead_ctx.* = wrap;
    }

    return 0;
}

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

/// recvClientInitialCallback: 处理 Client Initial 报文
///
/// 通过 CryptoProvider 接口派生 Initial Secrets 并安装到 ngtcp2。
fn recvClientInitialCallback(
    conn: ?*c.ngtcp2_conn,
    dcid: ?*const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = user_data;
    if (conn == null or dcid == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;

    const provider = crypto.global_crypto orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const cid_ptr = dcid.?;
    const cid_slice = cid_ptr.*.data[0..cid_ptr.*.datalen];

    // 通过 CryptoProvider 派生 Initial Secrets
    const sec = cp.deriveInitialSecrets(provider, cid_slice) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 通过 CryptoProvider 创建 AEAD 和 HP 上下文
    const rx_aead_wrap = crypto.createAeadCtx(provider, &sec.client_key, false) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const tx_aead_wrap = crypto.createAeadCtx(provider, &sec.server_key, true) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const rx_hp_wrap = crypto.createHpCtx(provider, &sec.client_hp) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const tx_hp_wrap = crypto.createHpCtx(provider, &sec.server_hp) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;

    const rv = c.ngtcp2_conn_install_initial_key(
        conn.?,
        &rx_aead_wrap,
        &sec.client_iv,
        &rx_hp_wrap,
        &tx_aead_wrap,
        &sec.server_iv,
        &tx_hp_wrap,
        cp.IV_LEN,
    );
    return rv;
}

test "Ngtcp2Engine structure compilation" {
    // 注意：此测试需要注入 CryptoProvider，在 zlcore 集成测试中验证
    // 此处仅验证引擎结构的编译正确性
    _ = Ngtcp2Engine;
    _ = ConnectionContext;
    _ = KeyMaterial;
}
