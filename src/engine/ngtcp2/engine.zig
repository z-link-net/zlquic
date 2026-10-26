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

/// Linux sockaddr_storage 等价物：128 字节 / align(usize)；容纳 sockaddr_in + sockaddr_in6。
/// Zig 0.16 std 未直接暴露 sockaddr_storage，此处手写以保持 ngtcp2_addr.addr 的可寻址与 ABI 尺寸。
pub const SockRaw = extern struct {
    storage: [128]u8 align(@alignOf(usize)) = [_]u8{0} ** 128,
};
const crypto = @import("crypto.zig");
const cp = @import("../../crypto_provider.zig");
const tp = @import("../../tls_provider.zig");
const conn_mod = @import("../../quic/connection.zig");
const Connection = conn_mod.Connection;
const stream_mod = @import("../../quic/stream.zig");
const Stream = stream_mod.Stream;
const qpack_dyn_mod = @import("../../http3/qpack_dyn.zig");
const retry_tracker_mod = @import("../../retry_buffer.zig");
const http3_server = @import("../../http3/server.zig");

pub var global_initial_crypto_ctx: c.ngtcp2_crypto_ctx = blk: {
    var ctx = std.mem.zeroes(c.ngtcp2_crypto_ctx);
    ctx.aead.max_overhead = 16;
    ctx.max_encryption = (1 << 23);
    ctx.max_decryption_failure = (1 << 52);
    break :blk ctx;
};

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

    /// 安全清零密钥材料，防止内存残留泄露
    pub fn secureClear(self: *KeyMaterial) void {
        @memset(&self.key, 0);
        @memset(&self.iv, 0);
        self.key_len = 0;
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

    // QUIC TLS 握手缓冲与状态
    ch_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    ch_received: bool = false,
    client_finished_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    handshake_state: ?*anyopaque = null,
    handshake_keys_installed: bool = false,
    handshake_complete: bool = false,
    secondary_cids: std.ArrayListUnmanaged(trait.ConnectionId) = .{ .items = &.{}, .capacity = 0 },

    /// 协商得到的 TLS 套件（决定 AEAD 算法 / HKDF 哈希 / 密钥长度）。
    /// 由 installHandshakeKey / installAppKey 安装密钥时回填，供 updateKeyCallback 使用。
    /// 默认 AES-128-GCM 保证与 Initial 密钥（RFC 9001 §5.2）以及未握手连接的旧行为一致。
    cipher_suite: tp.CipherSuite = .aes_128_gcm,

    // 活跃队列去重标志位（O(1) 判定，消除集合分配与哈希开销）
    is_tx_pending: bool = false,
    is_h3_pending: bool = false,
    is_expiry_pending: bool = false,

    // 网络路径地址结构体缓存（避免悬空指针）：
    // SockRaw (128B) 容纳 sockaddr_in / sockaddr_in6，实际写入长度记录在 *_sa_len，
    // 交给 ngtcp2_addr.addrlen。默认 IPv4 sockaddr_in 长度，initPath 按 remote_addr.family 分派重写。
    local_sa: SockRaw = .{},
    remote_sa: SockRaw = .{},
    local_sa_len: usize = @sizeOf(std.posix.sockaddr.in),
    remote_sa_len: usize = @sizeOf(std.posix.sockaddr.in),

    // 缓存下次超时时间戳，消除高频毫秒级全量 C FFI 调用开销
    cached_expiry: c.ngtcp2_tstamp = 0,

    last_ts: c.ngtcp2_tstamp = 0,

    // P3-14: keepalive 最后发送时间戳
    last_keepalive_ts: c.ngtcp2_tstamp = 0,

    // P1-4: QPACK 动态表（惰性创建，收到 encoder stream 数据时分配）
    qpack_dyn_table: ?*qpack_dyn_mod.DynTable = null,
    // P2-12: 连接级重传追踪器（惰性创建）
    retry_tracker: ?*retry_tracker_mod.RetryTracker = null,
    // P3-2: 连接级发包序号（单调递增，用于 RetryTracker.recordSent 的 packet_number）
    tx_packet_seq: u64 = 0,
    // P0-1: QPACK encoder stream ID（首次检测到流类型 0x02 后记录，
    // 后续该 stream 的全部数据路由到 DynTable，避免每包检查 data[0]）
    qpack_encoder_stream_id: ?i64 = null,

    pub fn getMonotonicTs(self: *ConnectionContext) c.ngtcp2_tstamp {
        const now = nanoTimestamp();
        const ts = @max(now, self.last_ts);
        self.last_ts = ts;
        return ts;
    }

    pub fn initPath(self: *ConnectionContext, path: *c.ngtcp2_path) void {
        initNgtcp2Path(
            path,
            &self.local_sa,
            &self.remote_sa,
            &self.local_sa_len,
            &self.remote_sa_len,
            self.engine.config.local_port,
            self.remote_addr,
        );
    }
};

/// 依据 RemoteAddr.family 填充 sockaddr_storage（v4/v6），并写出实际长度供 ngtcp2 使用。
/// 双栈监听场景下 local 用 sockaddr_in6 ::0；单栈 v4 场景仍填 sockaddr_in（保持既有观测）。
pub fn initNgtcp2Path(
    path: *c.ngtcp2_path,
    local_sa: *SockRaw,
    remote_sa: *SockRaw,
    local_sa_len: *usize,
    remote_sa_len: *usize,
    local_port: u16,
    remote: trait.RemoteAddr,
) void {
    // local：跟随 remote family，避免 v6 remote + v4 local 混配；
    // 单栈 v4 socket 场景下 remote 只会是 v4，仍然安全。
    @memset(&local_sa.storage, 0);
    @memset(&remote_sa.storage, 0);
    switch (remote.family) {
        .ipv4 => {
            const l4: *std.posix.sockaddr.in = @ptrCast(local_sa);
            l4.family = std.posix.AF.INET;
            l4.port = std.mem.nativeToBig(u16, local_port);
            l4.addr = 0; // INADDR_ANY
            local_sa_len.* = @sizeOf(std.posix.sockaddr.in);

            const r4: *std.posix.sockaddr.in = @ptrCast(remote_sa);
            r4.family = std.posix.AF.INET;
            r4.port = std.mem.nativeToBig(u16, remote.port);
            r4.addr = std.mem.nativeToBig(u32, remote.ip);
            remote_sa_len.* = @sizeOf(std.posix.sockaddr.in);
        },
        .ipv6 => {
            const l6: *std.posix.sockaddr.in6 = @ptrCast(local_sa);
            l6.family = std.posix.AF.INET6;
            l6.port = std.mem.nativeToBig(u16, local_port);
            l6.addr = [_]u8{0} ** 16;
            l6.flowinfo = 0;
            l6.scope_id = 0;
            local_sa_len.* = @sizeOf(std.posix.sockaddr.in6);

            const r6: *std.posix.sockaddr.in6 = @ptrCast(remote_sa);
            r6.family = std.posix.AF.INET6;
            r6.port = std.mem.nativeToBig(u16, remote.port);
            r6.addr = remote.ip6;
            r6.flowinfo = 0;
            r6.scope_id = 0;
            remote_sa_len.* = @sizeOf(std.posix.sockaddr.in6);
        },
    }

    // ngtcp2_addr.addrlen 为 c_uint，usize→c_uint 需显式 @intCast
    path.* = .{
        .local = .{
            .addr = @ptrCast(local_sa),
            .addrlen = @intCast(local_sa_len.*),
        },
        .remote = .{
            .addr = @ptrCast(remote_sa),
            .addrlen = @intCast(remote_sa_len.*),
        },
        .user_data = null,
    };
}

pub const Ngtcp2Engine = struct {
    /// HTTP/3 应用层请求调度器函数类型
    pub const Http3Dispatcher = struct {
        ctx: ?*anyopaque = null,
        dispatch_fn: *const fn (ctx: ?*anyopaque, req: *const http3_server.Request, resp: *http3_server.Response, allocator: std.mem.Allocator) anyerror!void,
    };
    pub const ConnectionMap = std.HashMap(trait.ConnectionId, *ConnectionContext, trait.ConnectionIdContext, std.hash_map.default_max_load_percentage);

    allocator: std.mem.Allocator,
    connections: ConnectionMap,
    callbacks: c.ngtcp2_callbacks,
    config: @import("../../config.zig").QuicConfig,

    // 活跃 TX 连接队列：仅包含有待发送数据的连接，避免全量扫描
    tx_pending_conns: std.ArrayListUnmanaged(*ConnectionContext) = .{ .items = &.{}, .capacity = 0 },

    // 活跃 H3 连接队列：仅包含有待处理 HTTP/3 流的连接，避免全量扫描
    h3_pending_conns: std.ArrayListUnmanaged(*ConnectionContext) = .{ .items = &.{}, .capacity = 0 },

    // 待超时检查连接队列：仅包含需要 checkAndHandleAllExpiries 处理的连接
    // 由 ingestPacket 在报文处理后将连接入队，避免全量遍历 connections HashMap
    expiry_pending_conns: std.ArrayListUnmanaged(*ConnectionContext) = .{ .items = &.{}, .capacity = 0 },

    // 加密提供者（由 zlcore 注入或内部默认提供）
    crypto_provider: cp.CryptoProvider,
    owned_crypto_provider: ?*cp.DefaultCryptoProvider = null,

    // TLS 握手提供者（由 zlcore 注入；为 null 时握手不会完成）
    tls_handshake_provider: ?tp.TlsHandshakeProvider = null,

    // HTTP/3 应用层请求调度器（由业务层注入，解耦协议帧与业务路由）
    http3_dispatcher: ?Http3Dispatcher = null,

    // P0-2: tx_pkt_buf 移为 driveConnectionTx 局部栈分配，消除多连接并发竞争
    // P1-4: QPACK 动态表按连接存储（惰性创建）
    // P2-12: RetryTracker 按连接存储（惰性创建）

    pub fn setTlsHandshakeProvider(self: *Ngtcp2Engine, provider: tp.TlsHandshakeProvider) void {
        self.tls_handshake_provider = provider;
    }

    pub fn setHttp3Dispatcher(self: *Ngtcp2Engine, dispatcher: Http3Dispatcher) void {
        self.http3_dispatcher = dispatcher;
    }

    pub fn initWithCrypto(
        allocator: std.mem.Allocator,
        config: @import("../../config.zig").QuicConfig,
        crypto_provider: cp.CryptoProvider,
    ) !*Ngtcp2Engine {
        const self = try allocator.create(Ngtcp2Engine);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .connections = ConnectionMap.init(allocator),
            .callbacks = undefined,
            .config = config,
            .crypto_provider = crypto_provider,
            .owned_crypto_provider = null,
        };

        // L-1: 不再设置全局 CryptoProvider；encrypt/decrypt/hp_mask 回调
        // 通过 native_handle 中的 AeadCtxWrapper/HpCtxWrapper 获取 provider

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
            // 安全清零密钥材料，防止内存残留泄露
            if (ctx.rx_key) |*km| km.secureClear();
            if (ctx.tx_key) |*km| km.secureClear();
            // P1-4: 清理 QPACK 动态表
            if (ctx.qpack_dyn_table) |dyn| {
                self.allocator.destroy(dyn);
                ctx.qpack_dyn_table = null;
            }
            // P2-12: 清理 RetryTracker
            if (ctx.retry_tracker) |rt| {
                self.allocator.destroy(rt);
                ctx.retry_tracker = null;
            }
            ctx.ch_buf.deinit(self.allocator);
            ctx.client_finished_buf.deinit(self.allocator);
            if (ctx.owned_quic_conn and ctx.quic_conn != null) {
                ctx.quic_conn.?.deinit();
            }
            c.ngtcp2_conn_del(ctx.conn);
            self.allocator.destroy(ctx);
        }
        self.connections.deinit();
        self.tx_pending_conns.deinit(self.allocator);
        self.h3_pending_conns.deinit(self.allocator);
        self.expiry_pending_conns.deinit(self.allocator);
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
        client_scid: ?trait.ConnectionId,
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
        settings.log_printf = null;
        const init_ts = nanoTimestamp();
        ctx.last_ts = init_ts;
        settings.initial_ts = init_ts;
        // ---- QuicConfig → ngtcp2 settings（此前硬编码或未接线的参数在此统一驱动）----
        settings.handshake_timeout = self.config.handshake_timeout_ms * std.time.ns_per_ms;
        settings.initial_rtt = self.config.initial_rtt_ms * std.time.ns_per_ms;
        settings.ack_thresh = self.config.ack_frequency;
        settings.max_window = self.config.initial_max_data;
        settings.max_stream_window = self.config.initial_max_stream_data_bidi_remote;
        settings.max_tx_udp_payload_size = self.config.initial_ptu;
        settings.cc_algo = switch (self.config.congestion_control) {
            .cubic => c.NGTCP2_CC_ALGO_CUBIC,
            .reno => c.NGTCP2_CC_ALGO_RENO,
            .bbr => c.NGTCP2_CC_ALGO_BBR,
        };

        params.initial_max_streams_bidi = self.config.max_streams_bidi;
        params.initial_max_streams_uni = self.config.max_streams_uni;
        params.initial_max_stream_data_bidi_local = self.config.initial_max_stream_data_bidi_local;
        params.initial_max_stream_data_bidi_remote = self.config.initial_max_stream_data_bidi_remote;
        params.initial_max_stream_data_uni = self.config.initial_max_stream_data_uni;
        params.max_idle_timeout = self.config.idle_timeout_ms * std.time.ns_per_ms;
        params.initial_max_data = self.config.initial_max_data;
        // RFC 9000 §18.2：active_connection_id_limit 最小 2；validate 已保证。
        params.active_connection_id_limit = self.config.active_connection_id_limit;
        params.max_datagram_frame_size = self.config.max_datagram_frame_size;
        params.max_ack_delay = self.config.max_ack_delay_ms * std.time.ns_per_ms;
        params.ack_delay_exponent = self.config.ack_delay_exponent;
        params.max_udp_payload_size = self.config.initial_ptu;

        var dcid: c.ngtcp2_cid = undefined;
        if (client_scid) |cscid| {
            dcid.datalen = cscid.len;
            @memcpy(dcid.data[0..cscid.len], cscid.data[0..cscid.len]);
        } else {
            dcid.datalen = conn_id.len;
            @memcpy(dcid.data[0..conn_id.len], conn_id.data[0..conn_id.len]);
        }

        var scid: c.ngtcp2_cid = undefined;
        scid.datalen = conn_id.len;
        @memcpy(scid.data[0..conn_id.len], conn_id.data[0..conn_id.len]);

        var orig_dcid: c.ngtcp2_cid = undefined;
        orig_dcid.datalen = conn_id.len;
        @memcpy(orig_dcid.data[0..conn_id.len], conn_id.data[0..conn_id.len]);

        // RFC 9000 §18.2: 服务端运输参数必须携带 original_destination_connection_id
        // （客户端首个 Initial 的 DCID）与 initial_source_connection_id（本端 SCID）。
        // ngtcp2_conn_server_new 要求 params.initial_scid_present 传入 0（内部会根据 scid 自动填充并置 1）
        params.original_dcid = orig_dcid;
        params.original_dcid_present = 1;
        params.initial_scid = scid;
        params.initial_scid_present = 0;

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
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(conn.?);
        c.ngtcp2_conn_set_initial_crypto_ctx(conn.?, &global_initial_crypto_ctx);
        c.ngtcp2_conn_set_crypto_ctx(conn.?, &global_initial_crypto_ctx);
        if (quic_conn) |qc| {
            qc.engine_conn = @ptrCast(ctx.conn);
        }

        try self.connections.put(conn_id, ctx);
        return ctx;
    }

    /// 创建客户端模式 QUIC 连接（RFC 9000 §7，ngtcp2_conn_client_new）
    /// 用于 zlquic 作为客户端发起连接的场景
    pub fn createClientConnectionCtx(
        self: *Ngtcp2Engine,
        local_scid: trait.ConnectionId,
        remote_dcid: trait.ConnectionId,
        remote_addr: trait.RemoteAddr,
    ) !*ConnectionContext {
        if (self.connections.count() >= self.config.max_connections) {
            return error.ConnectionTableFull;
        }

        const ctx = try self.allocator.create(ConnectionContext);
        errdefer self.allocator.destroy(ctx);

        const now_ns = @as(i128, @intCast(nanoTimestamp()));
        const quic_conn = try Connection.init(self.allocator, local_scid, remote_dcid, remote_addr, now_ns);

        ctx.* = .{
            .conn = undefined,
            .engine = self,
            .cid = local_scid,
            .remote_addr = remote_addr,
            .rx_key = KeyMaterial.init(),
            .tx_key = KeyMaterial.init(),
            .quic_conn = quic_conn,
            .owned_quic_conn = true,
            .local_sa = undefined,
            .remote_sa = undefined,
        };

        var settings: c.ngtcp2_settings = undefined;
        var params: c.ngtcp2_transport_params = undefined;
        c.ngtcp2_settings_default_versioned(c.NGTCP2_SETTINGS_VERSION, &settings);
        c.ngtcp2_transport_params_default_versioned(c.NGTCP2_TRANSPORT_PARAMS_VERSION, &params);
        const init_ts = nanoTimestamp();
        ctx.last_ts = init_ts;
        settings.initial_ts = init_ts;
        settings.handshake_timeout = self.config.handshake_timeout_ms * std.time.ns_per_ms;
        settings.initial_rtt = self.config.initial_rtt_ms * std.time.ns_per_ms;
        settings.max_window = self.config.initial_max_data;
        settings.max_stream_window = self.config.initial_max_stream_data_bidi_remote;
        settings.max_tx_udp_payload_size = self.config.initial_ptu;
        settings.cc_algo = switch (self.config.congestion_control) {
            .cubic => c.NGTCP2_CC_ALGO_CUBIC,
            .reno => c.NGTCP2_CC_ALGO_RENO,
            .bbr => c.NGTCP2_CC_ALGO_BBR,
        };

        params.initial_max_streams_bidi = self.config.max_streams_bidi;
        params.initial_max_streams_uni = self.config.max_streams_uni;
        params.initial_max_stream_data_bidi_local = self.config.initial_max_stream_data_bidi_local;
        params.initial_max_stream_data_bidi_remote = self.config.initial_max_stream_data_bidi_remote;
        params.initial_max_stream_data_uni = self.config.initial_max_stream_data_uni;
        params.max_idle_timeout = self.config.idle_timeout_ms * std.time.ns_per_ms;
        params.initial_max_data = self.config.initial_max_data;
        params.active_connection_id_limit = self.config.active_connection_id_limit;
        params.max_datagram_frame_size = self.config.max_datagram_frame_size;
        params.max_ack_delay = self.config.max_ack_delay_ms * std.time.ns_per_ms;
        params.ack_delay_exponent = self.config.ack_delay_exponent;
        params.max_udp_payload_size = self.config.initial_ptu;

        var scid: c.ngtcp2_cid = undefined;
        scid.datalen = local_scid.len;
        @memcpy(scid.data[0..local_scid.len], local_scid.data[0..local_scid.len]);

        var dcid: c.ngtcp2_cid = undefined;
        dcid.datalen = remote_dcid.len;
        @memcpy(dcid.data[0..remote_dcid.len], remote_dcid.data[0..remote_dcid.len]);

        var path: c.ngtcp2_path = undefined;
        ctx.initPath(&path);

        var conn: ?*c.ngtcp2_conn = null;
        const rv = c.ngtcp2_conn_client_new(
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
            quic_conn.deinit();
            self.allocator.destroy(ctx);
            return error.Ngtcp2ClientInitFailed;
        }

        ctx.conn = conn.?;
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(conn.?);
        c.ngtcp2_conn_set_initial_crypto_ctx(conn.?, &global_initial_crypto_ctx);
        c.ngtcp2_conn_set_crypto_ctx(conn.?, &global_initial_crypto_ctx);
        quic_conn.engine_conn = @ptrCast(ctx.conn);

        try self.connections.put(local_scid, ctx);
        return ctx;
    }

    fn createConnection(ptr: *anyopaque, conn_id: trait.ConnectionId) anyerror!void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        _ = try self.createConnectionCtx(conn_id, null, .{ .ip = 0, .port = 0 }, null);
    }

    pub fn closeConnection(self: *Ngtcp2Engine, conn_id: trait.ConnectionId) void {
        if (self.connections.fetchRemove(conn_id)) |entry| {
            const ctx = entry.value;

            // 从活跃队列中脱钩并清除标志位，防止悬空指针
            if (ctx.is_tx_pending) {
                ctx.is_tx_pending = false;
                for (self.tx_pending_conns.items, 0..) |c_ptr, idx| {
                    if (c_ptr == ctx) {
                        _ = self.tx_pending_conns.swapRemove(idx);
                        break;
                    }
                }
            }
            if (ctx.is_h3_pending) {
                ctx.is_h3_pending = false;
                for (self.h3_pending_conns.items, 0..) |c_ptr, idx| {
                    if (c_ptr == ctx) {
                        _ = self.h3_pending_conns.swapRemove(idx);
                        break;
                    }
                }
            }
            if (ctx.is_expiry_pending) {
                ctx.is_expiry_pending = false;
                for (self.expiry_pending_conns.items, 0..) |c_ptr, idx| {
                    if (c_ptr == ctx) {
                        _ = self.expiry_pending_conns.swapRemove(idx);
                        break;
                    }
                }
            }

            // 安全清零密钥材料，防止内存残留泄露
            if (ctx.rx_key) |*km| km.secureClear();
            if (ctx.tx_key) |*km| km.secureClear();
            // P1-4: 清理 QPACK 动态表
            if (ctx.qpack_dyn_table) |dyn| {
                self.allocator.destroy(dyn);
                ctx.qpack_dyn_table = null;
            }
            // P2-12: 清理 RetryTracker
            if (ctx.retry_tracker) |rt| {
                self.allocator.destroy(rt);
                ctx.retry_tracker = null;
            }
            ctx.ch_buf.deinit(self.allocator);
            ctx.client_finished_buf.deinit(self.allocator);
            if (ctx.handshake_state) |st| {
                if (self.tls_handshake_provider) |prov| {
                    var flight = tp.ServerFlight{
                        .server_hello = &.{},
                        .handshake_flight = &.{},
                        .state = st,
                    };
                    prov.freeFlight(self.allocator, &flight);
                }
                ctx.handshake_state = null;
            }
            if (ctx.owned_quic_conn and ctx.quic_conn != null) {
                ctx.quic_conn.?.deinit();
            }
            for (ctx.secondary_cids.items) |scid| {
                _ = self.connections.remove(scid);
            }
            ctx.secondary_cids.deinit(self.allocator);
            c.ngtcp2_conn_del(ctx.conn);
            self.allocator.destroy(ctx);
        }
    }

    fn closeConnectionTrait(ptr: *anyopaque, conn_id: trait.ConnectionId) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        self.closeConnection(conn_id);
    }

    pub fn ingestPacket(self: *Ngtcp2Engine, data: []const u8, addr: trait.RemoteAddr) anyerror!?*ConnectionContext {
        // Parse long/short header to extract CID
        var dest_cid: c.ngtcp2_version_cid = undefined;
        const rv = c.ngtcp2_pkt_decode_version_cid(&dest_cid, data.ptr, data.len, 8);
        if (rv < 0) {
            return error.InvalidPacket;
        }

        const dcid_len = @min(dest_cid.dcidlen, 20);
        const conn_id = trait.ConnectionId.init(dest_cid.dcid[0..dcid_len]);

        // RFC 9000 §14.1: 只有 >= 1200 字节且包含 Long Header 的 Initial 报文才允许创建新连接
        // 非 Initial 或小于 1200 字节的残缺 Initial 针对未知 CID 直接静默丢弃，彻底消除内存耗尽攻击
        const is_initial = (data.len >= 1200) and ((data[0] & 0x80) != 0) and ((data[0] & 0x30) == 0x00);

        var client_scid: ?trait.ConnectionId = null;
        if (dest_cid.scidlen > 0) {
            const scid_len = @min(dest_cid.scidlen, 20);
            client_scid = trait.ConnectionId.init(dest_cid.scid[0..scid_len]);
        }

        const ctx = self.connections.get(conn_id) orelse blk: {
            if (!is_initial) {
                return null;
            }
            if (self.connections.count() >= self.config.max_connections) {
                return error.ConnectionTableFull;
            }
            const new_ctx = try self.createConnectionCtx(conn_id, client_scid, addr, null);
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
        const ts: c.ngtcp2_tstamp = ctx.getMonotonicTs();
        const read_rv = c.ngtcp2_conn_read_pkt(ctx.conn, &path, null, data.ptr, data.len, ts);
        if (read_rv < 0) {
            if (read_rv == c.NGTCP2_ERR_DRAINING or read_rv == c.NGTCP2_ERR_CLOSING or read_rv == c.NGTCP2_ERR_DISCARD_PKT) {
                return null;
            }
            if (read_rv == c.NGTCP2_ERR_DROP_CONN) {
                self.closeConnection(conn_id);
                return null;
            }
            self.closeConnection(conn_id);
            return error.ProtocolViolation;
        }

        return ctx;
    }

    fn onUdpPacket(ptr: *anyopaque, data: []const u8, addr: trait.RemoteAddr) anyerror!void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        _ = try self.ingestPacket(data, addr);
    }

    /// O(1) 报文就地吸收与响应写出：只驱动命中此报文的具体连接，杜绝全表 O(N) 遍历
    pub fn onPacketIngest(self: *Ngtcp2Engine, data: []const u8, addr: trait.RemoteAddr, sender: anytype) !void {
        const ctx = (try self.ingestPacket(data, addr)) orelse return;
        _ = try self.processConnectionHttp3Streams(ctx);
        _ = try self.driveConnectionTx(ctx, sender);
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        // 标记连接需要超时检查
        self.markExpiryPending(ctx);
    }

    /// 为指定连接写出一个完整的待发送 UDP 数据包
    pub fn writePacket(self: *Ngtcp2Engine, ctx: *ConnectionContext, out_buf: []u8) !?usize {
        _ = self;
        if (out_buf.len < 1200) return error.BufferTooSmall;
        if (c.ngtcp2_conn_in_closing_period(ctx.conn) != 0 or c.ngtcp2_conn_in_draining_period(ctx.conn) != 0) {
            return null;
        }

        const ts: c.ngtcp2_tstamp = ctx.getMonotonicTs();
        var path: c.ngtcp2_path = undefined;
        ctx.initPath(&path);

        // 1. 如果有关联的 quic_conn，通过活跃 TX 流队列轮转调度待发流数据
        if (ctx.quic_conn) |qc| {
            var stream_attempts = qc.tx_pending_streams.items.len;
            while (stream_attempts > 0) : (stream_attempts -= 1) {
                const stream_id = qc.getNextTxStream() orelse break;
                const stream = qc.getStream(stream_id) orelse continue;
                const pending = stream.getPendingTxData();
                const need_fin = stream.fin_sent and !stream.fin_submitted;
                if (pending.len > 0 or need_fin) {
                    var flags: u32 = c.NGTCP2_WRITE_STREAM_FLAG_NONE;
                    if (need_fin) {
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
                        if (need_fin and pdatalen >= 0 and (pdatalen == @as(c.ngtcp2_ssize, @intCast(pending.len)) or pending.len == 0)) {
                            stream.fin_submitted = true;
                        }
                        qc.packets_sent += 1;
                        qc.bytes_sent += @intCast(nwrite);
                        return @intCast(nwrite);
                    } else if (nwrite == c.NGTCP2_ERR_STREAM_SHUT_WR or nwrite == c.NGTCP2_ERR_STREAM_NOT_FOUND) {
                        // 流在底层 ngtcp2 已处于不可写状态，清理并移出待发队列
                        stream.fin_submitted = true;
                        qc.removeStreamFromTxPending(stream.id);
                    } else if (nwrite == 0) {
                        // 拥塞控制、抗放大限制或发送窗口耗尽，本轮无法写出更多流数据，终止流扫描
                        break;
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
        const ts = if (now_ts) |nt| @max(nt, ctx.last_ts) else ctx.getMonotonicTs();
        ctx.last_ts = ts;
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
                std.log.debug("[HANDLE_EXPIRY_ERR] cid={any} rv={} ({s}) ts={} expiry={}", .{ ctx.cid, rv, c.ngtcp2_strerror(rv), ts, expiry });
                return error.ExpiryHandlingFailed;
            }
            return true;
        }
        return false;
    }

    /// 扫描待超时检查的连接并处理超时，对发生超时/PTO的连接即时驱动 TX
    /// 仅扫描 expiry_pending_conns 活跃队列，避免全量遍历 connections HashMap
    pub fn checkAndHandleAllExpiries(self: *Ngtcp2Engine, now_ts: ?c.ngtcp2_tstamp, sender: anytype) usize {
        const ts = now_ts orelse nanoTimestamp();
        var expired_count: usize = 0;
        if (self.expiry_pending_conns.items.len == 0) return 0;

        var to_remove = std.ArrayListUnmanaged(trait.ConnectionId){ .items = &.{}, .capacity = 0 };
        defer to_remove.deinit(self.allocator);

        var i: usize = 0;
        var write_idx: usize = 0;
        while (i < self.expiry_pending_conns.items.len) : (i += 1) {
            const ctx = self.expiry_pending_conns.items[i];
            var is_closed = false;
            if (ctx.quic_conn) |qc| {
                if (qc.state == .closed) is_closed = true;
            }

            if (is_closed) {
                ctx.is_expiry_pending = false;
                to_remove.append(self.allocator, ctx.cid) catch {};
                expired_count += 1;
                continue;
            }

            // 快速路径：若缓存的超时时间远在未来（ts < ctx.cached_expiry），直接跳过昂贵的 C FFI 判定与超时处理
            if (ctx.cached_expiry != 0 and ctx.cached_expiry != std.math.maxInt(u64) and ts < ctx.cached_expiry) {
                self.expiry_pending_conns.items[write_idx] = ctx;
                write_idx += 1;
                continue;
            }

            const had_expiry = self.handleExpiry(ctx, ts) catch |err| switch (err) {
                error.IdleTimeout, error.HandshakeTimeout, error.ExpiryHandlingFailed => {
                    ctx.is_expiry_pending = false;
                    expired_count += 1;
                    to_remove.append(self.allocator, ctx.cid) catch {};
                    continue;
                },
            };

            if (had_expiry) {
                if (@TypeOf(sender) != @TypeOf(null)) {
                    _ = self.driveConnectionTx(ctx, sender) catch {};
                }
            }

            // P2-3: Keepalive — 使用 ngtcp2_conn_set_keep_alive_timeout API
            // ngtcp2 会在超时后自动生成 PING 帧，通过 driveConnectionTx 发送
            if (self.config.keep_alive_interval_ms) |ka_ms| {
                if (ctx.quic_conn) |qc| {
                    if (qc.state == .established) {
                        const ka_ns: i128 = @as(i128, ka_ms) * std.time.ns_per_ms;
                        const idle_ns = ts - @as(i128, @intCast(ctx.last_keepalive_ts));
                        if (idle_ns >= ka_ns) {
                            // 设置 keep-alive 超时，ngtcp2 下次 driveConnectionTx 时自动发 PING
                            c.ngtcp2_conn_set_keep_alive_timeout(ctx.conn, @intCast(ka_ms * std.time.ns_per_ms));
                            ctx.last_keepalive_ts = @intCast(ts);
                            if (@TypeOf(sender) != @TypeOf(null)) {
                                _ = self.driveConnectionTx(ctx, sender) catch {};
                            }
                        }
                    }
                }
            }

            const next_expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
            ctx.cached_expiry = next_expiry;
            if (next_expiry != std.math.maxInt(u64)) {
                // 仍有待处理的超时定时器（如 PTO/ACK/Idle），保留在队列中继续监测
                self.expiry_pending_conns.items[write_idx] = ctx;
                write_idx += 1;
            } else {
                ctx.is_expiry_pending = false;
            }
        }
        self.expiry_pending_conns.items.len = write_idx;

        for (to_remove.items) |cid| {
            self.closeConnection(cid);
        }

        return expired_count;
    }

    /// 驱动单个连接的 TX 发送队列
    pub fn driveConnectionTx(self: *Ngtcp2Engine, ctx: *ConnectionContext, sender: anytype) !usize {
        // 清理已关闭且待发数据已清空的流（从 closed_stream_ids 队列消费，O(closed) 而非 O(all)）
        if (ctx.quic_conn) |qc| {
            qc.drainClosedStreams();
        }

        var count: usize = 0;
        const burst_limit = self.config.max_tx_burst;
        // P0-2: 局部栈分配 TX 缓冲区，消除引擎级共享缓冲区的异步竞争
        var tx_pkt_buf: [1500]u8 = undefined;
        // 编译期探测 sender 是否支持 sendToAddr（RemoteAddr 分发，v4/v6 通用）；
        // 老 sender 只有 sendTo(ip,port,data) 时保留 v4 兼容路径。
        // 注意：sender 常为指针（*UdpTransport），@hasDecl 只识别 struct，需先剥指针。
        const SenderT = @TypeOf(sender);
        const SenderStruct = if (@typeInfo(SenderT) == .pointer) @typeInfo(SenderT).pointer.child else SenderT;
        const sender_has_addr = @hasDecl(SenderStruct, "sendToAddr");
        while (try self.writePacket(ctx, &tx_pkt_buf)) |len| {
            const send_res = if (sender_has_addr)
                sender.sendToAddr(ctx.remote_addr, tx_pkt_buf[0..len])
            else
                sender.sendTo(ctx.remote_addr.ip, ctx.remote_addr.port, tx_pkt_buf[0..len]);
            _ = send_res catch |err| {
                if (err == error.WouldBlock) break;
                std.log.err("[QUIC_DRIVE_TX_ERR] sender.send ip=0x{x} port={} family={any} len={} failed: {any}", .{ ctx.remote_addr.ip, ctx.remote_addr.port, ctx.remote_addr.family, len, err });
                return err;
            };
        // P2-12: RetryTracker 记录发送的包
        // P3-2: 使用单调递增的 tx_packet_seq 作为 packet_number，而非 burst 循环计数
        if (ctx.retry_tracker) |rt| {
            ctx.tx_packet_seq += 1;
            rt.recordSent(ctx.tx_packet_seq, @intCast(len), nanoTimestamp()) catch {};
        }
            count += 1;
            if (count >= burst_limit) break;
        }
        if (count > 0) {
            c.ngtcp2_conn_update_pkt_tx_time(ctx.conn, ctx.getMonotonicTs());
            if (comptime @hasDecl(SenderStruct, "flushTx")) {
                sender.flushTx();
            }
        }
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        return count;
    }

    /// 驱动引擎中所有连接的 TX 发送队列
    pub fn driveAllTx(self: *Ngtcp2Engine, sender: anytype) !usize {
        var total: usize = 0;
        // 仅扫描活跃 TX 队列，避免全量连接扫描
        if (self.tx_pending_conns.items.len == 0) return 0;

        var i: usize = 0;
        var write_idx: usize = 0;
        while (i < self.tx_pending_conns.items.len) : (i += 1) {
            const ctx = self.tx_pending_conns.items[i];
            const sent = try self.driveConnectionTx(ctx, sender);
            total += sent;
            if (sent > 0) {
                // 仍有待发送数据，保留在队列中
                self.tx_pending_conns.items[write_idx] = ctx;
                write_idx += 1;
            } else {
                ctx.is_tx_pending = false;
            }
        }
        self.tx_pending_conns.items.len = write_idx;
        if (total > 0) {
            const SenderT = @TypeOf(sender);
            const SenderStruct = if (@typeInfo(SenderT) == .pointer) @typeInfo(SenderT).pointer.child else SenderT;
            if (comptime @hasDecl(SenderStruct, "flushTx")) {
                sender.flushTx();
            }
        }
        return total;
    }

    /// 标记连接有待发送数据，加入活跃 TX 队列（O(1) 标志位去重）
    pub fn markTxBusy(self: *Ngtcp2Engine, ctx: *ConnectionContext) void {
        if (ctx.is_tx_pending) return;
        self.tx_pending_conns.append(self.allocator, ctx) catch return;
        ctx.is_tx_pending = true;
    }

    /// 标记连接有待处理 HTTP/3 流，加入活跃 H3 队列（O(1) 标志位去重）
    pub fn markH3Pending(self: *Ngtcp2Engine, ctx: *ConnectionContext) void {
        if (ctx.is_h3_pending) return;
        self.h3_pending_conns.append(self.allocator, ctx) catch return;
        ctx.is_h3_pending = true;
    }

    /// 标记连接需要超时检查，加入待超时队列（O(1) 标志位去重）
    pub fn markExpiryPending(self: *Ngtcp2Engine, ctx: *ConnectionContext) void {
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        if (ctx.is_expiry_pending) return;
        self.expiry_pending_conns.append(self.allocator, ctx) catch return;
        ctx.is_expiry_pending = true;
    }

    /// 获取待超时队列中所有活跃连接的最早到期时间戳（纳秒）
    /// 用于动态驱动 Worker 事件循环超时时间，消除硬编码定时器引起的重传长尾延迟
    pub fn getEarliestExpiry(self: *const Ngtcp2Engine) ?u64 {
        if (self.expiry_pending_conns.items.len == 0) return null;
        var earliest: u64 = std.math.maxInt(u64);
        for (self.expiry_pending_conns.items) |ctx| {
            if (ctx.cached_expiry != 0 and ctx.cached_expiry != std.math.maxInt(u64)) {
                if (ctx.cached_expiry < earliest) {
                    earliest = ctx.cached_expiry;
                }
            }
        }
        if (earliest == std.math.maxInt(u64)) return null;
        return earliest;
    }

    /// 处理单个 QUIC 连接中的活跃 HTTP/3 流
    pub fn processConnectionHttp3Streams(self: *Ngtcp2Engine, ctx: *ConnectionContext) !usize {
        var handled_count: usize = 0;
        if (ctx.quic_conn) |qc| {
            // 1. 控制流握手：建立 Uni 流作为 Control Stream，首帧写入 SETTINGS
            if (!qc.control_stream_opened and (qc.state == .established or qc.state == .handshaking)) {
                var stream_id: i64 = 0;
                if (c.ngtcp2_conn_open_uni_stream(ctx.conn, &stream_id, null) == 0) {
                    if (qc.initHttp3ControlStream(stream_id)) |ctrl_stream| {
                        var ctrl_bytes = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                        defer ctrl_bytes.deinit(self.allocator);
                        if (http3_server.encodeControlStreamInit(&ctrl_bytes, self.allocator)) {
                            _ = ctrl_stream.write(ctrl_bytes.items) catch |err| {
                                std.log.debug("[H3_CTRL_STREAM] write failed: {any}", .{err});
                            };
                            qc.markStreamTxPending(stream_id);
                        } else |err| {
                            std.log.debug("[H3_CTRL_STREAM] encodeControlStreamInit failed: {any}", .{err});
                        }
                    } else |err| {
                        std.log.debug("[H3_CTRL_STREAM] initHttp3ControlStream failed: {any}", .{err});
                    }
                }
            }

            // L-4: 仅扫描 h3_pending_streams 活跃队列，避免全量遍历 streams HashMap
            const pending_stream_ids = qc.drainH3PendingStreams();
            for (pending_stream_ids) |sid| {
                const stream = qc.getStream(sid) orelse continue;
                // RFC 9000 §2.1 & RFC 9114 §4.1:
                // HTTP/3 请求流必须是客户端发起的双向流 (stream.id & 0x03 == 0)
                // 单向流 (stream.id & 0x02 != 0) 为 Control/QPACK 流，不作为请求解析
                if ((stream.id & 0x03) != 0) {
                    continue;
                }
                if (qc.control_stream_id != null and stream.id == qc.control_stream_id.?) {
                    continue;
                }

                const rx_data = stream.getRxData();
                if (stream.user_data == null and rx_data.len > 0) {
                    // FBA 快路径：小请求（<=4096B）零堆分配；溢出时回退到引擎 allocator
                    var parse_buf: [4096]u8 = undefined;
                    var fba_parse = std.heap.FixedBufferAllocator.init(&parse_buf);
                    const parse_alloc = fba_parse.allocator();

                    var req: http3_server.Request = undefined;
                    var req_alloc: std.mem.Allocator = undefined;

                    if (http3_server.parseRequest(rx_data, parse_alloc)) |parsed| {
                        req = parsed;
                        req_alloc = parse_alloc;
                    } else |err| {
                        if (err != error.OutOfMemory) {
                            std.log.debug("[PROCESS_H3_PARSE_ERR] stream_id={} err={}", .{ stream.id, err });
                            continue;
                        }
                        // FBA 溢出，回退到引擎 allocator 处理大请求
                        req = http3_server.parseRequest(rx_data, self.allocator) catch |err2| {
                            std.log.debug("[PROCESS_H3_PARSE_ERR_FALLBACK] stream_id={} err={}", .{ stream.id, err2 });
                            continue;
                        };
                        req_alloc = self.allocator;
                    }
                    defer req.deinit(req_alloc);

                    var resp_status: u16 = 200;
                    var resp_body: []const u8 = "Hello Final";
                    var custom_headers: []const http3_server.Header = &.{};

                    if (self.http3_dispatcher) |disp| {
                        var custom_resp = http3_server.Response{};
                        if (disp.dispatch_fn(disp.ctx, &req, &custom_resp, req_alloc)) {
                            resp_status = custom_resp.status;
                            resp_body = custom_resp.body;
                            custom_headers = custom_resp.headers;
                        } else |err| {
                            std.log.err("[PROCESS_H3_DISPATCH_ERR] stream_id={} err={}", .{ stream.id, err });
                            resp_status = 500;
                            resp_body = "Internal Server Error";
                        }
                    } else {
                        if (std.mem.eql(u8, req.path, "/api/status")) {
                            resp_body = "UP-AND-OK";
                        } else if (std.mem.eql(u8, req.path, "/") or req.path.len == 0) {
                            resp_body = "Hello Final";
                        } else {
                            resp_status = 404;
                            resp_body = "Not Found";
                        }
                    }

                    var resp_headers_buf: [4]http3_server.Header = undefined;
                    var resp_headers_slice: []const http3_server.Header = custom_headers;
                    var alt_svc_buf: [48]u8 = undefined;
                    if (resp_headers_slice.len == 0) {
                        const alt_svc_val = if (self.config.local_port == 8443)
                            "h3=\":8443\"; ma=86400; persist=1"
                        else
                            std.fmt.bufPrint(&alt_svc_buf, "h3=\":{d}\"; ma=86400; persist=1", .{self.config.local_port}) catch "h3=\":8443\"; ma=86400; persist=1";
                        resp_headers_buf[0] = .{ .name = "content-type", .value = "text/plain" };
                        resp_headers_buf[1] = .{ .name = "alt-svc", .value = alt_svc_val };
                        resp_headers_slice = resp_headers_buf[0..2];
                    }

                    // 预编码模板快路径：若匹配标准模板，直接向 stream 写入 55 字节模板，零分配、零拷贝
                    if (http3_server.getResponseTemplate(resp_status, resp_headers_slice, resp_body)) |tmpl| {
                        _ = try stream.write(tmpl);
                        stream.close();
                        stream.user_data = @ptrFromInt(1);
                        self.markTxBusy(ctx);
                        qc.markStreamTxPending(stream.id);
                        handled_count += 1;
                        continue;
                    }

                    // FBA 快路径：小响应（<=4096B）零堆分配；溢出时回退到引擎 allocator
                    var resp_buf: [4096]u8 = undefined;
                    var fba = std.heap.FixedBufferAllocator.init(&resp_buf);
                    var resp_bytes = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                    var resp_used_fba = true;
                    http3_server.encodeResponse(.{
                        .status = resp_status,
                        .headers = resp_headers_slice,
                        .body = resp_body,
                    }, &resp_bytes, fba.allocator()) catch |err| {
                        if (err == error.OutOfMemory) {
                            // FBA 溢出，回退到引擎 allocator
                            resp_used_fba = false;
                            resp_bytes = .{ .items = &.{}, .capacity = 0 };
                            http3_server.encodeResponse(.{
                                .status = resp_status,
                                .headers = resp_headers_slice,
                                .body = resp_body,
                            }, &resp_bytes, self.allocator) catch |err2| {
                                std.log.debug("[PROCESS_H3_ENCODE_ERR_FALLBACK] stream_id={} err={}", .{ stream.id, err2 });
                                continue;
                            };
                        } else {
                            std.log.debug("[PROCESS_H3_ENCODE_ERR] stream_id={} err={}", .{ stream.id, err });
                            continue;
                        }
                    };
                    defer if (!resp_used_fba) resp_bytes.deinit(self.allocator);

                    _ = try stream.write(resp_bytes.items);
                    stream.close();
                    stream.user_data = @ptrFromInt(1);
                    // 标记连接有待发送数据，加入活跃 TX 队列
                    self.markTxBusy(ctx);
                    qc.markStreamTxPending(stream.id);
                    handled_count += 1;
                }
            }
        }
        return handled_count;
    }

    /// 处理所有活跃 QUIC 连接中的 HTTP/3 流（仅扫描活跃 H3 队列）
    pub fn processHttp3Streams(self: *Ngtcp2Engine) !usize {
        var handled_count: usize = 0;
        if (self.h3_pending_conns.items.len == 0) return 0;

        var i: usize = 0;
        var write_idx: usize = 0;
        while (i < self.h3_pending_conns.items.len) : (i += 1) {
            const ctx = self.h3_pending_conns.items[i];
            const handled = try self.processConnectionHttp3Streams(ctx);
            handled_count += handled;
            if (handled > 0) {
                // 仍有待处理流，保留在队列中
                self.h3_pending_conns.items[write_idx] = ctx;
                write_idx += 1;
            } else {
                ctx.is_h3_pending = false;
            }
        }
        self.h3_pending_conns.items.len = write_idx;
        return handled_count;
    }

    fn getConnectionStats(ptr: *anyopaque, conn_id: trait.ConnectionId) ?trait.Stats {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        const ctx = self.connections.get(conn_id) orelse return null;

        // 从 ngtcp2 拉真实拥塞/RTT 数据（v1 结构含 latest_rtt/min_rtt/smoothed_rtt/rttvar/cwnd/ssthresh/bytes_in_flight）
        var info: c.ngtcp2_conn_info = std.mem.zeroes(c.ngtcp2_conn_info);
        c.ngtcp2_conn_get_conn_info_versioned(ctx.conn, c.NGTCP2_CONN_INFO_VERSION, &info);

        const qc = ctx.quic_conn;
        const bytes_sent = if (qc) |q| q.bytes_sent else 0;
        const bytes_recv = if (qc) |q| q.bytes_recv else 0;
        const packets_sent = if (qc) |q| q.packets_sent else 0;
        const packets_recv = if (qc) |q| q.packets_recv else 0;

        return trait.Stats{
            .bytes_sent = bytes_sent,
            .bytes_recv = bytes_recv,
            .packets_sent = packets_sent,
            .packets_recv = packets_recv,
            // ngtcp2 conn_info 未暴露精确重传计数；以 bytes_in_flight 折算
            // "未确认包数" 作为近似上界（每 MTU 一片）。真正的 RFC 9002 §A.8
            // PTO 事件计数需要接入 lost/pk 事件回调，留作 native 引擎特性。
            .retransmissions = @intCast(std.math.divCeil(usize, info.bytes_in_flight, 1200) catch 0),
            .min_rtt = info.min_rtt,
            .smoothed_rtt = info.smoothed_rtt,
        };
    }
};

// ============================================================================
// C callback implementations
// ============================================================================

/// 编码服务端 QUIC 传输参数（RFC 9000 §18.2）。
/// 每个参数为 ID varint + Length varint + Value bytes；参数 ID 与
/// original_dcid/initial_scid 等均由 ngtcp2 库端点编码器处理，避免手工编码错误。
fn encodeTransportParams(conn: *c.ngtcp2_conn, out: []u8) !usize {
    const n = c.ngtcp2_conn_encode_local_transport_params(conn, out.ptr, out.len);
    if (n < 0) return error.EncodeFailed;
    return @intCast(n);
}

fn extractClientTransportParams(ch_data: []const u8) ?[]const u8 {
    if (ch_data.len < 4) return null;
    if (ch_data[0] != 0x01) return null; // ClientHello
    var pos: usize = 4;
    if (ch_data.len < pos + 2 + 32 + 1) return null;
    pos += 2 + 32; // skip legacy_version + random
    const sid_len = ch_data[pos];
    pos += 1 + sid_len;
    if (ch_data.len < pos + 2) return null;
    const cs_len = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
    pos += 2 + cs_len;
    if (ch_data.len < pos + 1) return null;
    const comp_len = ch_data[pos];
    pos += 1 + comp_len;
    if (ch_data.len < pos + 2) return null;
    const ext_total_len = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
    pos += 2;
    const ext_end = @min(ch_data.len, pos + ext_total_len);
    while (pos + 4 <= ext_end) {
        const ext_type = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, ch_data[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > ext_end) break;
        if (ext_type == 0x0039 or ext_type == 0xffa5) {
            return ch_data[pos .. pos + ext_len];
        }
        pos += ext_len;
    }
    return null;
}

/// recvCryptoDataCallback: 处理 TLS 握手加密数据
///
/// QUIC TLS 1.3 握手流程（RFC 9001 §4.2 + RFC 8446）：
///   1. INITIAL 级收到 ClientHello → 调用 TlsHandshakeProvider.processClientHello
///      产出 ServerFlight；提交 ServerHello 到 INITIAL、EE+Cert+CV+Finished 到 HANDSHAKE，
///      安装握手密钥。
///   2. HANDSHAKE 级收到客户端 Finished → 调用 processClientFinished 产出 1-RTT 密钥，
///      安装应用密钥并标记握手完成。
fn recvCryptoDataCallback(
    conn: ?*c.ngtcp2_conn,
    encryption_level: c.ngtcp2_encryption_level,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (conn == null or data == null or datalen == 0) return c.NGTCP2_ERR_CRYPTO;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CRYPTO));
    const engine = ctx.engine;
    const provider = engine.tls_handshake_provider orelse {
        std.log.err("[H3_HANDSHAKE] recv_crypto_data: no tls provider (level={} len={})", .{ @as(u32, encryption_level), datalen });
        return c.NGTCP2_ERR_CRYPTO;
    };
    std.log.debug("[H3_HANDSHAKE] recv_crypto_data level={} offset={} len={}", .{ @as(u32, encryption_level), offset, datalen });

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_INITIAL) {
        // 缓冲 ClientHello（按 offset 拼接）
        if (ctx.ch_received) return 0;
        const cur_len = ctx.ch_buf.items.len;
        if (offset > cur_len) return c.NGTCP2_ERR_PROTO;
        // 追加新数据
        ctx.ch_buf.appendSlice(engine.allocator, data[0..datalen]) catch return c.NGTCP2_ERR_NOMEM;
        // 数据间可能存在空洞（offset > cur_len 的情况），此处假设连续
        const ch_data = ctx.ch_buf.items;
        if (ch_data.len < 4) return 0;
        const ch_len = (@as(usize, ch_data[1]) << 16) | (@as(usize, ch_data[2]) << 8) | ch_data[3];
        if (ch_data.len < 4 + ch_len) return 0; // 等待完整 ClientHello

        ctx.ch_received = true;

        // RFC 9000: 必须在 encodeTransportParams 之前将客户端传输参数传给 ngtcp2，
        // 以便 ngtcp2 确定协商版本 (chosen_version) 并正确设置本端传输参数中的版本协商信息。
        if (extractClientTransportParams(ch_data[0 .. 4 + ch_len])) |ctp| {
            const dec_rv = c.ngtcp2_conn_decode_and_set_remote_transport_params(conn.?, ctp.ptr, ctp.len);
            if (dec_rv != 0) {
                std.log.err("[H3_HANDSHAKE] pre-decode client_transport_params failed: {}", .{dec_rv});
            }
        }

        // 确保本端传输参数包含 initial_scid（RFC 9000 §18.2）
        const local_params_ptr = c.ngtcp2_conn_get_local_transport_params2(conn.?);
        var cur_params = local_params_ptr.*;
        cur_params.initial_scid.datalen = ctx.cid.len;
        @memcpy(cur_params.initial_scid.data[0..ctx.cid.len], ctx.cid.data[0..ctx.cid.len]);
        cur_params.initial_scid_present = 1;
        const set_tp_rv = c.ngtcp2_conn_set_local_transport_params(conn.?, &cur_params);
        if (set_tp_rv != 0) {
            std.log.err("[H3_HANDSHAKE] set_local_transport_params failed: {}", .{set_tp_rv});
        }

        // 编码服务端 QUIC 传输参数（RFC 9000 §18.2）
        var tp_buf: [256]u8 = undefined;
        const tp_len = encodeTransportParams(conn.?, &tp_buf) catch {
            std.log.err("[H3_HANDSHAKE] encodeTransportParams failed", .{});
            return c.NGTCP2_ERR_CRYPTO;
        };

        // 调用提供者构建 ServerFlight
        var flight = provider.processClientHello(engine.allocator, ch_data[0 .. 4 + ch_len], tp_buf[0..tp_len]) catch {
            std.log.err("[H3_HANDSHAKE] processClientHello failed", .{});
            return c.NGTCP2_ERR_CRYPTO;
        };
        std.log.debug("[H3_HANDSHAKE] server_hello len={} hex={any}", .{ flight.server_hello.len, flight.server_hello });
        std.log.debug("[H3_HANDSHAKE] flight len={} hex_head={any}", .{ flight.handshake_flight.len, flight.handshake_flight[0..@min(flight.handshake_flight.len, 40)] });
        defer provider.freeFlight(engine.allocator, &flight);
        ctx.handshake_state = flight.state;
        flight.state = null; // Transfer ownership to ctx.handshake_state so defer freeFlight does not free it early

        // 若前置未匹配到，再次尝试从 flight 解码客户端传输参数
        if (flight.client_transport_params) |ctp| {
            _ = c.ngtcp2_conn_decode_and_set_remote_transport_params(conn.?, ctp.ptr, ctp.len);
        }

        // 提交 ServerHello 到 INITIAL 级 CRYPTO 流
        if (flight.server_hello.len > 0) {
            const rv = c.ngtcp2_conn_submit_crypto_data(
                conn.?,
                c.NGTCP2_ENCRYPTION_LEVEL_INITIAL,
                flight.server_hello.ptr,
                flight.server_hello.len,
            );
            if (rv != 0) return rv;
        }

        // 安装握手密钥（rx=客户端方向 c hs traffic，tx=服务端方向 s hs traffic）
        // 按 flight.cipher_suite 分派 AEAD 算法与密钥/HP 有效长度；数组容量固定 32B，
        // 有效字节数由套件决定（AES-128 → 16B，AES-256/ChaCha20 → 32B）。
        const hs_key_len = flight.cipher_suite.keyLen();
        const hs_hp_len = flight.cipher_suite.hpKeyLen();
        const hs_algo = flight.cipher_suite.aeadAlgorithm();
        const rx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, flight.hs_rx_key[0..hs_key_len], false, hs_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const rx_hp = crypto.createHpCtx(engine.crypto_provider, flight.hs_rx_hp[0..hs_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, flight.hs_tx_key[0..hs_key_len], true, hs_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_hp = crypto.createHpCtx(engine.crypto_provider, flight.hs_tx_hp[0..hs_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        ctx.cipher_suite = flight.cipher_suite;

        const rv1 = c.ngtcp2_conn_install_rx_handshake_key(conn.?, &rx_aead, &flight.hs_rx_iv, flight.hs_rx_iv.len, &rx_hp);
        if (rv1 != 0) return rv1;
        const rv2 = c.ngtcp2_conn_install_tx_handshake_key(conn.?, &tx_aead, &flight.hs_tx_iv, flight.hs_tx_iv.len, &tx_hp);
        if (rv2 != 0) return rv2;
        ctx.handshake_keys_installed = true;
        flight.secureClear(); // 密钥已安装到 ngtcp2，清零本地副本防止泄露

        // 提交 EE + Cert + CV + Finished 到 HANDSHAKE 级 CRYPTO 流
        if (flight.handshake_flight.len > 0) {
            const rv = c.ngtcp2_conn_submit_crypto_data(
                conn.?,
                c.NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE,
                flight.handshake_flight.ptr,
                flight.handshake_flight.len,
            );
            std.log.debug("[H3_HANDSHAKE] install keys rv1={} rv2={}, submit handshake flight len={} rv={}", .{ rv1, rv2, flight.handshake_flight.len, rv });
            if (rv != 0) return rv;
        }
        return 0;
    }

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE) {
        // 缓冲客户端 Finished（应包含完整 0x14 消息）
        ctx.client_finished_buf.appendSlice(engine.allocator, data[0..datalen]) catch return c.NGTCP2_ERR_NOMEM;
        const fin = ctx.client_finished_buf.items;
        if (fin.len < 4) return 0;
        const fin_len = (@as(usize, fin[1]) << 16) | (@as(usize, fin[2]) << 8) | fin[3];
        if (fin.len < 4 + fin_len) return 0; // 等待完整 Finished

        const state = ctx.handshake_state orelse return c.NGTCP2_ERR_CRYPTO;
        var secrets = provider.processClientFinished(engine.allocator, state, fin[0 .. 4 + fin_len]) catch return c.NGTCP2_ERR_CRYPTO;
        defer provider.freeSecrets(engine.allocator, &secrets);

        // 安装 1-RTT 应用密钥（按 secrets.cipher_suite 分派；数组容量 32B，有效长度按套件切）
        const ap_key_len = secrets.cipher_suite.keyLen();
        const ap_hp_len = secrets.cipher_suite.hpKeyLen();
        const ap_algo = secrets.cipher_suite.aeadAlgorithm();
        const rx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, secrets.app_rx_key[0..ap_key_len], false, ap_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const rx_hp = crypto.createHpCtx(engine.crypto_provider, secrets.app_rx_hp[0..ap_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, secrets.app_tx_key[0..ap_key_len], true, ap_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_hp = crypto.createHpCtx(engine.crypto_provider, secrets.app_tx_hp[0..ap_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        ctx.cipher_suite = secrets.cipher_suite;

        const rv1 = c.ngtcp2_conn_install_rx_key(conn.?, &secrets.app_rx_secret, secrets.app_rx_secret.len, &rx_aead, &secrets.app_rx_iv, secrets.app_rx_iv.len, &rx_hp);
        if (rv1 != 0) return rv1;
        const rv2 = c.ngtcp2_conn_install_tx_key(conn.?, &secrets.app_tx_secret, secrets.app_tx_secret.len, &tx_aead, &secrets.app_tx_iv, secrets.app_tx_iv.len, &tx_hp);
        if (rv2 != 0) return rv2;

        secrets.secureClear(); // 密钥已安装到 ngtcp2，清零本地副本防止泄露

        ctx.handshake_complete = true;
        if (ctx.quic_conn) |qc| {
            qc.state = .established;
        }
        c.ngtcp2_conn_tls_handshake_completed(conn.?);
        return 0;
    }

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_1RTT) {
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
    _ = flags;
    _ = app_error_code;
    _ = stream_user_data;
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        if (qc.getStream(stream_id)) |s| {
            s.state = .closed;
            qc.markStreamClosed(stream_id);
        }
    }
    if (conn) |c_conn| {
        if ((stream_id & 0x03) == 0) {
            c.ngtcp2_conn_extend_max_streams_bidi(c_conn, 1);
        } else if ((stream_id & 0x03) == 0x02) {
            c.ngtcp2_conn_extend_max_streams_uni(c_conn, 1);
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
    _ = stream_user_data;
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        const stream = qc.getOrCreateStream(stream_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        const fin = (flags & c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
        if (data != null and datalen > 0) {
            // P0-1: QPACK encoder stream 路由
            // RFC 9114 §6.2.3: 单向流首字节为流类型。QPACK encoder stream 类型 = 0x02。
            // 首次收到该流数据时检查首字节并记录 stream_id，后续该 stream 全部数据路由到 DynTable。
            const is_uni_stream = (stream_id & 0x02) != 0;
            if (is_uni_stream) {
                if (ctx.qpack_encoder_stream_id == null) {
                    // 首次收到此 uni stream 的数据，检查流类型字节
                    if (data[0] == 0x02) {
                        ctx.qpack_encoder_stream_id = stream_id;
                        if (ctx.qpack_dyn_table == null) {
                            const dyn = ctx.engine.allocator.create(qpack_dyn_mod.DynTable) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
                            dyn.* = qpack_dyn_mod.DynTable{};
                            ctx.qpack_dyn_table = dyn;
                        }
                        // 首字节之后的数据为 encoder stream 指令
                        if (datalen > 1) {
                            _ = ctx.qpack_dyn_table.?.feedEncoderStream(data[1..datalen]) catch {};
                        }
                    }
                } else if (ctx.qpack_encoder_stream_id.? == stream_id) {
                    // 已识别的 QPACK encoder stream，后续数据全部路由到 DynTable
                    if (ctx.qpack_dyn_table) |dyn| {
                        _ = dyn.feedEncoderStream(data[0..datalen]) catch {};
                    }
                }
            }
            stream.ingestRxDataAtOffset(offset, data[0..datalen], fin) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            if (conn) |c_conn| {
                c.ngtcp2_conn_extend_max_offset(c_conn, datalen);
                _ = c.ngtcp2_conn_extend_max_stream_offset(c_conn, stream_id, datalen);
            }
        } else if (fin) {
            stream.ingestRxDataAtOffset(offset, &[_]u8{}, true) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
        // L-4: 标记特定流有待解析的 H3 请求数据，避免 processConnectionHttp3Streams 全量遍历
        // 仅对客户端发起的双向流 (stream_id & 0x03 == 0) 标记，过滤控制流/QPACK 流
        if ((stream_id & 0x03) == 0) {
            qc.markH3StreamPending(stream_id);
        }
        // 标记连接有 HTTP/3 流数据待处理，加入活跃 H3 队列
        ctx.engine.markH3Pending(ctx);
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
    if (cid) |c_cid| {
        const actual_len = @min(cidlen, 8);
        c_cid.datalen = @intCast(actual_len);
        getRandomBytes(c_cid.data[0..actual_len]);
        if (user_data) |ud| {
            const ctx: *ConnectionContext = @ptrCast(@alignCast(ud));
            const new_conn_id = trait.ConnectionId.init(c_cid.data[0..actual_len]);
            ctx.engine.connections.put(new_conn_id, ctx) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            ctx.secondary_cids.append(ctx.engine.allocator, new_conn_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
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
    var ts: std.c.timespec = undefined;
    if (std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts) == 0) {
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
    // 通过 user_data 获取 engine 实例的 crypto_provider，避免依赖全局变量
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CALLBACK_FAILURE));
    const provider = ctx.engine.crypto_provider;
    // secretlen 允许 {32, 48}：SHA-256 套件（AES-128-GCM/ChaCha20-Poly1305）= 32，SHA-384 套件（AES-256-GCM）= 48。
    // 数组容量按最大长度 48B 预留；实际使用切片 [0..secretlen] 与 ctx.cipher_suite.secretLen() 对齐。
    if (rx_secret == null or tx_secret == null or current_rx_secret == null or current_tx_secret == null) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (secretlen != 32 and secretlen != 48) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (secretlen != ctx.cipher_suite.secretLen()) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    const suite = ctx.cipher_suite;
    const hash = suite.hashAlgorithm();
    const key_len = suite.keyLen();

    const cur_rx_sec = current_rx_secret[0..secretlen];
    const cur_tx_sec = current_tx_secret[0..secretlen];
    const new_rx_sec = rx_secret[0..secretlen];
    const new_tx_sec = tx_secret[0..secretlen];

    // RFC 9001 §6.1: Next Secrets = HKDF-Expand-Label(secret, "quic ku", "", Hash.length)
    cp.hkdfExpandLabelWithHash(provider, new_rx_sec, cur_rx_sec, "quic ku", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    cp.hkdfExpandLabelWithHash(provider, new_tx_sec, cur_tx_sec, "quic ku", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 派生新的 Key 与 IV（数组容量 32B 覆盖最长 key；实际按 key_len 切片写入）
    var new_rx_key: [32]u8 = undefined;
    var new_tx_key: [32]u8 = undefined;
    cp.hkdfExpandLabelWithHash(provider, new_rx_key[0..key_len], new_rx_sec, "quic key", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    cp.hkdfExpandLabelWithHash(provider, new_tx_key[0..key_len], new_tx_sec, "quic key", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    if (rx_iv != null) {
        cp.hkdfExpandLabelWithHash(provider, rx_iv[0..cp.IV_LEN], new_rx_sec, "quic iv", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (tx_iv != null) {
        cp.hkdfExpandLabelWithHash(provider, tx_iv[0..cp.IV_LEN], new_tx_sec, "quic iv", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    if (rx_aead_ctx != null) {
        const wrap = crypto.createAeadCtxAlgo(provider, new_rx_key[0..key_len], false, suite.aeadAlgorithm()) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
        rx_aead_ctx.* = wrap;
    }
    if (tx_aead_ctx != null) {
        const wrap = crypto.createAeadCtxAlgo(provider, new_tx_key[0..key_len], true, suite.aeadAlgorithm()) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
        tx_aead_ctx.* = wrap;
    }

    // P2-4: 安全清零栈上的密钥材料，防止内存残留泄露
    @memset(&new_rx_key, 0);
    @memset(&new_tx_key, 0);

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
    if (cid != null and user_data != null) {
        const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data.?));
        const rem_cid = trait.ConnectionId.init(cid.*.data[0..cid.*.datalen]);
        _ = ctx.engine.connections.remove(rem_cid);
    }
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
    std.log.debug("[RECV_INITIAL_CALLBACK] enter conn={any} dcid={any}", .{ conn != null, dcid != null });
    if (conn == null or dcid == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 通过 user_data 获取 engine 实例的 crypto_provider，避免依赖全局变量
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CALLBACK_FAILURE));
    const provider = ctx.engine.crypto_provider;
    const cid_ptr = dcid.?;
    const cid_slice = cid_ptr.*.data[0..cid_ptr.*.datalen];

    // 通过 CryptoProvider 派生 Initial Secrets
    var sec = cp.deriveInitialSecrets(provider, cid_slice) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    // P1-7: InitialSecrets 含敏感密钥材料，使用后安全清零防止栈残留
    defer sec.secureClear();

    // 通过 CryptoProvider 创建 AEAD 和 HP 上下文
    const rx_aead_wrap = crypto.createAeadCtx(provider, sec.client_key[0..], false) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const tx_aead_wrap = crypto.createAeadCtx(provider, sec.server_key[0..], true) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const rx_hp_wrap = crypto.createHpCtx(provider, sec.client_hp[0..]) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const tx_hp_wrap = crypto.createHpCtx(provider, sec.server_hp[0..]) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 必须设置 initial 和 handshake crypto ctx，提供 AEAD max_overhead (16 字节)，避免断言失败
    c.ngtcp2_conn_set_initial_crypto_ctx(conn.?, &global_initial_crypto_ctx);
    c.ngtcp2_conn_set_crypto_ctx(conn.?, &global_initial_crypto_ctx);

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
    std.log.debug("[RECV_INITIAL] install_initial_key rv={}", .{rv});
    return rv;
}

test "Ngtcp2Engine structure compilation" {
    // 注意：此测试需要注入 CryptoProvider，在 zlcore 集成测试中验证
    // 此处仅验证引擎结构的编译正确性
    _ = Ngtcp2Engine;
    _ = ConnectionContext;
    _ = KeyMaterial;
}
