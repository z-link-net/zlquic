// engine/native/connection.zig
// Native QUIC 单连接状态机与报文处理引擎（纯 Zig 实现，零 C 依赖）
//
// 架构职责：
//   - 维护单条 Native QUIC 连接的全生命周期状态（六态：initial, handshaking, established, closing, draining, closed）
//   - 管理三大独立包号空间（Initial, Handshake, Application 1-RTT，RFC 9000 §12.3）
//   - 密钥管理与安装：Initial 密钥派生、Handshake 密钥安装、1-RTT 应用流量密钥安装
//   - 帧解析分发与响应组装（ACK, CRYPTO, STREAM, PING, CONNECTION_CLOSE）
//   - TLS 1.3 握手驱动（对接 TlsHandshakeProvider 虚表，或优雅处理轻量测试模式）
//   - 零堆分配报文就绪队列（PendingTxQueue），实现微秒级出站轮询

const std = @import("std");
const trait = @import("../trait.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const retransmit = @import("retransmit.zig");
const cp = @import("../../crypto_provider.zig");
const tp = @import("../../tls_provider.zig");
const stream_mod = @import("../../quic/stream.zig");
const conn_mod = @import("../../quic/connection.zig");
const http3_server = @import("../../http3/server.zig");
const h3_adapter = @import("h3_adapter.zig");
const transport_params = @import("transport_params.zig");
const key_update = @import("key_update.zig");
const trans_p = @import("../../transport_provider.zig");
pub const recovery = @import("recovery.zig");
pub const congestion = @import("congestion.zig");
pub const QuicConfig = @import("../../config.zig").QuicConfig;
const swallowed = @import("../../swallowed.zig");
const short_packet = @import("short_packet.zig");

const conn_types = @import("connection_types.zig");
pub const ConnectionId = conn_types.ConnectionId;
pub const RemoteAddr = conn_types.RemoteAddr;
pub const Header = conn_types.Header;
pub const PacketType = conn_types.PacketType;
pub const Frame = conn_types.Frame;
pub const FrameWriter = conn_types.FrameWriter;
pub const FrameIterator = conn_types.FrameIterator;
pub const LevelCrypto = conn_types.LevelCrypto;
pub const Stream = conn_types.Stream;
pub const StreamMap = conn_types.StreamMap;
pub const Http3Dispatcher = conn_types.Http3Dispatcher;
pub const ConnectionState = conn_types.ConnectionState;
pub const PnSpace = conn_types.PnSpace;
pub const TxSpace = conn_types.TxSpace;
pub const PendingTxPacket = conn_types.PendingTxPacket;
pub const MAX_PENDING_TX = conn_types.MAX_PENDING_TX;
pub const CryptoLevel = conn_types.CryptoLevel;
pub const TxFastGate = conn_types.TxFastGate;
pub const InlineStreamSet = conn_types.InlineStreamSet;
const MAX_CLIENT_HELLO_BYTES = conn_types.MAX_CLIENT_HELLO_BYTES;
const MAX_CLIENT_FINISHED_BYTES = conn_types.MAX_CLIENT_FINISHED_BYTES;
const MAX_SERVER_HANDSHAKE_FLIGHT_BYTES = conn_types.MAX_SERVER_HANDSHAKE_FLIGHT_BYTES;
pub const CryptoMessage = conn_types.CryptoMessage;
pub const CryptoStreamBuffer = conn_types.CryptoStreamBuffer;
pub const MAX_RETAINED_STREAMS = conn_types.MAX_RETAINED_STREAMS;
const MAX_PENDING_RESPONSE_BYTES = conn_types.MAX_PENDING_RESPONSE_BYTES;
pub const PendingResponse = conn_types.PendingResponse;
pub const PeerConnectionId = conn_types.PeerConnectionId;
pub const PendingResponses = conn_types.PendingResponses;
pub const StreamPool = conn_types.StreamPool;

pub const ClientCallbacks = struct {
    ctx: ?*anyopaque = null,
    on_crypto_data: ?*const fn (ctx: ?*anyopaque, conn: *NativeConnection, level: CryptoLevel, data: []const u8) anyerror!void = null,
    on_stream_data: ?*const fn (ctx: ?*anyopaque, conn: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) anyerror!void = null,
    on_handshake_done: ?*const fn (ctx: ?*anyopaque, conn: *NativeConnection) void = null,
    on_close: ?*const fn (ctx: ?*anyopaque, conn: *NativeConnection) void = null,
};

/// Server-side raw bidirectional stream sink. When configured, client-initiated
/// bidi streams are delivered verbatim instead of being parsed as HTTP/3.
pub const RawStreamSink = struct {
    ctx: ?*anyopaque = null,
    on_bidi_data: *const fn (ctx: ?*anyopaque, conn: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) anyerror!void,
    on_reset: ?*const fn (ctx: ?*anyopaque, conn: *NativeConnection, stream_id: i64, error_code: u64) void = null,
    on_close: ?*const fn (ctx: ?*anyopaque, conn: *NativeConnection) void = null,
};
// Bound active streams and exact final-size intervals per connection.
// Exhaustion closes inbound traffic explicitly.
pub const NativeConnection = struct {
    // 关键快速发送与门控状态（对齐在首个 Cache Line 64 字节，extern struct 保证 C ABI 零重排零跨行加载）
    gate: TxFastGate = .{},
    // 零堆分配固定循环出站队列（紧随 gate 之后，处于次级 Cache Line，消除跨页跳转）
    pending_tx: [MAX_PENDING_TX]PendingTxPacket = undefined,

    allocator: std.mem.Allocator,
    crypto_prov: cp.CryptoProvider,
    config: QuicConfig = .{},
    tls_prov: ?tp.TlsHandshakeProvider = null,

    // 连接标识
    scid: ConnectionId,
    dcid: ConnectionId,
    original_dcid: ConnectionId,
    first_client_scid: ?ConnectionId = null,
    /// P0-opt: 对端 TP 的 ack 相关参数（RFC 9002 §5.3）：收到 ACK 时把 ack_delay
    /// 字段按其 exponent 解码为 ns，并用对端 max_ack_delay 封顶（防异常值过度校正）。
    /// 默认值为 RFC 规定值，在 Client 参数解析完成后被替换。
    peer_ack_delay_exponent: u8 = 3,
    peer_max_ack_delay_ns: u64 = 25 * std.time.ns_per_ms,
    peer_idle_timeout_ms: u64 = 0,
    peer_retire_prior_to: u64 = 0,
    active_peer_cid_sequence: u64 = 0,
    peer_cids: std.ArrayListUnmanaged(PeerConnectionId) = .{ .items = &.{}, .capacity = 0 },
    remote_addr: RemoteAddr,

    // 三大包号空间
    initial_space: PnSpace = .{},
    handshake_space: PnSpace = .{},
    app_space: PnSpace = .{},
    app_key_update: ?key_update.KeyUpdate = null,
    old_key_deadline: ?u64 = null,

    // RFC 9002 丢包恢复与拥塞控制（按高频热度紧凑排列）
    congestion_ctrl: congestion.CongestionController = congestion.CongestionController.init(.cubic, 1200),
    app_sent: recovery.SentPacketTracker = .{},
    rtt: recovery.RttEstimator = .{},
    handshake_sent: recovery.SentPacketTracker = .{},
    initial_sent: recovery.SentPacketTracker = .{},
    retransmit_ledger: retransmit.Ledger,

    // 流量控制 (RFC 9000 §4)
    max_data_local: u64 = 16 * 1024 * 1024, // 16MB 初始接收窗口
    max_data_remote: u64 = 16 * 1024 * 1024,
    max_stream_data_remote_bidi_local: u64 = 16 * 1024 * 1024,
    max_stream_data_remote_bidi_remote: u64 = 16 * 1024 * 1024,
    max_stream_data_remote_uni: u64 = 16 * 1024 * 1024,
    max_streams_remote_bidi: u64 = 262144,
    max_streams_remote_uni: u64 = 262144,
    // RFC 9000 §4.6 credit we have advertised to the peer (cumulative stream
    // count). 0 means "fall back to the static transport-param baseline" so
    // unit tests and connections without an injected config keep working.
    max_streams_sent_bidi: u64 = 0,
    max_streams_sent_uni: u64 = 0,
    // Completed peer-initiated bidi streams; drives MAX_STREAMS re-advertising.
    peer_bidi_streams_closed: u64 = 0,
    // Retain exact final sizes for reclaimed streams; a high stream ID does not
    // imply that lower IDs have already arrived or been reclaimed.
    reclaimed_streams: @import("closed_streams.zig").ClosedStreams = .{},
    data_received: u64 = 0,
    data_consumed: u64 = 0,
    pending_stream_credit: InlineStreamSet(64) = .{},
    pending_message_resets: InlineStreamSet(32) = .{},
    data_sent: u64 = 0,
    stream_tx_offsets: std.AutoHashMapUnmanaged(i64, u64) = .{},
    stream_tx_finished: std.AutoHashMapUnmanaged(i64, void) = .{},
    stream_tx_limits: std.AutoHashMapUnmanaged(i64, u64) = .{},
    pending_responses: PendingResponses = .{},
    pending_response_bytes: usize = 0,
    response_producer_drained: bool = false,
    // 响应发完但尚未安全释放的流标记集合；在 ingestDatagram 入口统一 sweep，
    // 避免在 handleShortPacket 持有 st 指针途中释放造成 use-after-free。
    pending_stream_reclaim: InlineStreamSet(64) = .{},

    // 流管理（集成已有的 StreamMap 与对象池）
    streams: StreamMap = .{},
    stream_pool: StreamPool = .{},

    // 统计与时间
    created_at_ts: u64,
    last_activity_ts: u64,
    rx_datagram_ts: u64 = 0,
    handshake_done_pending: bool = false,
    h3_control_pending: bool = false,
    pto_deadline: ?u64 = null,

    // TLS 握手状态句柄（用于 processClientFinished）
    tls_state: ?*anyopaque = null,
    tls_flight: ?tp.ServerFlight = null,
    initial_crypto_rx: CryptoMessage = .{},
    handshake_crypto_rx: CryptoMessage = .{},
    early_packets: [2]struct { len: u16, data: [1500]u8 } = undefined,
    early_packet_count: u8 = 0,

    // HTTP/3 派发器与对端设置
    http3_dispatcher: ?Http3Dispatcher = null,
    h3_tpl: ?*const http3_server.PortTemplates = null,
    peer_settings: http3_server.PeerSettings = .{},
    peer_control_stream_id: ?i64 = null,
    peer_qpack_encoder_id: ?i64 = null,
    peer_qpack_decoder_id: ?i64 = null,
    peer_uni_types: std.AutoHashMapUnmanaged(i64, u64) = .{},
    peer_control_skip: u64 = 0,

    // 入站解保护与解密专用暂存区，消灭上层栈拷贝与巨型栈帧
    rx_scratch: [1500]u8 = undefined,
    plaintext_scratch: [1500]u8 = undefined,
    h3_scratch: [4096]u8 = undefined,
    draining_deadline: ?u64 = null,
    close_pending: bool = false,
    close_payload: [128]u8 = undefined,
    close_payload_len: usize = 0,

    pto_count: u32 = 0,

    // Client-side state (is_server = false)
    is_server: bool = true,
    next_client_bidi_id: i64 = 0,
    next_client_uni_id: i64 = 2,
    client_handshake_rx: CryptoStreamBuffer = .{},
    client_callbacks: ?ClientCallbacks = null,
    raw_stream_sink: ?RawStreamSink = null,
    raw_close_notified: bool = false,
    stream_rx_delivered: std.AutoHashMapUnmanaged(i64, usize) = .{},
    handshake_confirmed: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        scid: ConnectionId,
        dcid: ConnectionId,
        addr: RemoteAddr,
        crypto_prov: cp.CryptoProvider,
        tls_prov: ?tp.TlsHandshakeProvider,
        http3_dispatcher: ?Http3Dispatcher,
        now_ts: u64,
        cc_algo: QuicConfig.CongestionControl,
    ) !*NativeConnection {
        const self = try allocator.create(NativeConnection);
        errdefer allocator.destroy(self);
        var ledger = try retransmit.Ledger.init(allocator, recovery.MAX_TRACKED_PACKETS * 2, recovery.MAX_TRACKED_PACKETS * 4, recovery.MAX_TRACKED_PACKETS * 2048);
        errdefer ledger.deinit();
        self.* = .{
            .allocator = allocator,
            .retransmit_ledger = ledger,
            .crypto_prov = crypto_prov,
            .tls_prov = tls_prov,
            .http3_dispatcher = http3_dispatcher,
            .scid = scid,
            .dcid = dcid,
            .original_dcid = dcid,
            .remote_addr = addr,
            .created_at_ts = now_ts,
            .last_activity_ts = now_ts,
            .congestion_ctrl = congestion.CongestionController.init(cc_algo, 1200),
            .gate = .{},
        };

        // 默认基于 original_dcid 立即派生 Initial Secrets 并装配服务端密钥
        var sec = try crypto.deriveInitialKeys(crypto_prov, dcid);
        defer sec.secureClear();
        self.initial_space.crypto_keys = try LevelCrypto.initServerInitial(crypto_prov, &sec);

        return self;
    }

    /// Initialize a client-side NativeConnection (RFC 9000/9001 client role).
    pub fn initClient(
        allocator: std.mem.Allocator,
        scid: ConnectionId,
        dcid: ConnectionId,
        addr: RemoteAddr,
        crypto_prov: cp.CryptoProvider,
        callbacks: ?ClientCallbacks,
        now_ts: u64,
        cc_algo: QuicConfig.CongestionControl,
    ) !*NativeConnection {
        const self = try allocator.create(NativeConnection);
        errdefer allocator.destroy(self);
        var ledger = try retransmit.Ledger.init(allocator, recovery.MAX_TRACKED_PACKETS * 2, recovery.MAX_TRACKED_PACKETS * 4, recovery.MAX_TRACKED_PACKETS * 2048);
        errdefer ledger.deinit();
        self.* = .{
            .allocator = allocator,
            .retransmit_ledger = ledger,
            .crypto_prov = crypto_prov,
            .tls_prov = null,
            .http3_dispatcher = null,
            .scid = scid,
            .dcid = dcid,
            .original_dcid = dcid,
            .remote_addr = addr,
            .created_at_ts = now_ts,
            .last_activity_ts = now_ts,
            .congestion_ctrl = congestion.CongestionController.init(cc_algo, 1200),
            .gate = .{},
            .is_server = false,
            .client_callbacks = callbacks,
        };

        var sec = try crypto.deriveInitialKeys(crypto_prov, dcid);
        defer sec.secureClear();
        self.initial_space.crypto_keys = try LevelCrypto.initClientInitial(crypto_prov, &sec);

        return self;
    }

    /// Queue client CRYPTO data (e.g. ClientHello at .initial or ClientFinished at .handshake).
    pub fn submitCryptoData(self: *NativeConnection, level: CryptoLevel, data: []const u8) !void {
        const space: retransmit.Space = switch (level) {
            .initial => .initial,
            .handshake => .handshake,
        };
        const pn_space = switch (level) {
            .initial => &self.initial_space,
            .handshake => &self.handshake_space,
        };
        if (pn_space.crypto_keys.tx_aead == null) return error.KeyNotAvailable;
        var offset: usize = 0;
        while (offset < data.len) {
            const end = @min(offset + 1000, data.len);
            _ = try self.retransmit_ledger.add(.{ .crypto = {} }, space, pn_space.crypto_tx_offset + offset, data[offset..end]);
            offset = end;
        }
        pn_space.crypto_tx_offset += data.len;
        if (self.gate.state == .initial) self.gate.state = .handshaking;
        self.flushCrypto();
    }

    /// Install client-side Handshake encryption/decryption keys after ServerHello.
    pub fn installHandshakeKeys(
        self: *NativeConnection,
        rx_key: [16]u8,
        rx_iv: [12]u8,
        rx_hp: [16]u8,
        tx_key: [16]u8,
        tx_iv: [12]u8,
        tx_hp: [16]u8,
    ) !void {
        self.handshake_space.crypto_keys.deinit(self.crypto_prov);
        var keys = LevelCrypto{};
        errdefer keys.deinit(self.crypto_prov);
        keys.rx_aead = try self.crypto_prov.aeadCreate(.aes_128_gcm, &rx_key, &rx_iv);
        keys.tx_aead = try self.crypto_prov.aeadCreate(.aes_128_gcm, &tx_key, &tx_iv);
        keys.rx_hp = try self.crypto_prov.hpCreate(&rx_hp);
        keys.tx_hp = try self.crypto_prov.hpCreate(&tx_hp);
        keys.rx_iv = rx_iv;
        keys.tx_iv = tx_iv;
        self.handshake_space.crypto_keys = keys;
    }

    /// Install client-side 1-RTT application keys and transition connection to established.
    pub fn installAppKeys(
        self: *NativeConnection,
        rx_secret: [32]u8,
        tx_secret: [32]u8,
        rx_key: [16]u8,
        rx_iv: [12]u8,
        rx_hp: [16]u8,
        tx_key: [16]u8,
        tx_iv: [12]u8,
        tx_hp: [16]u8,
    ) !void {
        var app_sec = tp.AppSecrets{ .cipher_suite = .aes_128_gcm };
        @memcpy(app_sec.app_rx_secret[0..32], &rx_secret);
        @memcpy(app_sec.app_tx_secret[0..32], &tx_secret);
        @memcpy(app_sec.app_rx_key[0..16], &rx_key);
        @memcpy(app_sec.app_tx_key[0..16], &tx_key);
        app_sec.app_rx_iv = rx_iv;
        app_sec.app_tx_iv = tx_iv;
        @memcpy(app_sec.app_rx_hp[0..16], &rx_hp);
        @memcpy(app_sec.app_tx_hp[0..16], &tx_hp);
        if (self.app_key_update) |*ku| ku.deinit();
        self.app_key_update = try key_update.KeyUpdate.init(self.crypto_prov, &app_sec);
        self.gate.state = .established;
        self.flushEarlyPackets();
    }

    /// Apply decoded peer transport parameters to flow-control and stream limits.
    pub fn applyPeerTransportParams(self: *NativeConnection, params: transport_params.ClientParams) void {
        self.peer_idle_timeout_ms = params.max_idle_timeout;
        self.peer_ack_delay_exponent = @intCast(params.ack_delay_exponent);
        self.peer_max_ack_delay_ns = params.max_ack_delay *% std.time.ns_per_ms;
        self.max_data_remote = params.initial_max_data;
        self.max_stream_data_remote_bidi_local = params.initial_max_stream_data_bidi_local;
        self.max_stream_data_remote_bidi_remote = params.initial_max_stream_data_bidi_remote;
        self.max_stream_data_remote_uni = params.initial_max_stream_data_uni;
        self.max_streams_remote_bidi = params.initial_max_streams_bidi;
        self.max_streams_remote_uni = params.initial_max_streams_uni;
    }

    /// Allocate the next client-initiated bidirectional stream ID (0, 4, 8, ...).
    pub fn openBidiStream(self: *NativeConnection) !i64 {
        if (self.is_server) return error.StreamDirectionViolation;
        if (self.gate.state != .established) return error.KeyNotAvailable;
        const idx: u64 = @intCast(@divTrunc(self.next_client_bidi_id, 4));
        if (idx >= self.max_streams_remote_bidi) return error.StreamLimitReached;
        const id = self.next_client_bidi_id;
        self.next_client_bidi_id += 4;
        return id;
    }

    /// Allocate the next client-initiated unidirectional stream ID (2, 6, 10, ...).
    pub fn openUniStream(self: *NativeConnection) !i64 {
        if (self.is_server) return error.StreamDirectionViolation;
        if (self.gate.state != .established) return error.KeyNotAvailable;
        const idx: u64 = @intCast(@divTrunc(self.next_client_uni_id, 4));
        if (idx >= self.max_streams_remote_uni) return error.StreamLimitReached;
        const id = self.next_client_uni_id;
        self.next_client_uni_id += 4;
        return id;
    }

    pub fn deinit(self: *NativeConnection) void {
        if (!self.raw_close_notified) {
            self.raw_close_notified = true;
            if (self.raw_stream_sink) |sink| {
                if (sink.on_close) |cb| cb(sink.ctx, self);
            }
        }
        self.retransmit_ledger.deinit();
        self.initial_space.deinit(self.crypto_prov);
        self.handshake_space.deinit(self.crypto_prov);
        self.app_space.deinit(self.crypto_prov);
        if (self.app_key_update) |*ku| ku.deinit();

        if (self.tls_flight) |*flight| {
            self.tls_prov.?.freeFlight(self.allocator, flight);
            self.tls_flight = null;
            self.tls_state = null;
        }
        self.initial_crypto_rx.deinit(self.allocator);
        self.handshake_crypto_rx.deinit(self.allocator);
        self.client_handshake_rx.deinit(self.allocator);
        self.stream_rx_delivered.deinit(self.allocator);
        self.peer_cids.deinit(self.allocator);

        self.peer_uni_types.deinit(self.allocator);
        self.streams.deinit(self.allocator);
        self.stream_tx_offsets.deinit(self.allocator);
        self.stream_tx_finished.deinit(self.allocator);
        self.stream_tx_limits.deinit(self.allocator);
        self.pending_stream_credit.deinit(self.allocator);
        self.pending_message_resets.deinit(self.allocator);
        self.pending_stream_reclaim.deinit(self.allocator);
        self.reclaimed_streams.deinit(self.allocator);
        var responses = self.pending_responses.valueIterator();
        while (responses.next()) |pending| {
            if (pending.owned) self.allocator.free(pending.bytes);
        }
        self.pending_responses.deinit(self.allocator);
        for (self.stream_pool.slice()) |st| {
            st.deinit();
        }
        self.allocator.destroy(self);
    }

    pub fn acquireStream(self: *NativeConnection, stream_id: i64) !*Stream {
        if (self.stream_pool.popOrNull()) |pooled| {
            pooled.resetForReuse(stream_id);
            return pooled;
        }
        return try Stream.init(self.allocator, stream_id);
    }

    pub fn releaseStream(self: *NativeConnection, stream: *Stream) void {
        if (self.stream_pool.append(stream)) {
            stream.resetForReuse(0);
        } else {
            stream.deinit();
        }
    }

    /// 零拷贝校验入站 UDP 数据报对端地址与当前连接是否完全一致
    pub inline fn matchesDatagram(self: *const NativeConnection, dgram: trans_p.UdpDatagram) bool {
        if (dgram.remote_addr) |ra| return self.remote_addr.eql(ra);
        if (self.remote_addr.port != dgram.remote_port) return false;
        if (self.remote_addr.family != dgram.remote_family) return false;
        return switch (self.remote_addr.family) {
            .ipv4 => self.remote_addr.ip == dgram.remote_ip,
            .ipv6 => std.mem.eql(u8, &self.remote_addr.ip6, &dgram.remote_ip6),
        };
    }

    /// 查看队首待发送数据报（零拷贝只读借用指针）
    pub fn peekPendingTx(self: *NativeConnection) ?*const PendingTxPacket {
        if (self.gate.tx_count == 0) return null;
        return &self.pending_tx[self.gate.tx_head];
    }

    /// Preflight the complete prefix because several packets may be offered in
    /// one batch before any are committed to the transport.
    pub fn canOfferPending(self: *const NativeConnection, index: usize) bool {
        var initial = recovery.SentNumberHistory.Preflight.init(&self.initial_space.sent_numbers);
        var handshake = recovery.SentNumberHistory.Preflight.init(&self.handshake_space.sent_numbers);
        var app = recovery.SentNumberHistory.Preflight.init(&self.app_space.sent_numbers);
        for (0..index + 1) |i| {
            const pkt = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
            const history = switch (pkt.space) {
                .initial => &initial,
                .handshake => &handshake,
                .app => &app,
            };
            history.record(pkt.pn) catch return false;
        }
        return true;
    }

    pub fn takeApplicationLimitedSignal(self: *NativeConnection, pkt: *const PendingTxPacket, flight: usize) bool {
        if (!self.response_producer_drained or !pkt.response_fin or pkt.pto_probe or !pkt.ack_eliciting or
            self.gate.state != .established or self.gate.tx_count != 1 or
            self.pending_responses.count() != 0 or
            self.retransmit_ledger.ready_entry_counts[@intFromEnum(retransmit.Space.application)] != 0)
            return false;
        const cc = &self.congestion_ctrl;
        if (!congestion.CongestionController.isBbrFamily(cc.algo) or
            flight +| pkt.len +| cc.max_datagram_size > cc.congestion_window)
            return false;
        self.response_producer_drained = false;
        _ = congestion.app_limited_signals.fetchAdd(1, .monotonic);
        return true;
    }

    /// 确认消费队首数据报，推进队列游标（内部核心，供单包或批量消费）
    pub fn consumePendingTxPacket(self: *NativeConnection, now_ts: u64) void {
        short_packet.consumePendingTxPacket(self, now_ts);
    }

    /// 批量消费后按需刷新重传队列、关闭请求与待回响应
    pub fn postTxFlush(self: *NativeConnection) void {
        if (self.gate.state == .handshaking or self.gate.state == .established) self.flushRetransmissions();
        if (self.close_pending) self.tryQueueClose();
        if (self.gate.state == .established) self.flushResponses();
        if (self.gate.state == .established) self.queueAppAck() catch {
            swallowed.note(.ack_queue);
        };
    }

    /// 确认消费队首数据报并立即冲刷（单包调用语义，兼容单包驱动与测试）
    pub fn consumePendingTxAt(self: *NativeConnection, now_ts: u64) void {
        self.consumePendingTxPacket(now_ts);
        self.postTxFlush();
    }

    pub fn consumePendingTx(self: *NativeConnection) void {
        self.consumePendingTxAt(self.last_activity_ts);
    }

    /// 弹出一个就绪待发送数据报（兼容旧测试按值调用）
    pub fn popPendingTx(self: *NativeConnection) ?PendingTxPacket {
        if (self.peekPendingTx()) |pkt| {
            const copy = pkt.*;
            self.consumePendingTx();
            return copy;
        }
        return null;
    }

    /// 获取下一个待发槽位（原地构建，彻底避免 1508 字节栈拷贝）
    pub fn reservePendingTxSlot(self: *NativeConnection) !*PendingTxPacket {
        if (self.gate.tx_count == MAX_PENDING_TX) return error.WouldBlock;
        const slot = &self.pending_tx[self.gate.tx_tail];
        slot.* = .{};
        slot.retransmit_reservation = null;
        slot.ack_eliciting = true;
        self.gate.tx_tail = (self.gate.tx_tail + 1) % MAX_PENDING_TX;
        self.gate.tx_count += 1;
        return slot;
    }

    /// 回滚最近一次 `reservePendingTxSlot`：仅用于尚未写入任何账本预留、也尚未
    /// 分配包号的失败分支（例如加密本身报错），把环形队列尾部指针还原。
    pub fn rollbackPendingTxSlot(self: *NativeConnection) void {
        if (self.gate.tx_count == 0) return;
        self.gate.tx_tail = (self.gate.tx_tail + MAX_PENDING_TX - 1) % MAX_PENDING_TX;
        self.gate.tx_count -= 1;
    }

    pub fn appKeysReady(self: *const NativeConnection) bool {
        return self.app_key_update != null or self.app_space.crypto_keys.tx_aead != null;
    }

    pub fn bufferEarlyPacket(self: *NativeConnection, pkt: []const u8) !void {
        if (self.early_packet_count >= 2) return error.BufferFull;
        if (pkt.len > 1500) return error.PacketTooLarge;
        const idx = self.early_packet_count;
        self.early_packets[idx].len = @intCast(pkt.len);
        @memcpy(self.early_packets[idx].data[0..pkt.len], pkt);
        self.early_packet_count += 1;
    }

    pub fn flushEarlyPackets(self: *NativeConnection) void {
        if (self.early_packet_count == 0) return;
        const count = self.early_packet_count;
        self.early_packet_count = 0;
        for (0..count) |i| {
            const ep = &self.early_packets[i];
            self.ingestDatagram(ep.data[0..ep.len], self.last_activity_ts) catch |err| {
                std.log.warn("flushEarlyPackets short packet failed: {}", .{err});
            };
        }
    }

    /// P0-opt: 本端 ACK 的 ack_delay 编码值（RFC 9000 §19.3.1）：自 largest_rx_pn
    /// 接收到现在的 µs 数，按本端自己宣告的 ack_delay_exponent 缩放（对端用该
    /// exponent 解码）；封顶在本端宣告的 max_ack_delay，避免异常排队时对端过度校正。
    pub fn ackDelayEncoded(self: *const NativeConnection, space: *const PnSpace) u64 {
        if (space.largest_rx_ts == 0 or self.last_activity_ts <= space.largest_rx_ts) return 0;
        const elapsed_us = (self.last_activity_ts - space.largest_rx_ts) / std.time.ns_per_us;
        const capped = @min(elapsed_us, self.config.max_ack_delay_ms *% std.time.ns_per_ms / std.time.ns_per_us);
        const exp: u6 = @intCast(@min(self.config.ack_delay_exponent, 63));
        return capped >> exp;
    }

    /// P0-opt: 生成某空间的 ACK 帧（含真实 ack_delay）。常规接收路径用 rx_pns 的
    /// 完整区间（含 gap）；若仅直接设置了 largest_rx_pn（少数单测）则退化为
    /// 「单区间确认 largest」。调用方均已确认 largest_rx_pn != null。
    pub fn appendAckFrame(self: *const NativeConnection, space: *const PnSpace, out: []u8) !usize {
        const delay = self.ackDelayEncoded(space);
        if (space.rx_pns.len != 0) return space.rx_pns.writeAck(out, delay);
        return FrameWriter.writeAck(out, space.largest_rx_pn.?, delay, 0);
    }

    pub fn protectApp(self: *NativeConnection, pn: u64, payload: []const u8, out: []u8) !usize {
        if (self.app_key_update) |*ku| return ku.protect(self.dcid, pn, 2, payload, out);
        return crypto.protectShortPacket(self.crypto_prov, &self.app_space.crypto_keys, self.dcid, pn, 2, payload, out);
    }

    pub fn queueHandshakeAck(self: *NativeConnection) !void {
        if (!self.handshake_space.ack_needed or self.gate.tx_count >= MAX_PENDING_TX - 1) return;
        if (self.handshake_space.largest_rx_pn == null) return;
        var payload: [64]u8 = undefined;
        const payload_len = try self.appendAckFrame(&self.handshake_space, &payload);
        const pn = self.handshake_space.next_tx_pn;
        // P1-opt: 直接加密到出站槽位，省去 1500 字节 wire 暂存与二次 memcpy
        const slot = try self.reservePendingTxSlot();
        const wire_len = crypto.protectLongPacket(self.crypto_prov, &self.handshake_space.crypto_keys, .handshake, packet.QUIC_VERSION_V1, self.dcid, self.scid, &.{}, pn, 2, payload[0..payload_len], slot.data[0..]) catch |err| {
            rollbackPendingTxSlot(self);
            return err;
        };
        slot.len = wire_len;
        slot.space = .handshake;
        slot.pn = pn;
        slot.ack_eliciting = false;
        self.handshake_space.next_tx_pn += 1;
        self.handshake_space.ack_needed = false;
    }

    pub fn queueAppAck(self: *NativeConnection) !void {
        if (!self.app_space.ack_needed or !self.appKeysReady() or self.gate.tx_count >= MAX_PENDING_TX - 1) return;
        if (self.app_space.largest_rx_pn == null) return;
        var payload: [64]u8 = undefined;
        const payload_len = try self.appendAckFrame(&self.app_space, &payload);
        const pn = self.app_space.next_tx_pn;
        // P1-opt: 直接加密到出站槽位，省去 1500 字节 wire 暂存与二次 memcpy
        const slot = try self.reservePendingTxSlot();
        const wire_len = self.protectApp(pn, payload[0..payload_len], slot.data[0..]) catch |err| {
            rollbackPendingTxSlot(self);
            return err;
        };
        slot.len = wire_len;
        slot.space = .app;
        slot.pn = pn;
        slot.ack_eliciting = false;
        self.app_space.next_tx_pn += 1;
        self.app_space.ack_needed = false;
        self.app_space.ack_eliciting_rx_count = 0;
    }

    pub fn countQueued(self: *const NativeConnection, space: TxSpace) usize {
        var count: usize = 0;
        for (0..self.gate.tx_count) |i| {
            const pkt = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
            if (pkt.tracked and pkt.space == space) count += 1;
        }
        return count;
    }

    pub fn reserveSpace(self: *NativeConnection, space: TxSpace) !*PendingTxPacket {
        return self.reserveSpaceFor(space, false);
    }

    pub fn reserveSpaceFor(self: *NativeConnection, space: TxSpace, probe: bool) !*PendingTxPacket {
        if (!self.trackerHasCapacityFor(space, 1, probe) or (!probe and self.gate.tx_count >= MAX_PENDING_TX - 1)) return error.WouldBlock;
        const slot = try self.reservePendingTxSlot();
        slot.space = space;
        return slot;
    }

    pub fn trackerHasCapacity(self: *const NativeConnection, space: TxSpace, needed: usize) bool {
        return self.trackerHasCapacityFor(space, needed, false);
    }

    pub fn trackerHasCapacityFor(self: *const NativeConnection, space: TxSpace, needed: usize, probe: bool) bool {
        const tracker = switch (space) {
            .initial => &self.initial_sent,
            .handshake => &self.handshake_sent,
            .app => &self.app_sent,
        };
        const queued = self.countQueued(space);
        const capacity = recovery.MAX_TRACKED_PACKETS - @as(usize, if (probe) 0 else 1);
        return needed <= capacity -| (tracker.count + queued);
    }

    /// 入队一个待发数据报（保留作为兼容入口）
    pub fn pushPendingTx(self: *NativeConnection, pkt: PendingTxPacket) !void {
        if (self.gate.tx_count >= MAX_PENDING_TX - 1 or (pkt.tracked and !self.trackerHasCapacity(pkt.space, 1))) return error.WouldBlock;
        const slot = try self.reservePendingTxSlot();
        slot.* = pkt;
    }

    /// RFC 9002 §5.3/A.2.2：握手确认前 in-flight 的是 Initial/Handshake 空间的
    /// 包，PTO 不得计入本端宣告的 max_ack_delay（对端在那几个空间不对其
    /// 做定时器校正）；确认后（1-RTT）才计入。服务端以 established（Client
    /// Finished 处理成功）作为握手确认点。draining/旧密钥窗口不依赖此函数，
    /// 固定含 max_ack_delay 取保守上界。
    pub fn ptoIncludesMaxAckDelay(self: *const NativeConnection) bool {
        return self.gate.state == .established;
    }

    pub fn lossDeadline(self: *const NativeConnection) ?u64 {
        if (self.gate.state == .closing or self.gate.state == .draining or self.gate.state == .closed) return null;
        var earliest: ?u64 = null;
        for ([_]?u64{ self.initial_sent.loss_time, self.handshake_sent.loss_time, self.app_sent.loss_time }) |time| {
            if (time) |value| earliest = @min(earliest orelse std.math.maxInt(u64), value);
        }
        return earliest;
    }

    /// A pending time-threshold loss takes priority over PTO (RFC 9002 §6.2).
    pub fn recoveryDeadline(self: *const NativeConnection) ?u64 {
        if (self.gate.state == .closing or self.gate.state == .draining or self.gate.state == .closed) return null;
        return self.lossDeadline() orelse self.pto_deadline;
    }

    pub fn processLoss(self: *NativeConnection, space: retransmit.Space, result: recovery.SentPacketTracker.AckProcessResult, now_ts: u64) void {
        for (result.lostPnSlice()) |pn| self.retransmit_ledger.lost(space, pn);
        if (result.lost_bytes > 0) self.congestion_ctrl.onCongestionEvent(
            now_ts,
            result.largest_lost_sent_time_ns orelse now_ts,
            self.initial_sent.bytes_in_flight + self.handshake_sent.bytes_in_flight + self.app_sent.bytes_in_flight,
            result.lost_bytes,
        );
    }

    /// 超时处理与 PTO 退避（支持 handshaking 与 established 稳态探测）
    pub fn handleTimeout(self: *NativeConnection, now_ts: u64) void {
        short_packet.handleTimeout(self, now_ts);
    }

    /// P0-opt: 把对端 ACK 的 ack_delay 编码值解码为 ns：raw µs×2^exponent，
    /// 封顶在对端宣告的 max_ack_delay（先除后乘避免移位溢出）。
    pub fn peerAckDelayNs(self: *const NativeConnection, raw: u64) u64 {
        const exp: u6 = @intCast(@min(self.peer_ack_delay_exponent, 63));
        const cap_us = self.peer_max_ack_delay_ns / std.time.ns_per_us;
        const scale: u64 = @as(u64, 1) << exp;
        const us = if (raw > cap_us / scale) cap_us else raw * scale;
        return us *% std.time.ns_per_us;
    }

    pub fn onAck(self: *NativeConnection, space: *PnSpace, tracker: *recovery.SentPacketTracker, ack: Frame.AckFrame) !void {
        const intervals = try recovery.decodeAckRanges(ack);
        try space.sent_numbers.validateAck(intervals.slice());
        const ledger_space: retransmit.Space = if (space == &self.initial_space) .initial else if (space == &self.handshake_space) .handshake else .application;
        try self.retransmit_ledger.ackRanges(ledger_space, intervals.slice());
        if (space.largest_acked_pn == null or ack.largest_acknowledged > space.largest_acked_pn.?) {
            space.largest_acked_pn = ack.largest_acknowledged;
        }
        if (tracker.ackRttSample(ack, self.last_activity_ts)) |sample| self.rtt.update(sample, self.peerAckDelayNs(ack.ack_delay), self.gate.state == .established);
        const result = tracker.onAckFrameWithIntervals(ack, intervals.slice(), self.last_activity_ts, self.rtt.smoothed_rtt, self.rtt.latest_rtt);
        if (result.acked_bytes > 0) {
            self.congestion_ctrl.onPacketAckedWithDelivery(result.delivered_bytes, self.last_activity_ts, self.rtt.smoothed_rtt, self.rtt.latest_rtt, result.delivery);
            self.pto_count = 0;
        }
        self.processLoss(ledger_space, result, self.last_activity_ts);
        self.flushRetransmissions();
        if (self.gate.state == .established) self.flushResponses();
        if (result.acked_packets > 0 or result.lost_packets > 0) {
            if (self.initial_sent.bytes_in_flight == 0 and self.handshake_sent.bytes_in_flight == 0 and self.app_sent.bytes_in_flight == 0) {
                self.pto_deadline = null;
            } else if (result.acked_packets > 0) {
                self.pto_deadline = self.last_activity_ts +| self.rtt.computePto(self.pto_count, self.ptoIncludesMaxAckDelay());
            }
        }
    }

    pub fn onNewConnectionId(self: *NativeConnection, new_cid: Frame.NewConnectionIdFrame) !void {
        const initial = if (self.is_server)
            (self.first_client_scid orelse return error.InvalidPeerConnectionId)
        else
            self.dcid;
        if (initial.len == 0 or new_cid.sequence == 0 or new_cid.retire_prior_to > new_cid.sequence) return error.InvalidPeerConnectionId;
        const cid = ConnectionId.init(new_cid.connection_id);
        if (cid.eql(initial)) return error.InvalidPeerConnectionId;
        var exists = false;
        for (self.peer_cids.items) |existing| {
            const same_cid = existing.cid.eql(cid);
            const same_token = std.mem.eql(u8, &existing.reset_token, &new_cid.reset_token);
            if (existing.sequence == new_cid.sequence) {
                if (!same_cid or !same_token) return error.InvalidPeerConnectionId;
                exists = true;
            } else if (same_cid or same_token) return error.InvalidPeerConnectionId;
        }
        const threshold = @max(self.peer_retire_prior_to, new_cid.retire_prior_to);
        // Only ledger-backed application packets and ACK-only packets can be
        // rebuilt safely. Other queued packets have no retained plaintext.
        if (self.active_peer_cid_sequence < threshold) {
            for (0..self.gate.tx_count) |i| {
                const queued = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
                if (queued.space != .app or (queued.retransmit_reservation == null and queued.ack_eliciting)) return error.ConnectionIdRetirementPendingTx;
            }
        }
        var active: usize = @intFromBool(threshold == 0);
        for (self.peer_cids.items) |existing| if (existing.sequence >= threshold) {
            active += 1;
        };
        if (!exists and new_cid.sequence >= threshold) active += 1;
        if (active > self.config.active_connection_id_limit) return error.PeerConnectionIdLimit;
        // Bound retained identities so retired sequence reuse can still be detected.
        if (!exists and self.peer_cids.items.len >= 128) return error.PeerConnectionIdLimit;
        if (!exists) try self.peer_cids.ensureUnusedCapacity(self.allocator, 1);
        var ids: [129]retransmit.RangeId = undefined;
        var count: usize = 0;
        errdefer for (ids[0..count]) |id| self.retransmit_ledger.removeUnsent(id) catch unreachable; // unreachable-proof: ids were added successfully above
        if (self.peer_retire_prior_to == 0 and threshold > 0) {
            ids[count] = try self.retransmit_ledger.add(.{ .retire_connection_id = 0 }, .application, 0, &.{});
            count += 1;
        }
        for (self.peer_cids.items) |existing| {
            if (existing.sequence >= self.peer_retire_prior_to and existing.sequence < threshold) {
                ids[count] = try self.retransmit_ledger.add(.{ .retire_connection_id = existing.sequence }, .application, 0, &.{});
                count += 1;
            }
        }
        if (!exists and new_cid.sequence < threshold) {
            ids[count] = try self.retransmit_ledger.add(.{ .retire_connection_id = new_cid.sequence }, .application, 0, &.{});
            count += 1;
        }
        if (!exists) self.peer_cids.appendAssumeCapacity(.{ .sequence = new_cid.sequence, .cid = cid, .reset_token = new_cid.reset_token });
        if (self.active_peer_cid_sequence < threshold and self.gate.tx_count != 0) {
            for (0..self.gate.tx_count) |i| {
                const queued = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
                if (queued.retransmit_reservation) |reservation| self.retransmit_ledger.cancel(reservation) catch {
                    swallowed.note(.retransmit_cancel);
                };
            }
            self.gate.tx_count = 0;
            self.gate.tx_head = self.gate.tx_tail;
            if (self.app_space.largest_rx_pn != null) self.app_space.ack_needed = true;
        }
        self.peer_retire_prior_to = threshold;
        if (self.active_peer_cid_sequence < threshold) {
            for (self.peer_cids.items) |candidate| {
                if (candidate.sequence >= threshold) {
                    self.dcid = candidate.cid;
                    self.active_peer_cid_sequence = candidate.sequence;
                    break;
                }
            }
        }
        self.flushRetransmissions();
    }

    /// Stop transmission when a queued packet cannot be rebuilt after CID retirement.
    pub fn abortCidRetirement(self: *NativeConnection) void {
        self.onPeerClose();
    }

    /// Effective cumulative bidi stream credit we have advertised. Falls back
    /// to the transport-param baseline when no runtime credit is tracked.
    pub fn streamSentLimitBidi(self: *const NativeConnection) u64 {
        return if (self.max_streams_sent_bidi != 0) self.max_streams_sent_bidi else transport_params.nativeStreamLimits(self.config).bidi;
    }

    pub fn streamSentLimitUni(self: *const NativeConnection) u64 {
        return if (self.max_streams_sent_uni != 0) self.max_streams_sent_uni else transport_params.nativeStreamLimits(self.config).uni;
    }

    pub fn validatePeerSendStream(self: *const NativeConnection, id: i64) !void {
        if (id < 0) return error.InvalidStreamState;
        const n: u64 = @intCast(id);
        if (self.is_server) {
            switch (n & 3) {
                0 => if (n / 4 >= self.streamSentLimitBidi()) return error.StreamLimitViolation,
                2 => if (n / 4 >= self.streamSentLimitUni()) return error.StreamLimitViolation,
                1 => if (!self.stream_tx_offsets.contains(id) and !self.stream_tx_finished.contains(id)) return error.InvalidStreamState,
                3 => return error.InvalidStreamState,
                else => unreachable,
            }
        } else {
            switch (n & 3) {
                1 => if (n / 4 >= self.streamSentLimitBidi()) return error.StreamLimitViolation,
                3 => if (n / 4 >= self.streamSentLimitUni()) return error.StreamLimitViolation,
                0 => if (!self.stream_tx_offsets.contains(id) and !self.stream_tx_finished.contains(id)) return error.InvalidStreamState,
                2 => return error.InvalidStreamState,
                else => unreachable,
            }
        }
    }

    pub fn validatePeerStreamCredit(self: *const NativeConnection, id: i64) !void {
        if (id < 0) return error.InvalidStreamState;
        const n: u64 = @intCast(id);
        if (self.is_server) {
            switch (n & 3) {
                0 => if (n / 4 >= self.streamSentLimitBidi()) return error.StreamLimitViolation,
                2 => return error.InvalidStreamState,
                1, 3 => if (!self.stream_tx_offsets.contains(id) and !self.stream_tx_finished.contains(id)) return error.InvalidStreamState,
                else => unreachable,
            }
        } else {
            switch (n & 3) {
                1 => if (n / 4 >= self.streamSentLimitBidi()) return error.StreamLimitViolation,
                3 => return error.InvalidStreamState,
                0, 2 => if (!self.stream_tx_offsets.contains(id) and !self.stream_tx_finished.contains(id)) return error.InvalidStreamState,
                else => unreachable,
            }
        }
    }

    pub fn validateReclaimedStream(self: *const NativeConnection, id: i64, offset: u64, len: usize, fin: bool) !bool {
        const final_size = self.reclaimed_streams.get(id) orelse return false;
        const end = std.math.add(u64, offset, @intCast(len)) catch return error.FinalSizeViolation;
        if (end > final_size or (fin and end != final_size)) return error.FinalSizeViolation;
        return true;
    }

    pub fn onResetStream(self: *NativeConnection, reset: Frame.ResetStreamFrame) !void {
        try self.validatePeerSendStream(reset.stream_id);
        var stream = self.streams.get(reset.stream_id);
        if (stream == null) {
            if (try self.validateReclaimedStream(reset.stream_id, reset.final_size, 0, true)) return;
            if (self.streams.count() + self.reclaimed_streams.range_count >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
            const fresh = try self.acquireStream(reset.stream_id);
            errdefer self.releaseStream(fresh);
            try fresh.configureRxFlowControl(transport_params.native_initial_max_stream_data, transport_params.native_initial_max_stream_data);
            const delta = try fresh.previewRxFlowControlDelta(reset.final_size, 0, true);
            if (delta > self.max_data_local -| self.data_received) return error.FlowControlViolation;
            try self.streams.put(self.allocator, reset.stream_id, fresh);
            stream = fresh;
        }
        const st = stream.?;
        const delta = try st.previewRxFlowControlDelta(reset.final_size, 0, true);
        if (delta > self.max_data_local -| self.data_received) return error.FlowControlViolation;
        st.rx_final_size = reset.final_size;
        st.rx_highest_offset = reset.final_size;
        st.reset_received = true;
        st.discardRxBuffers();
        self.data_received += delta;
    }

    pub fn onPeerClose(self: *NativeConnection) void {
        self.gate.state = .draining;
        self.initial_sent.loss_time = null;
        self.handshake_sent.loss_time = null;
        self.app_sent.loss_time = null;
        self.draining_deadline = self.last_activity_ts +| (3 *| self.rtt.computePto(0, true));
        self.pto_deadline = null;
        self.close_pending = false;
        self.retransmit_ledger.discardSpace(.initial);
        self.retransmit_ledger.discardSpace(.handshake);
        self.retransmit_ledger.discardSpace(.application);
        self.gate.tx_head = 0;
        self.gate.tx_tail = 0;
        self.gate.tx_count = 0;
        var responses = self.pending_responses.valueIterator();
        while (responses.next()) |pending| {
            if (pending.owned) self.allocator.free(pending.bytes);
        }
        self.pending_responses.clearRetainingCapacity();
        self.pending_response_bytes = 0;
        if (self.client_callbacks) |cb| {
            if (cb.on_close) |f| f(cb.ctx, self);
        }
    }

    pub fn queueResponse(self: *NativeConnection, stream_id: i64, bytes: []const u8) !void {
        if (bytes.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) return error.ResponseTooLarge;
        const gop = try self.pending_responses.getOrPut(self.allocator, stream_id);
        if (gop.found_existing) return error.ResponseAlreadyQueued;
        const owned = self.allocator.dupe(u8, bytes) catch |err| {
            _ = self.pending_responses.remove(stream_id);
            return err;
        };
        gop.value_ptr.* = .{ .bytes = owned, .cursor = 0, .owned = true };
        self.pending_response_bytes += owned.len;
        // 不在此处同步 flush：调用点（handleShortPacket 帧处理）仍持有 Stream 指针，
        // 提前发完会标记回收并在包末 sweep 后造成悬挂引用；由 ingestDatagram 包末统一 flush。
    }

    /// P1-opt: 接管「已拥有」的响应字节并入队（调用方经 ArrayList.toOwnedSlice 取得，
    /// 恰好 len 尺寸、由 self.allocator 分配），省去对整段响应的一次 dupe 拷贝。
    /// 无论成功或失败都接管 `owned`：失败路径就地释放，成功路径交由 pending_responses 回收。
    pub fn queueResponseOwned(self: *NativeConnection, stream_id: i64, owned: []u8) !void {
        if (owned.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) {
            self.allocator.free(owned);
            return error.ResponseTooLarge;
        }
        const gop = self.pending_responses.getOrPut(self.allocator, stream_id) catch |err| {
            self.allocator.free(owned);
            return err;
        };
        if (gop.found_existing) {
            self.allocator.free(owned);
            return error.ResponseAlreadyQueued;
        }
        gop.value_ptr.* = .{ .bytes = owned, .cursor = 0, .owned = true };
        self.pending_response_bytes += owned.len;
    }

    /// P0-opt: 静态预编码模板零拷贝入队（直接借用静态切片，零分配、零拷贝）
    pub fn queueResponseStatic(self: *NativeConnection, stream_id: i64, bytes: []const u8) !void {
        if (bytes.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) return error.ResponseTooLarge;
        const gop = try self.pending_responses.getOrPut(self.allocator, stream_id);
        if (gop.found_existing) return error.ResponseAlreadyQueued;
        gop.value_ptr.* = .{ .bytes = bytes, .cursor = 0, .owned = false };
        self.pending_response_bytes += bytes.len;
    }

    pub fn flushResponses(self: *NativeConnection) void {
        if (self.gate.state != .established or self.pending_responses.count() == 0) return;
        var r_idx: usize = 0;
        var w_idx: usize = 0;
        const total = self.pending_responses.len;
        var send_blocked = false;

        while (r_idx < total) : (r_idx += 1) {
            if (send_blocked or self.gate.tx_count + 1 >= MAX_PENDING_TX) {
                // 不能再发后续响应，将剩余未处理的响应保留并前移
                if (w_idx != r_idx) {
                    self.pending_responses.items[w_idx] = self.pending_responses.items[r_idx];
                }
                w_idx += 1;
                continue;
            }

            const stream_id = self.pending_responses.items[r_idx].key;
            const pending = &self.pending_responses.items[r_idx].value;

            while (self.gate.tx_count + 1 < MAX_PENDING_TX and pending.cursor < pending.bytes.len) {
                const remaining = pending.bytes.len - pending.cursor;
                const chunk_len = @min(remaining, 1200);
                const is_static = !pending.owned;
                const send_res = if (is_static)
                    self.sendStreamDataStatic(stream_id, pending.bytes[pending.cursor .. pending.cursor + chunk_len], pending.cursor + chunk_len == pending.bytes.len)
                else
                    self.sendStreamData(stream_id, pending.bytes[pending.cursor .. pending.cursor + chunk_len], pending.cursor + chunk_len == pending.bytes.len);
                send_res catch |err| {
                    if (err != error.WouldBlock) {
                        std.log.warn("[NATIVE_CONN_TX] sendStreamData failed: {}", .{err});
                    }
                    send_blocked = true;
                    break;
                };
                pending.cursor += chunk_len;
            }

            if (pending.cursor == pending.bytes.len) {
                // 该响应已全部发完：就地释放资源，不复制到 w_idx（即从队列剔除）
                self.pending_response_bytes -= pending.bytes.len;
                if (pending.owned) {
                    self.allocator.free(pending.bytes);
                }
                if ((stream_id & 3) == 0) self.peer_bidi_streams_closed +|= 1;
                if (self.streams.get(stream_id)) |rs| {
                    if (rs.fin_received) {
                        if (self.pending_stream_reclaim.count() < MAX_RETAINED_STREAMS or self.pending_stream_reclaim.contains(stream_id)) {
                            self.pending_stream_reclaim.put(self.allocator, stream_id, {}) catch {
                                swallowed.note(.stream_reclaim);
                            };
                        }
                    }
                }
            } else {
                // 尚未完全发完（如受 tx_count 或 WouldBlock 限制），保留该响应
                if (w_idx != r_idx) {
                    self.pending_responses.items[w_idx] = self.pending_responses.items[r_idx];
                }
                w_idx += 1;
            }
        }
        self.pending_responses.len = w_idx;
        // This producer explicitly handed all response bytes to the transport.
        // A flow-controlled or otherwise blocked response remains in the queue.
        self.response_producer_drained = w_idx == 0 and congestion.CongestionController.isBbrFamily(self.congestion_ctrl.algo);
    }

    pub fn tryQueueClose(self: *NativeConnection) void {
        if (!self.close_pending) return;
        if (self.appKeysReady()) {
            const slot = self.reserveSpaceFor(.app, true) catch return;
            const pn = self.app_space.next_tx_pn;
            slot.len = self.protectApp(pn, self.close_payload[0..self.close_payload_len], &slot.data) catch {
                rollbackPendingTxSlot(self);
                return;
            };
            self.app_space.next_tx_pn += 1;
            slot.pn = pn;
            slot.tracked = true;
        } else if (self.initial_space.crypto_keys.tx_aead != null) {
            const slot = self.reserveSpaceFor(.initial, true) catch return;
            const pn = self.initial_space.next_tx_pn;
            slot.len = crypto.protectLongPacket(self.crypto_prov, &self.initial_space.crypto_keys, .initial, packet.QUIC_VERSION_V1, self.dcid, self.scid, &.{}, pn, 2, self.close_payload[0..self.close_payload_len], &slot.data) catch {
                rollbackPendingTxSlot(self);
                return;
            };
            self.initial_space.next_tx_pn += 1;
            slot.pn = pn;
            slot.tracked = true;
        } else return;
        self.close_pending = false;
    }

    /// 本地发送 CONNECTION_CLOSE 后进入 closing，直到 3 PTO 截止。
    pub fn close(self: *NativeConnection, error_code: u64, reason: []const u8) void {
        self.closeWithKind(false, error_code, reason);
    }

    pub fn closeWithKind(self: *NativeConnection, is_app: bool, error_code: u64, reason: []const u8) void {
        if (self.gate.state == .closing or self.gate.state == .draining or self.gate.state == .closed) return;
        self.gate.state = .closing;
        self.pto_deadline = null;
        self.initial_sent.loss_time = null;
        self.handshake_sent.loss_time = null;
        self.app_sent.loss_time = null;
        for (0..self.gate.tx_count) |i| {
            const queued = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
            queued.retransmit_reservation = null;
        }
        self.retransmit_ledger.discardSpace(.initial);
        self.retransmit_ledger.discardSpace(.handshake);
        self.retransmit_ledger.discardSpace(.application);
        self.draining_deadline = self.last_activity_ts +| (3 *| self.rtt.computePto(0, true));

        self.close_payload_len = FrameWriter.writeConnectionClose(&self.close_payload, is_app, error_code, if (is_app) null else 0, reason) catch return;
        self.close_pending = true;
        self.tryQueueClose();
    }

    /// 统一释放已标记完成且对端已 FIN 的流表项（marks-then-sweep 的 sweep 点）。
    /// 在未处理入站包帧时调用，此时不存在指向 Stream 的悬挂局部指针。
    pub fn sweepReclaimableStreams(self: *NativeConnection) void {
        if (self.pending_stream_reclaim.count() == 0) return;
        var swept: [64]i64 = undefined;
        var swept_count: usize = 0;
        var iter = self.pending_stream_reclaim.keyIterator();
        while (iter.next()) |key_ptr| {
            if (swept_count >= swept.len) break;
            const stream_id = key_ptr.*;
            const st = self.streams.get(stream_id) orelse {
                swept[swept_count] = stream_id;
                swept_count += 1;
                continue;
            };
            // 对端 FIN 晚于响应发完的流，留待后续 sweep 再检查。
            if (!st.fin_received) continue;
            const final_size = st.rx_final_size orelse continue;
            // If allocation fails, retain the original stream and retry later.
            self.reclaimed_streams.put(self.allocator, stream_id, final_size) catch continue;
            _ = self.streams.fetchRemove(stream_id);
            // Stream.deinit 内部已自行 allocator.destroy(self)，通过 releaseStream 归还对象池或释放。
            self.releaseStream(st);
            _ = self.stream_tx_offsets.remove(stream_id);
            _ = self.stream_tx_finished.remove(stream_id);
            _ = self.stream_tx_limits.remove(stream_id);
            swept[swept_count] = stream_id;
            swept_count += 1;
        }
        for (swept[0..swept_count]) |sid| {
            _ = self.pending_stream_reclaim.remove(sid);
        }
    }

    /// 接收并处理入站 UDP 报文（支持 RFC 9000 §12.2 Coalesced 合并包循环解包，零拷贝入站）
    pub fn ingestDatagram(self: *NativeConnection, raw_pkt: []const u8, now_ts: u64) !void {
        self.rx_datagram_ts = now_ts;
        self.gate.bytes_received +|= raw_pkt.len;
        if (raw_pkt.len == 0 or self.gate.state == .closed or self.gate.state == .draining) return;
        self.sweepReclaimableStreams();

        var offset: usize = 0;
        while (offset < raw_pkt.len) {
            const remaining = raw_pkt[offset..];
            if (remaining.len == 0) break;

            // RFC 9000 §12.2: 连续 0x00 PADDING 跳过
            if (remaining[0] == 0) {
                var pad_idx: usize = 0;
                while (pad_idx < remaining.len and remaining[pad_idx] == 0) : (pad_idx += 1) {}
                offset += pad_idx;
                continue;
            }

            const is_long = Header.isLongHeader(remaining[0]);
            var consumed: usize = 0;

            if (is_long) {
                const raw_hdr = Header.parseRaw(remaining, self.scid.len) catch break;
                const lh = raw_hdr.long_header;
                // The rule applies to the UDP datagram, including an Initial
                // that follows another coalesced long-header packet.
                if (lh.packet_type == .initial and raw_pkt.len < 1200) break;

                consumed = switch (lh.packet_type) {
                    .initial => try self.handleInitialPacket(remaining, lh),
                    .handshake => try self.handleHandshakePacket(remaining, lh),
                    .zero_rtt => remaining.len,
                    .retry, .version_negotiation => remaining.len,
                    .one_rtt => unreachable,
                };
            } else {
                if (!self.appKeysReady()) {
                    self.bufferEarlyPacket(remaining) catch {
                        swallowed.note(.early_pkt);
                    };
                    break;
                }
                consumed = try self.handleShortPacket(remaining);
            }

            if (consumed == 0 or consumed >= remaining.len) break;
            offset += consumed;
        }
        self.flushRetransmissions();
        self.flushResponses();
        if (self.gate.state == .established) try self.queueAppAck();
    }

    pub fn handleInitialPacket(self: *NativeConnection, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
        // 解除 Initial 保护
        const unprotect_res = try crypto.unprotectPacket(
            self.crypto_prov,
            &self.initial_space.crypto_keys,
            raw_pkt,
            self.initial_space.largest_rx_pn orelse 0,
            self.scid.len,
            &self.plaintext_scratch,
        );
        self.last_activity_ts = self.rx_datagram_ts;

        // 记下对端 SCID（对端在此包后指定自己的 SCID 作为后续发包的 DCID）
        if (self.is_server) {
            if (self.first_client_scid) |first| {
                if (!first.eql(lh.scid)) return error.InvalidInitialSourceConnectionId;
            } else self.first_client_scid = lh.scid;
        }
        if (lh.scid.len > 0) self.dcid = lh.scid;

        const pn = unprotect_res.packet_number;
        if (self.initial_space.largest_rx_pn == null or pn > self.initial_space.largest_rx_pn.?) {
            self.initial_space.largest_rx_pn = pn;
            self.initial_space.largest_rx_ts = self.last_activity_ts;
        }
        self.initial_space.rx_pns.insert(pn);
        self.initial_space.ack_needed = true;

        var client_hello_data: ?[]const u8 = null;
        var server_hello_data: ?[]const u8 = null;

        // 遍历载荷帧
        var iter = FrameIterator.init(unprotect_res.payload);
        while (try iter.next()) |f| {
            switch (f) {
                .ack => |af| {
                    try self.onAck(&self.initial_space, &self.initial_sent, af);
                },
                .crypto => |cf| {
                    if (!self.is_server) {
                        if (try self.initial_crypto_rx.append(self.allocator, cf.offset, cf.data, 0x02, MAX_CLIENT_HELLO_BYTES)) |complete| {
                            server_hello_data = complete;
                        }
                    } else if (self.tls_prov != null) {
                        if (try self.initial_crypto_rx.append(self.allocator, cf.offset, cf.data, 0x01, MAX_CLIENT_HELLO_BYTES)) |complete| {
                            client_hello_data = complete;
                        }
                    } else if (self.gate.state == .initial) {
                        // Existing synthetic tests deliberately use a non-TLS CHLO marker.
                        client_hello_data = cf.data;
                    }
                },
                .ping, .padding => {},
                .connection_close => {
                    self.onPeerClose();
                    return unprotect_res.consumed_bytes;
                },
                .new_connection_id, .retire_connection_id => return error.InvalidFrameForPacketType,
                else => {},
            }
        }

        if (!self.is_server) {
            if (server_hello_data) |sh| {
                if (self.client_callbacks) |cb| {
                    if (cb.on_crypto_data) |f| try f(cb.ctx, self, .initial, sh);
                }
            }
            return unprotect_res.consumed_bytes;
        }

        // 若收到了 ClientHello，推进握手
        if (client_hello_data) |ch| if (self.gate.state == .initial) {
            try self.processClientHelloAndReply(ch);
        };
        return unprotect_res.consumed_bytes;
    }

    pub fn processClientHelloAndReply(self: *NativeConnection, ch: []const u8) !void {
        if (self.tls_flight != null) return error.UnexpectedClientHello;
        errdefer self.close(0x01, "TLS flight failure");
        // 如果注入了 TLS Provider，通过 Provider 进行标准 TLS 1.3 握手
        var server_hello: []const u8 = &.{};
        var handshake_flight: []const u8 = &.{};

        if (self.tls_prov) |t_prov| {
            var params_buf: [256]u8 = undefined;
            const server_params = try transport_params.encodeServer(&params_buf, self.config, self.original_dcid, self.scid, null);
            var flight = try t_prov.processClientHello(self.allocator, ch, server_params);
            errdefer if (self.tls_flight == null) t_prov.freeFlight(self.allocator, &flight);
            const client_params = try transport_params.decodeClient(self.allocator, flight.client_transport_params orelse return error.MissingTransportParameters, self.first_client_scid orelse return error.MissingInitialSourceConnectionId);
            self.peer_idle_timeout_ms = client_params.max_idle_timeout;
            // P0-opt: 存下对端 ack_delay 解码参数（decode 已校验 exponent<=20、ms<=16383）
            self.peer_ack_delay_exponent = @intCast(client_params.ack_delay_exponent);
            self.peer_max_ack_delay_ns = client_params.max_ack_delay *% std.time.ns_per_ms;
            self.max_data_remote = client_params.initial_max_data;
            self.max_stream_data_remote_bidi_local = client_params.initial_max_stream_data_bidi_local;
            self.max_stream_data_remote_bidi_remote = client_params.initial_max_stream_data_bidi_remote;
            self.max_stream_data_remote_uni = client_params.initial_max_stream_data_uni;
            self.max_streams_remote_bidi = client_params.initial_max_streams_bidi;
            self.max_streams_remote_uni = client_params.initial_max_streams_uni;
            server_hello = flight.server_hello;
            handshake_flight = flight.handshake_flight;

            // 安装 Handshake 密钥
            self.handshake_space.crypto_keys.rx_aead = try self.crypto_prov.aeadCreate(
                flight.cipher_suite.aeadAlgorithm(),
                flight.hs_rx_key[0..flight.cipher_suite.keyLen()],
                flight.hs_rx_iv[0..12],
            );
            self.handshake_space.crypto_keys.tx_aead = try self.crypto_prov.aeadCreate(
                flight.cipher_suite.aeadAlgorithm(),
                flight.hs_tx_key[0..flight.cipher_suite.keyLen()],
                flight.hs_tx_iv[0..12],
            );
            self.handshake_space.crypto_keys.rx_hp = try self.crypto_prov.hpCreate(flight.hs_rx_hp[0..flight.cipher_suite.hpKeyLen()]);
            self.handshake_space.crypto_keys.tx_hp = try self.crypto_prov.hpCreate(flight.hs_tx_hp[0..flight.cipher_suite.hpKeyLen()]);
            @memcpy(&self.handshake_space.crypto_keys.rx_iv, flight.hs_rx_iv[0..12]);
            @memcpy(&self.handshake_space.crypto_keys.tx_iv, flight.hs_tx_iv[0..12]);
            self.tls_state = flight.state;
            self.tls_flight = flight;
            if (self.tls_flight) |*owned| owned.secureClear();
            flight.secureClear();
        } else {
            // 测试模式轻量握手
            server_hello = "SHLO_TEST_OK";
            handshake_flight = "HS_FLIGHT_TEST_OK";
        }

        // Own the TLS output before the provider's flight can be released. The
        // ledger remains ready if the datagram queue is temporarily full.
        errdefer {
            self.retransmit_ledger.discardSpace(.initial);
            self.retransmit_ledger.discardSpace(.handshake);
        }
        var offset: usize = 0;
        while (offset < server_hello.len) {
            const end = @min(offset + 1000, server_hello.len);
            _ = try self.retransmit_ledger.add(.{ .crypto = {} }, .initial, self.initial_space.crypto_tx_offset + offset, server_hello[offset..end]);
            offset = end;
        }
        if (self.handshake_space.crypto_keys.tx_aead != null) {
            offset = 0;
            while (offset < handshake_flight.len) {
                const end = @min(offset + 1000, handshake_flight.len);
                _ = try self.retransmit_ledger.add(.{ .crypto = {} }, .handshake, self.handshake_space.crypto_tx_offset + offset, handshake_flight[offset..end]);
                offset = end;
            }
            self.handshake_space.crypto_tx_offset += handshake_flight.len;
        }
        self.initial_space.crypto_tx_offset += server_hello.len;
        self.gate.state = .handshaking;
        self.flushCrypto();
    }

    pub fn flushRetransmissions(self: *NativeConnection) void {
        if (self.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.initial)] != 0 or
            self.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.handshake)] != 0)
        {
            self.flushCrypto();
        }
        if (self.gate.state != .established) return;
        if (self.handshake_done_pending and self.retransmit_ledger.canAddAndReserve(1, 0)) {
            _ = self.retransmit_ledger.add(.{ .handshake_done = {} }, .application, 0, &.{}) catch {
                self.close(0x01, "handshake confirmation failure");
                return;
            };
            self.handshake_done_pending = false;
        }
        if (self.h3_control_pending) {
            var control = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
            defer control.deinit(self.allocator);
            http3_server.encodeControlStreamInit(&control, self.allocator) catch {
                self.close(0x01, "HTTP/3 control stream failure");
                return;
            };
            self.sendStreamData(3, control.items, false) catch |err| switch (err) {
                error.WouldBlock, error.StreamLimitReached => {},
                else => {
                    self.close(0x01, "HTTP/3 control stream failure");
                    return;
                },
            };
            if (self.stream_tx_offsets.contains(3)) self.h3_control_pending = false;
        }
        if (self.pending_message_resets.count() > 0) {
            self.queueMessageResets() catch {
                self.close(0x01, "request reset failure");
                return;
            };
        }
        self.queueConnectionCredit() catch {
            self.close(0x01, "flow control update failure");
            return;
        };
        if (self.pending_stream_credit.count() > 0) {
            self.queueStreamCredits() catch {
                self.close(0x01, "flow control update failure");
                return;
            };
        }
        self.queueStreamLimits() catch {
            self.close(0x01, "stream limit update failure");
            return;
        };
        if (self.retransmit_ledger.ready_entry_counts[@intFromEnum(retransmit.Space.application)] != 0) {
            while (self.queueStream(false) catch {
                self.close(0x01, "STREAM retransmission failure");
                return;
            }) {}
        }
    }

    pub fn queueMessageResets(self: *NativeConnection) !void {
        while (self.pending_message_resets.count() != 0) {
            var keys = self.pending_message_resets.keyIterator();
            const stream_id = (keys.next() orelse break).*;
            if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
            const final_size = self.stream_tx_offsets.get(stream_id) orelse 0;
            _ = try self.retransmit_ledger.add(.{ .reset_stream = .{ .id = @intCast(stream_id), .code = 0x10e, .final_size = final_size } }, .application, 0, &.{});
            _ = self.pending_message_resets.remove(stream_id);
        }
    }

    pub fn queueConnectionCredit(self: *NativeConnection) !void {
        const window = transport_params.native_initial_max_data;
        if (self.data_consumed +| (window / 2) < self.max_data_local) return;
        const limit = @min(self.data_consumed +| window, (1 << 62) - 1);
        if (limit <= self.max_data_local) return;
        // If the ledger is full, leave the old limit and retry on ACK or TX
        // completion; consumption is retained in data_consumed.
        if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
        _ = try self.retransmit_ledger.add(.{ .max_data = .{ .maximum = limit } }, .application, 0, &.{});
        self.max_data_local = limit;
    }

    /// RFC 9000 §4.6: as peer-initiated bidi streams complete, slide the
    /// cumulative MAX_STREAMS window forward so long-lived connections can keep
    /// opening streams beyond the initial transport-param credit. Only active on
    /// server connections with injected runtime credit (max_streams_sent_*!=0).
    pub fn queueStreamLimits(self: *NativeConnection) !void {
        if (self.max_streams_sent_bidi == 0) return;
        const window = transport_params.nativeStreamLimits(self.config).bidi;
        if (self.peer_bidi_streams_closed +| (window / 2) < self.max_streams_sent_bidi) return;
        const desired = @min(self.peer_bidi_streams_closed +| window, (1 << 60));
        if (desired <= self.max_streams_sent_bidi) return;
        // Ledger full: keep the old limit and retry on the next flush/ACK.
        if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
        _ = try self.retransmit_ledger.add(.{ .max_streams = .{ .is_bidi = true, .maximum = desired } }, .application, 0, &.{});
        self.max_streams_sent_bidi = desired;
    }

    pub fn queueStreamCredits(self: *NativeConnection) !void {
        while (self.pending_stream_credit.count() != 0) {
            var keys = self.pending_stream_credit.keyIterator();
            const stream_id = (keys.next() orelse break).*;
            const stream = self.streams.get(stream_id) orelse {
                _ = self.pending_stream_credit.remove(stream_id);
                continue;
            };
            if (stream.rx_final_size != null) {
                _ = self.pending_stream_credit.remove(stream_id);
                continue;
            }
            const limit = @min(stream.rx_bytes_consumed +| stream.rx_window_size, (1 << 62) - 1);
            if (limit <= stream.last_advertised_rx_offset) {
                _ = self.pending_stream_credit.remove(stream_id);
                continue;
            }
            if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
            _ = try self.retransmit_ledger.add(.{ .max_stream_data = .{ .id = @intCast(stream_id), .maximum = limit } }, .application, 0, &.{});
            stream.max_rx_data = limit;
            stream.last_advertised_rx_offset = limit;
            _ = self.pending_stream_credit.remove(stream_id);
        }
    }

    /// Consume a contiguous prefix only after the application releases all
    /// borrowed views. Credits remain pending until they can be queued.
    pub fn processPeerUniStream(self: *NativeConnection, id: i64, stream: *Stream) !void {
        return short_packet.processPeerUniStream(self, id, stream);
    }

    pub fn consumeStreamData(self: *NativeConnection, stream_id: i64, count: usize) !void {
        const stream = self.streams.get(stream_id) orelse return error.StreamNotFound;
        if (count > stream.getRxData().len) return error.InvalidConsume;
        const consumed = stream.rx_bytes_consumed +| count;
        if (stream.rx_final_size == null and consumed +| (stream.rx_window_size / 2) >= stream.last_advertised_rx_offset and
            consumed +| stream.rx_window_size > stream.last_advertised_rx_offset)
        {
            try self.pending_stream_credit.put(self.allocator, stream_id, {});
        }
        try stream.consumeRx(count);
        self.data_consumed += count;
        self.flushRetransmissions();
    }

    pub fn queueStream(self: *NativeConnection, probe: bool) !bool {
        if (!probe and self.retransmit_ledger.ready_entry_counts[@intFromEnum(retransmit.Space.application)] == 0) return false;
        if (self.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.application)] == 0) return false;
        if (self.gate.state != .established or !self.appKeysReady() or self.gate.tx_count == MAX_PENDING_TX or !self.trackerHasCapacityFor(.app, 1, probe) or (!probe and (self.gate.tx_count >= MAX_PENDING_TX - 1 or (self.retransmit_ledger.copies.len > 3 and self.retransmit_ledger.free_copies <= 3)))) return false;
        if (probe and self.retransmit_ledger.free_copies == 0) return false;
        const range = self.retransmit_ledger.select(.application, probe) orelse return false;
        try self.queueStreamRange(range.id, probe);
        return true;
    }

    pub fn queueStreamRange(self: *NativeConnection, id: retransmit.RangeId, probe: bool) !void {
        return short_packet.queueStreamRange(self, id, probe);
    }

    pub fn flushCrypto(self: *NativeConnection) void {
        for ([_]retransmit.Space{ .initial, .handshake }) |space| {
            while (self.queueCrypto(space, false) catch {
                self.close(0x01, "CRYPTO retransmission failure");
                return;
            }) {}
        }
    }

    pub fn queueCrypto(self: *NativeConnection, space: retransmit.Space, probe: bool) !bool {
        if (self.gate.state == .closing or self.gate.state == .draining or self.gate.state == .closed) return false;
        const tx_space: TxSpace = switch (space) {
            .initial => .initial,
            .handshake => .handshake,
            .application => return false,
        };
        const pn_space = switch (space) {
            .initial => &self.initial_space,
            .handshake => &self.handshake_space,
            .application => unreachable,
        };
        if (pn_space.crypto_keys.tx_aead == null or self.gate.tx_count == MAX_PENDING_TX or !self.trackerHasCapacityFor(tx_space, 1, probe) or (!probe and (self.gate.tx_count >= MAX_PENDING_TX - 1 or (self.retransmit_ledger.copies.len > 3 and self.retransmit_ledger.free_copies <= 3)))) return false;
        if (probe and self.retransmit_ledger.free_copies == 0) {
            // 握手中没有其它可用的探针空间；继续返回 false 会让连接静默停住。
            // 已建立连接仍可回退到 STREAM/PING，因此只在 handshaking 时失败关闭。
            if (self.gate.state == .handshaking) return error.CopyLimit;
            return false;
        }
        const range = self.retransmit_ledger.select(space, probe) orelse return false;
        const pn = pn_space.next_tx_pn;
        const reservation = try self.retransmit_ledger.reserve(range.id, space, pn, probe);
        errdefer self.retransmit_ledger.cancel(reservation) catch {
            swallowed.note(.retransmit_cancel);
        };
        const snapshot = try self.retransmit_ledger.getBorrowedPayload(reservation);
        var payload: [1200]u8 = undefined;
        var pos: usize = 0;
        const include_ack = space == .initial and pn_space.ack_needed and pn_space.largest_rx_pn != null;
        if (include_ack) pos += try self.appendAckFrame(pn_space, payload[pos..]);
        pos += try FrameWriter.writeCrypto(payload[pos..], snapshot.offset, snapshot.payload);
        if (space == .initial) {
            // P2-opt: QUIC Packet Coalescing (RFC 9000 §12.2 / §14.1)
            // 若 Handshake 也有数据待发，Initial 不需要单独 padding 到 1200 字节，
            // 由引擎在发送时聚合为单个 UDP 数据报并补齐 1200 字节。
            const handshake_ready = self.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.handshake)] != 0;
            if (!handshake_ready) {
                const overhead = 28 + @as(usize, self.dcid.len) + @as(usize, self.scid.len);
                const min_payload = 1200 - overhead;
                if (pos < min_payload) pos += try FrameWriter.writePadding(payload[pos..], min_payload - pos);
            }
        }
        // P1-opt: 直接加密到出站槽位，省去 1500 字节 wire 暂存与二次 memcpy
        const slot = try self.reserveSpaceFor(tx_space, probe);
        const wire_len = crypto.protectLongPacket(self.crypto_prov, &pn_space.crypto_keys, if (space == .initial) .initial else .handshake, packet.QUIC_VERSION_V1, self.dcid, self.scid, &.{}, pn, 2, payload[0..pos], slot.data[0..]) catch |err| {
            self.retransmit_ledger.cancel(reservation) catch unreachable; // unreachable-proof: reservation was created by add() above
            rollbackPendingTxSlot(self);
            return err;
        };
        slot.len = wire_len;
        slot.pn = pn;
        slot.space = tx_space;
        slot.tracked = true;
        slot.pto_probe = probe;
        slot.retransmit_reservation = reservation;
        pn_space.next_tx_pn += 1;
        if (include_ack) pn_space.ack_needed = false;
        return true;
    }

    pub fn handleHandshakePacket(self: *NativeConnection, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
        _ = lh;
        if (self.handshake_space.crypto_keys.rx_aead == null) return error.KeyNotAvailable;

        const unprotect_res = try crypto.unprotectPacket(
            self.crypto_prov,
            &self.handshake_space.crypto_keys,
            raw_pkt,
            self.handshake_space.largest_rx_pn orelse 0,
            self.scid.len,
            &self.plaintext_scratch,
        );
        self.last_activity_ts = self.rx_datagram_ts;
        self.gate.address_validated = true;

        const pn = unprotect_res.packet_number;
        if (self.handshake_space.largest_rx_pn == null or pn > self.handshake_space.largest_rx_pn.?) {
            self.handshake_space.largest_rx_pn = pn;
            self.handshake_space.largest_rx_ts = self.last_activity_ts;
        }
        self.handshake_space.rx_pns.insert(pn);
        self.handshake_space.ack_needed = true;

        var client_finished_data: ?[]const u8 = null;
        var server_flight_data: ?[]const u8 = null;

        var iter = FrameIterator.init(unprotect_res.payload);
        while (try iter.next()) |f| {
            switch (f) {
                .ack => |af| {
                    try self.onAck(&self.handshake_space, &self.handshake_sent, af);
                },
                .crypto => |cf| {
                    if (!self.is_server) {
                        server_flight_data = try self.client_handshake_rx.append(self.allocator, cf.offset, cf.data, MAX_SERVER_HANDSHAKE_FLIGHT_BYTES);
                    } else if (self.tls_prov != null) {
                        if (try self.handshake_crypto_rx.append(self.allocator, cf.offset, cf.data, 0x14, MAX_CLIENT_FINISHED_BYTES)) |complete| {
                            client_finished_data = complete;
                        }
                    } else if (self.gate.state != .established) {
                        client_finished_data = cf.data;
                    }
                },
                .connection_close => {
                    self.onPeerClose();
                    return unprotect_res.consumed_bytes;
                },
                .new_connection_id, .retire_connection_id => return error.InvalidFrameForPacketType,
                else => {},
            }
        }

        if (self.handshake_space.ack_needed) try self.queueHandshakeAck();

        if (!self.is_server) {
            if (server_flight_data) |flight| {
                if (flight.len > 0 and self.gate.state != .established) {
                    if (self.client_callbacks) |cb| {
                        if (cb.on_crypto_data) |f| try f(cb.ctx, self, .handshake, flight);
                    }
                }
            }
            return unprotect_res.consumed_bytes;
        }

        // 处理客户端 Finished
        if (client_finished_data) |cf_data| {
            if (self.gate.state == .established) return unprotect_res.consumed_bytes;
            if (self.tls_prov) |t_prov| {
                if (self.tls_state) |st| {
                    var app_sec = try t_prov.processClientFinished(self.allocator, st, cf_data);
                    defer {
                        app_sec.secureClear();
                        t_prov.freeSecrets(self.allocator, &app_sec);
                    }

                    self.app_key_update = try key_update.KeyUpdate.init(self.crypto_prov, &app_sec);
                }
            }
            self.gate.state = .established;

            // 握手完成：发送 HANDSHAKE_DONE (RFC 9000 §19.20)
            if (self.appKeysReady()) {
                self.handshake_done_pending = true;
                self.h3_control_pending = true;
                try self.queueHandshakeAck();
                self.flushRetransmissions();
                self.flushEarlyPackets();
            }
        }
        return unprotect_res.consumed_bytes;
    }

    /// 发送 1-RTT 流数据报文（支持自动分块 Packetization 与流控校验）
    pub fn setRawStreamSink(self: *NativeConnection, sink: RawStreamSink) void {
        self.raw_stream_sink = sink;
    }

    pub fn sendStreamData(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) !void {
        return self.sendStreamDataWithStatic(stream_id, data, fin, false);
    }

    /// P1-opt: 零拷贝静态 payload 借用下发（省去 retransmit_ledger 内部的 dupe 堆分配）
    pub fn sendStreamDataStatic(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) !void {
        return self.sendStreamDataWithStatic(stream_id, data, fin, true);
    }

    pub fn sendStreamDataWithStatic(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool, is_static: bool) !void {
        if (self.gate.state != .established or !self.appKeysReady()) return error.KeyNotAvailable;
        if (stream_id < 0 or stream_id > (1 << 62) - 1) return error.InvalidStreamId;
        if (self.stream_tx_finished.count() > 0 and self.stream_tx_finished.contains(stream_id)) return error.StreamAlreadyFinished;
        const chunk_size: usize = 1200;
        const needed = if (data.len == 0) @as(usize, @intFromBool(fin)) else 1 + (data.len - 1) / chunk_size;
        if (needed == 0) return;
        if (needed > (MAX_PENDING_TX - 1) -| self.gate.tx_count or !self.trackerHasCapacity(.app, needed) or !self.retransmit_ledger.canAddAndReserve(needed, data.len) or (self.retransmit_ledger.copies.len > 3 and needed > self.retransmit_ledger.free_copies -| 3)) return error.WouldBlock;
        if (data.len > self.max_data_remote -| self.data_sent) return error.StreamLimitReached;
        const stream_type = stream_mod.StreamType.fromId(stream_id);
        if (self.is_server) {
            if (stream_type == .server_bidi and @as(u64, @intCast(@divTrunc(stream_id, 4))) >= self.max_streams_remote_bidi) return error.StreamLimitReached;
            if (stream_type == .server_uni and @as(u64, @intCast(@divTrunc(stream_id, 4))) >= self.max_streams_remote_uni) return error.StreamLimitReached;
        } else {
            if (stream_type == .client_bidi and @as(u64, @intCast(@divTrunc(stream_id, 4))) >= self.max_streams_remote_bidi) return error.StreamLimitReached;
            if (stream_type == .client_uni and @as(u64, @intCast(@divTrunc(stream_id, 4))) >= self.max_streams_remote_uni) return error.StreamLimitReached;
        }
        const initial_limit = switch (stream_type) {
            .client_bidi => if (self.is_server) self.max_stream_data_remote_bidi_local else self.max_stream_data_remote_bidi_remote,
            .server_bidi => if (self.is_server) self.max_stream_data_remote_bidi_remote else self.max_stream_data_remote_bidi_local,
            .server_uni => if (self.is_server) self.max_stream_data_remote_uni else return error.StreamDirectionViolation,
            .client_uni => if (self.is_server) return error.StreamDirectionViolation else self.max_stream_data_remote_uni,
        };
        const stream_limit = if (self.stream_tx_limits.count() > 0) (self.stream_tx_limits.get(stream_id) orelse initial_limit) else initial_limit;

        if (self.stream_tx_offsets.count() >= MAX_RETAINED_STREAMS and !self.stream_tx_offsets.contains(stream_id)) return error.StreamStateCapacity;
        if (fin and self.stream_tx_finished.count() >= MAX_RETAINED_STREAMS and !self.stream_tx_finished.contains(stream_id)) return error.StreamStateCapacity;
        const offset_entry = try self.stream_tx_offsets.getOrPut(self.allocator, stream_id);
        const stream_offset = if (offset_entry.found_existing) offset_entry.value_ptr.* else 0;
        if (!offset_entry.found_existing) offset_entry.value_ptr.* = 0;
        errdefer if (!offset_entry.found_existing) {
            _ = self.stream_tx_offsets.remove(stream_id);
        };
        if (data.len > stream_limit -| stream_offset or data.len > ((@as(u64, 1) << 62) - 1) -| stream_offset) {
            if (!offset_entry.found_existing) {
                _ = self.stream_tx_offsets.remove(stream_id);
            }
            return error.StreamLimitReached;
        }
        if (fin) try self.stream_tx_finished.put(self.allocator, stream_id, {});
        errdefer if (fin) {
            _ = self.stream_tx_finished.remove(stream_id);
        };

        var added: [MAX_PENDING_TX]retransmit.RangeId = undefined;
        var added_count: usize = 0;
        errdefer for (added[0..added_count]) |id| self.retransmit_ledger.removeUnsent(id) catch unreachable; // unreachable-proof: added ids are valid ledger ranges
        var offset: usize = 0;
        while (added_count < needed) {
            const end = @min(offset + chunk_size, data.len);
            const id = (if (is_static)
                self.retransmit_ledger.addStatic(.{ .stream = .{ .id = @intCast(stream_id), .fin = fin and end == data.len } }, .application, stream_offset + offset, data[offset..end])
            else
                self.retransmit_ledger.add(.{ .stream = .{ .id = @intCast(stream_id), .fin = fin and end == data.len } }, .application, stream_offset + offset, data[offset..end])) catch |err| switch (err) {
                error.RangeLimit, error.PayloadLimit => return error.WouldBlock,
                else => return err,
            };
            added[added_count] = id;
            added_count += 1;
            offset = end;
        }
        const old_tail = self.gate.tx_tail;
        const old_count = self.gate.tx_count;
        const old_pn = self.app_space.next_tx_pn;
        const old_ack = self.app_space.ack_needed;
        errdefer {
            for (old_count..self.gate.tx_count) |i| {
                const queued = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
                if (queued.retransmit_reservation) |reservation| self.retransmit_ledger.cancel(reservation) catch unreachable; // unreachable-proof: queued reservation is owned by this TX
            }
            self.gate.tx_tail = old_tail;
            self.gate.tx_count = old_count;
            self.app_space.next_tx_pn = old_pn;
            self.app_space.ack_needed = old_ack;
        }
        for (added[0..added_count]) |id| self.queueStreamRange(id, false) catch |err| switch (err) {
            error.CopyLimit, error.WouldBlock => return error.WouldBlock,
            else => return err,
        };
        if (self.streams.get(stream_id) == null) {
            const new_stream = try self.acquireStream(stream_id);
            errdefer self.releaseStream(new_stream);
            try self.streams.put(self.allocator, stream_id, new_stream);
        }
        offset_entry.value_ptr.* = stream_offset + data.len;
        self.data_sent += data.len;
    }

    pub fn handleShortPacket(self: *NativeConnection, raw_pkt: []const u8) !usize {
        return short_packet.handleShortPacket(self, raw_pkt);
    }
};

test {
    _ = @import("connection_test.zig");
}
