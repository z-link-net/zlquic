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

    pub const peekPendingTx = @import("connection_tx.zig").peekPendingTx;
    pub const canOfferPending = @import("connection_tx.zig").canOfferPending;
    pub const takeApplicationLimitedSignal = @import("connection_tx.zig").takeApplicationLimitedSignal;
    pub const consumePendingTxPacket = @import("connection_tx.zig").consumePendingTxPacket;
    pub const postTxFlush = @import("connection_tx.zig").postTxFlush;
    pub const consumePendingTxAt = @import("connection_tx.zig").consumePendingTxAt;
    pub const consumePendingTx = @import("connection_tx.zig").consumePendingTx;
    pub const popPendingTx = @import("connection_tx.zig").popPendingTx;
    pub const reservePendingTxSlot = @import("connection_tx.zig").reservePendingTxSlot;
    pub const rollbackPendingTxSlot = @import("connection_tx.zig").rollbackPendingTxSlot;
    pub const appKeysReady = @import("connection_tx.zig").appKeysReady;
    pub const countQueued = @import("connection_tx.zig").countQueued;
    pub const reserveSpace = @import("connection_tx.zig").reserveSpace;
    pub const reserveSpaceFor = @import("connection_tx.zig").reserveSpaceFor;
    pub const trackerHasCapacity = @import("connection_tx.zig").trackerHasCapacity;
    pub const trackerHasCapacityFor = @import("connection_tx.zig").trackerHasCapacityFor;
    pub const pushPendingTx = @import("connection_tx.zig").pushPendingTx;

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

    pub const streamSentLimitBidi = @import("connection_flow.zig").streamSentLimitBidi;
    pub const streamSentLimitUni = @import("connection_flow.zig").streamSentLimitUni;
    pub const validatePeerSendStream = @import("connection_flow.zig").validatePeerSendStream;
    pub const validatePeerStreamCredit = @import("connection_flow.zig").validatePeerStreamCredit;
    pub const validateReclaimedStream = @import("connection_flow.zig").validateReclaimedStream;
    pub const onResetStream = @import("connection_flow.zig").onResetStream;
    pub const queueMessageResets = @import("connection_flow.zig").queueMessageResets;
    pub const queueConnectionCredit = @import("connection_flow.zig").queueConnectionCredit;
    pub const queueStreamLimits = @import("connection_flow.zig").queueStreamLimits;
    pub const queueStreamCredits = @import("connection_flow.zig").queueStreamCredits;
    pub const processPeerUniStream = @import("connection_flow.zig").processPeerUniStream;
    pub const consumeStreamData = @import("connection_flow.zig").consumeStreamData;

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

    pub const queueResponse = @import("connection_response.zig").queueResponse;
    pub const queueResponseOwned = @import("connection_response.zig").queueResponseOwned;
    pub const queueResponseStatic = @import("connection_response.zig").queueResponseStatic;
    pub const flushResponses = @import("connection_response.zig").flushResponses;
    pub const tryQueueClose = @import("connection_response.zig").tryQueueClose;
    pub const close = @import("connection_response.zig").close;
    pub const closeWithKind = @import("connection_response.zig").closeWithKind;
    pub const sweepReclaimableStreams = @import("connection_response.zig").sweepReclaimableStreams;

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
    _ = @import("connection_test_part2.zig");
}
