//! Native QUIC 单连接状态机与报文处理。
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

/// 服务端原始双向流接收器。配置后，客户端发起的
/// 双向流按原样交付，而不按 HTTP/3 解析。
pub const RawStreamSink = struct {
    ctx: ?*anyopaque = null,
    on_bidi_data: *const fn (ctx: ?*anyopaque, conn: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) anyerror!void,
    on_reset: ?*const fn (ctx: ?*anyopaque, conn: *NativeConnection, stream_id: i64, error_code: u64) void = null,
    on_close: ?*const fn (ctx: ?*anyopaque, conn: *NativeConnection) void = null,
};
/// 并发候选路径上限（主候选之外）。RFC 9000 §9.3 允许同时校验多条路径。
pub const MAX_EXTRA_CANDIDATES = 3;
/// 单条并发候选路径的校验状态。
pub const Candidate = struct {
    addr: RemoteAddr,
    started_ts: u64 = 0,
    bytes_received: u64 = 0,
    bytes_sent: u64 = 0,
    challenge: ?[8]u8 = null,
};
// 限制每连接的活动流与精确最终大小区间。
// 耗尽时显式关闭入站流量。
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
    /// 对端 TP 的 ack 相关参数（RFC 9002 §5.3）：收到 ACK 时把 ack_delay（P0-opt）
    /// 字段按其 exponent 解码为 ns，并用对端 max_ack_delay 封顶（防异常值过度校正）。
    /// 默认值为 RFC 规定值，在 Client 参数解析完成后被替换。
    peer_ack_delay_exponent: u8 = 3,
    peer_max_ack_delay_ns: u64 = 25 * std.time.ns_per_ms,
    peer_idle_timeout_ms: u64 = 0,
    /// 对端宣告的 max_udp_payload_size（RFC 9000 §18.2）：限制本端发送的单报文上限。
    peer_max_udp_payload_size: u64 = 65527,
    /// 对端宣告 disable_active_migration：禁止本端主动迁移（RFC 9000 §9）。
    peer_disable_active_migration: bool = false,
    /// 握手期间收到、待 established 后应用到迁移的服务端 preferred_address。
    pending_preferred_address: ?transport_params.PreferredAddress = null,
    peer_retire_prior_to: u64 = 0,
    active_peer_cid_sequence: u64 = 0,
    peer_cids: std.ArrayListUnmanaged(PeerConnectionId) = .{ .items = &.{}, .capacity = 0 },
    remote_addr: RemoteAddr,

    // 三大包号空间
    initial_space: PnSpace = .{},
    handshake_space: PnSpace = .{},
    app_space: PnSpace = .{},
    /// 0-RTT 接收密钥（服务端接受 early data 时安装；与 1-RTT 共用应用 PN 空间）。
    zero_rtt_rx: LevelCrypto = .{},
    /// 0-RTT 发送密钥（客户端持有可用票据并协商 early_data 时安装）。
    zero_rtt_tx: LevelCrypto = .{},
    /// 已发送的 0-RTT 应用包号上限（[0, count)），用于拒绝后标记丢失并重传。
    early_pn_count: u64 = 0,
    early_data_accepted: bool = false,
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
    // RFC 9000 §4.6：我们已向对端通告的额度（累计流
    // 数量）。0 表示“回退到静态传输参数基线”，以便
    // 单测和未注入配置的连接继续工作。
    max_streams_sent_bidi: u64 = 0,
    max_streams_sent_uni: u64 = 0,
    // 已完成的对端发起双向流；驱动 MAX_STREAMS 重新通告。
    peer_bidi_streams_closed: u64 = 0,
    // 为已回收流保留精确最终大小；高流 ID 并不
    // 意味着更低 ID 已到达或已回收。
    reclaimed_streams: @import("closed_streams.zig").ClosedStreams = .{},
    data_received: u64 = 0,
    data_consumed: u64 = 0,
    pending_stream_credit: InlineStreamSet(64) = .{},
    pending_message_resets: InlineStreamSet(32) = .{},
    data_sent: u64 = 0,
    stream_tx_offsets: std.AutoHashMapUnmanaged(i64, u64) = .{},
    stream_tx_finished: std.AutoHashMapUnmanaged(i64, void) = .{},
    /// 已本地复位（发送过 RESET_STREAM）的流：存错误码，保证幂等并阻止后续写。
    stream_tx_reset: std.AutoHashMapUnmanaged(i64, u64) = .{},
    /// 已本地请求停止对端发送（发送过 STOP_SENDING）的流：存错误码。
    stream_rx_stop_sending: std.AutoHashMapUnmanaged(i64, u64) = .{},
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
    handshake_crypto_rx: CryptoStreamBuffer = .{},
    /// 客户端 1-RTT CRYPTO 流缓冲（后握手 NewSessionTicket 等）。
    app_crypto_rx: CryptoStreamBuffer = .{},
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
    /// HTTP/3 控制流后续帧收集状态（MAX_PUSH_ID / PRIORITY_UPDATE）。
    peer_control_frame_type: u64 = 0,
    peer_control_payload_len: u64 = 0,
    peer_control_payload_got: usize = 0,
    peer_control_payload_buf: [256]u8 = undefined,
    /// 对端 MAX_PUSH_ID 与本地下一个 push ID / 推送流 ID（server uni: 3=control）。
    peer_max_push_id: ?u64 = null,
    next_push_id: u64 = 0,
    next_server_uni_id: i64 = 7,
    /// RFC 9218 请求优先级更新（stream_id → urgency/incremental）。
    stream_priorities: std.AutoHashMapUnmanaged(i64, http3_server.PriorityField) = .{},
    /// RFC 9218 推送优先级：push_id → PriorityField（PRIORITY_UPDATE_PUSH）。
    push_priorities: std.AutoHashMapUnmanaged(u64, http3_server.PriorityField) = .{},
    /// push_id → 服务器单向推送流 ID，用于把推送优先级映射到发送调度键。
    push_stream_ids: std.AutoHashMapUnmanaged(u64, i64) = .{},

    // 入站解保护与解密专用暂存区，消灭上层栈拷贝与巨型栈帧
    rx_scratch: [1500]u8 = undefined,
    plaintext_scratch: [1500]u8 = undefined,
    h3_scratch: [4096]u8 = undefined,
    draining_deadline: ?u64 = null,
    close_pending: bool = false,
    close_payload: [128]u8 = undefined,
    close_payload_len: usize = 0,

    pto_count: u32 = 0,

    // 客户端状态（is_server = false）
    is_server: bool = true,
    next_client_bidi_id: i64 = 0,
    next_client_uni_id: i64 = 2,
    client_handshake_rx: CryptoStreamBuffer = .{},
    client_callbacks: ?ClientCallbacks = null,
    raw_stream_sink: ?RawStreamSink = null,
    raw_close_notified: bool = false,
    stream_rx_delivered: std.AutoHashMapUnmanaged(i64, usize) = .{},
    handshake_confirmed: bool = false,
    /// 主动路径校验：最近一次发出的 PATH_CHALLENGE token，收到匹配的
    /// PATH_RESPONSE 后清空并置 path_validated=true（RFC 9000 §8.2.1）。
    path_challenge: ?[8]u8 = null,
    path_validated: bool = false,
    /// 待验证的迁移候选地址；PATH_RESPONSE 匹配后晋升为 remote_addr。
    candidate_addr: ?RemoteAddr = null,
    candidate_started_ts: u64 = 0,
    /// RFC 9000 §9.3：候选路径在验证前最多发送 3× 已接收字节。
    candidate_bytes_received: u64 = 0,
    candidate_bytes_sent: u64 = 0,
    /// 候选路径报文只处理路径校验帧，避免未验证路径注入应用数据。
    validation_only: bool = false,
    /// 主候选之外的并发候选路径（各自独立 token/超时/抗放大记账）。
    extra_candidates: [MAX_EXTRA_CANDIDATES]?Candidate = .{null} ** MAX_EXTRA_CANDIDATES,
    /// 当前校验数据报来源地址：用于把 PATH_RESPONSE 回送到正确候选并记账。
    validation_addr: ?RemoteAddr = null,
    /// 当前路径最大单报文（PMTU）。默认 QUIC 最小 1200；迁移到新路径后重置。
    path_max_datagram_size: u32 = 1200,
    /// DPLPMTUD 探测状态：目标/包号/起始时间/下次允许探测时间/搜索上限。
    mtu_probe_inflight: bool = false,
    mtu_probe_target: u32 = 0,
    mtu_probe_pn: ?u64 = null,
    mtu_probe_started_ts: u64 = 0,
    mtu_next_probe_ts: u64 = 0,
    mtu_search_ceiling: u32 = 0,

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

    /// 初始化客户端 NativeConnection（RFC 9000/9001 客户端角色）。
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

    /// 入队客户端 CRYPTO 数据（如 .initial 的 ClientHello 或 .handshake 的 ClientFinished）。
    pub fn submitCryptoData(self: *NativeConnection, level: CryptoLevel, data: []const u8) !void {
        const space: retransmit.Space = switch (level) {
            .initial => .initial,
            .handshake => .handshake,
            .application => .application,
        };
        const pn_space = switch (level) {
            .initial => &self.initial_space,
            .handshake => &self.handshake_space,
            .application => &self.app_space,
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

    /// 处理应用数据包载荷（1-RTT 或 0-RTT 解密后的明文帧序列）。
    pub fn processAppPayload(self: *NativeConnection, payload: []const u8, early: bool, is_reordering: bool) !void {
        return @import("short_packet.zig").processAppPayload(self, payload, early, is_reordering);
    }

    /// 握手完成后排入 1-RTT CRYPTO 消息（如 NewSessionTicket）。
    pub fn queuePostHandshakeCrypto(self: *NativeConnection, data: []const u8) !void {
        if (data.len == 0) return;
        var offset: usize = 0;
        while (offset < data.len) {
            const end = @min(offset + 1000, data.len);
            _ = try self.retransmit_ledger.add(.{ .crypto = {} }, .application, self.app_space.crypto_tx_offset + offset, data[offset..end]);
            offset = end;
        }
        self.app_space.crypto_tx_offset += data.len;
    }

    /// 0-RTT 报文解析与帧分发（服务端接受 early data 时使用）。实现见 connection_handshake.zig。
    pub fn handleZeroRttPacket(self: *NativeConnection, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
        return @import("connection_handshake.zig").handleZeroRttPacket(self, raw_pkt, lh);
    }

    /// 在 ServerHello 之后安装客户端握手级加解密密钥。
    pub const installHandshakeKeys = @import("connection_keys.zig").installHandshakeKeys;

    /// 安装客户端 1-RTT 应用密钥并将连接切换为已建立。
    pub const installAppKeys = @import("connection_keys.zig").installAppKeys;

    /// 将解码后的对端传输参数应用到流控与流数量限制。
    pub fn applyPeerTransportParams(self: *NativeConnection, params: transport_params.ClientParams) void {
        self.peer_idle_timeout_ms = params.max_idle_timeout;
        self.peer_ack_delay_exponent = @intCast(params.ack_delay_exponent);
        self.peer_max_ack_delay_ns = params.max_ack_delay *% std.time.ns_per_ms;
        self.peer_max_udp_payload_size = params.max_udp_payload_size;
        self.max_data_remote = params.initial_max_data;
        self.max_stream_data_remote_bidi_local = params.initial_max_stream_data_bidi_local;
        self.max_stream_data_remote_bidi_remote = params.initial_max_stream_data_bidi_remote;
        self.max_stream_data_remote_uni = params.initial_max_stream_data_uni;
        self.max_streams_remote_bidi = params.initial_max_streams_bidi;
        self.max_streams_remote_uni = params.initial_max_streams_uni;
    }

    /// 客户端解析并应用服务端 EncryptedExtensions 中的传输参数（RFC 9000 §18.2）。
    /// 握手已完成则立即尝试迁移到 preferred_address，否则暂存待 established 后应用。
    pub fn applyServerTransportParams(self: *NativeConnection, raw: []const u8, now_ts: u64) !void {
        const params = try transport_params.decodeServer(self.allocator, raw);
        self.applyPeerTransportParams(params);
        self.peer_disable_active_migration = params.disable_active_migration;
        if (params.preferred_address) |pa| {
            if (self.gate.state == .established) {
                _ = self.applyPreferredAddress(pa, now_ts);
            } else {
                self.pending_preferred_address = pa;
            }
        }
    }

    /// 分配下一个客户端发起的双向流 ID（0, 4, 8, ...）。
    pub const openBidiStream = @import("connection_stream.zig").openBidiStream;

    /// 分配下一个客户端发起的单向流 ID（2, 6, 10, ...）。
    pub const openUniStream = @import("connection_stream.zig").openUniStream;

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
        self.zero_rtt_rx.deinit(self.crypto_prov);
        self.zero_rtt_tx.deinit(self.crypto_prov);
        if (self.app_key_update) |*ku| ku.deinit();

        if (self.tls_flight) |*flight| {
            self.tls_prov.?.freeFlight(self.allocator, flight);
            self.tls_flight = null;
            self.tls_state = null;
        }
        self.initial_crypto_rx.deinit(self.allocator);
        self.handshake_crypto_rx.deinit(self.allocator);
        self.app_crypto_rx.deinit(self.allocator);
        self.client_handshake_rx.deinit(self.allocator);
        self.stream_rx_delivered.deinit(self.allocator);
        self.peer_cids.deinit(self.allocator);

        self.peer_uni_types.deinit(self.allocator);
        self.stream_priorities.deinit(self.allocator);
        self.push_priorities.deinit(self.allocator);
        self.push_stream_ids.deinit(self.allocator);
        self.streams.deinit(self.allocator);
        self.stream_tx_offsets.deinit(self.allocator);
        self.stream_tx_finished.deinit(self.allocator);
        self.stream_tx_reset.deinit(self.allocator);
        self.stream_rx_stop_sending.deinit(self.allocator);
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

    pub const acquireStream = @import("connection_stream.zig").acquireStream;

    pub const releaseStream = @import("connection_stream.zig").releaseStream;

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
    pub const installEarlyKeys = @import("connection_tx.zig").installEarlyKeys;
    pub const earlyDataReady = @import("connection_tx.zig").earlyDataReady;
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

    pub fn discardEarlyDataKeys(self: *NativeConnection) void {
        self.early_data_accepted = false;
        self.zero_rtt_rx.deinit(self.crypto_prov);
        self.zero_rtt_tx.deinit(self.crypto_prov);
    }

    /// 本端 ACK 的 ack_delay 编码值（RFC 9000 §19.3.1）：自 largest_rx_pn（P0-opt）
    /// 接收到现在的 µs 数，按本端自己宣告的 ack_delay_exponent 缩放（对端用该
    /// exponent 解码）；封顶在本端宣告的 max_ack_delay，避免异常排队时对端过度校正。
    pub fn ackDelayEncoded(self: *const NativeConnection, space: *const PnSpace) u64 {
        if (space.largest_rx_ts == 0 or self.last_activity_ts <= space.largest_rx_ts) return 0;
        const elapsed_us = (self.last_activity_ts - space.largest_rx_ts) / std.time.ns_per_us;
        const capped = @min(elapsed_us, self.config.max_ack_delay_ms *% std.time.ns_per_ms / std.time.ns_per_us);
        const exp: u6 = @intCast(@min(self.config.ack_delay_exponent, 63));
        return capped >> exp;
    }

    /// 生成某空间的 ACK 帧（含真实 ack_delay）。常规接收路径用 rx_pns 的（P0-opt）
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

    /// 0-RTT 阶段客户端用 early 密钥发长头包；握手建立后走 1-RTT 短头。
    pub fn protectEarlyOrApp(self: *NativeConnection, pn: u64, payload: []const u8, out: []u8) !usize {
        if (self.gate.state == .handshaking and self.earlyDataReady()) {
            self.early_pn_count = @max(self.early_pn_count, pn + 1);
            return crypto.protectLongPacket(
                self.crypto_prov,
                &self.zero_rtt_tx,
                .zero_rtt,
                packet.QUIC_VERSION_V1,
                self.dcid,
                self.scid,
                &.{},
                pn,
                2,
                payload,
                out,
            );
        }
        return self.protectApp(pn, payload, out);
    }

    /// 服务端未接受 early data：把已发出的 0-RTT 应用包标记丢失，1-RTT 阶段自动重传。
    pub fn onEarlyDataRejected(self: *NativeConnection) void {
        var pn: u64 = 0;
        while (pn < self.early_pn_count) : (pn += 1) {
            self.retransmit_ledger.lost(.application, pn);
        }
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

    /// 待处理的时间阈值丢包优先于 PTO（RFC 9002 §6.2）。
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

    /// 把对端 ACK 的 ack_delay 编码值解码为 ns：raw µs×2^exponent，（P0-opt）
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
        if (space == &self.app_space) self.mtuProbeAckHook(intervals.slice());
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
        // 只有由账本支撑的应用报文和纯 ACK 报文才能
        // 安全重建；其他已入队报文没有保留明文。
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
        // 限制保留标识的数量，以便仍能检测已退役序列的复用。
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

    /// 当已入队报文在 CID 退役后无法重建时停止发送。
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
    pub const finishClientStream = @import("connection_flow.zig").finishClientStream;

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
    pub const queueResponseBorrowed = @import("connection_response.zig").queueResponseBorrowed;
    pub const appendResponseChunk = @import("connection_response.zig").appendResponseChunk;
    pub const flushResponses = @import("connection_response.zig").flushResponses;
    pub const tryQueueClose = @import("connection_response.zig").tryQueueClose;
    pub const close = @import("connection_response.zig").close;
    pub const closeWithKind = @import("connection_response.zig").closeWithKind;
    pub const sweepReclaimableStreams = @import("connection_response.zig").sweepReclaimableStreams;

    /// 接收并处理入站 UDP 报文（支持 RFC 9000 §12.2 Coalesced 合并包循环解包，零拷贝入站）
    /// 数据报入口：按包头类型分派并冲刷重传/响应。实现见 connection_ingress.zig。
    pub fn ingestDatagram(self: *NativeConnection, raw_pkt: []const u8, now_ts: u64) !void {
        return @import("connection_ingress.zig").ingestDatagram(self, raw_pkt, now_ts);
    }

    /// Initial 包解析与帧分发。实现见 connection_handshake.zig。
    pub fn handleInitialPacket(self: *NativeConnection, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
        return @import("connection_handshake.zig").handleInitialPacket(self, raw_pkt, lh);
    }

    /// 处理 ClientHello 并生成/发送服务端握手 flight。实现见 connection_handshake.zig。
    pub fn processClientHelloAndReply(self: *NativeConnection, ch: []const u8) !void {
        return @import("connection_handshake.zig").processClientHelloAndReply(self, ch);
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
            http3_server.encodeControlStreamInitForServer(&control, self.allocator) catch {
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
            // P2-opt：QUIC Packet Coalescing（RFC 9000 §12.2 / §14.1）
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

    /// Handshake 包解析与 Finished 处理。实现见 connection_handshake.zig。
    pub fn handleHandshakePacket(self: *NativeConnection, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
        return @import("connection_handshake.zig").handleHandshakePacket(self, raw_pkt, lh);
    }

    /// 发送 1-RTT 流数据报文（支持自动分块 Packetization 与流控校验）
    pub fn setRawStreamSink(self: *NativeConnection, sink: RawStreamSink) void {
        self.raw_stream_sink = sink;
    }

    pub fn sendStreamData(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) !void {
        return self.sendStreamDataWithStatic(stream_id, data, fin, false);
    }

    /// 零拷贝静态 payload 借用下发（省去 retransmit_ledger 内部的 dupe 堆分配）（P1-opt）
    pub fn sendStreamDataStatic(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) !void {
        return self.sendStreamDataWithStatic(stream_id, data, fin, true);
    }

    pub fn sendStreamDataWithStatic(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool, is_static: bool) !void {
        const early_ok = self.gate.state == .handshaking and self.earlyDataReady();
        if ((self.gate.state != .established or !self.appKeysReady()) and !early_ok) return error.KeyNotAvailable;
        if (stream_id < 0 or stream_id > (1 << 62) - 1) return error.InvalidStreamId;
        if (self.stream_tx_finished.count() > 0 and self.stream_tx_finished.contains(stream_id)) return error.StreamAlreadyFinished;
        if (self.stream_tx_reset.count() > 0 and self.stream_tx_reset.contains(stream_id)) return error.StreamAlreadyFinished;
        const chunk_size: usize = @max(1200, @as(usize, self.effectiveMaxDatagramSize()) -| 64);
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

    /// 本地复位一条本端发起的流：发送 RESET_STREAM（final_size=已发送偏移）。
    /// 幂等：同一流重复调用不重复入队；复位后禁止继续 sendStreamData。
    pub fn resetLocalStream(self: *NativeConnection, stream_id: i64, error_code: u64) !void {
        if (self.gate.state != .established or !self.appKeysReady()) return error.KeyNotAvailable;
        if (stream_id < 0 or stream_id > (1 << 62) - 1) return error.InvalidStreamId;
        const stream_type = stream_mod.StreamType.fromId(stream_id);
        const local_ok = if (self.is_server)
            (stream_type == .server_bidi or stream_type == .server_uni)
        else
            (stream_type == .client_bidi or stream_type == .client_uni);
        if (!local_ok) return error.InvalidStreamState;
        if (self.stream_tx_reset.count() > 0 and self.stream_tx_reset.contains(stream_id)) return;
        if (self.stream_tx_reset.count() >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
        if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return error.WouldBlock;
        try self.stream_tx_reset.put(self.allocator, stream_id, error_code);
        errdefer _ = self.stream_tx_reset.remove(stream_id);
        const final_size = self.stream_tx_offsets.get(stream_id) orelse 0;
        const id = self.retransmit_ledger.add(.{
            .reset_stream = .{ .id = @intCast(stream_id), .code = error_code, .final_size = final_size },
        }, .application, 0, &.{}) catch |err| switch (err) {
            error.RangeLimit, error.PayloadLimit => return error.WouldBlock,
            else => return err,
        };
        errdefer self.retransmit_ledger.removeUnsent(id) catch {
            swallowed.note(.retransmit_cancel);
        };
        self.queueStreamRange(id, false) catch |err| switch (err) {
            error.WouldBlock => return error.WouldBlock,
            else => return err,
        };
    }

    /// 请求对端停止在指定流上发送：发送 STOP_SENDING 帧（幂等）。
    pub fn sendStopSending(self: *NativeConnection, stream_id: i64, error_code: u64) !void {
        if (self.gate.state != .established or !self.appKeysReady()) return error.KeyNotAvailable;
        if (stream_id < 0 or stream_id > (1 << 62) - 1) return error.InvalidStreamId;
        const stream_type = stream_mod.StreamType.fromId(stream_id);
        const recv_ok = switch (stream_type) {
            .client_bidi, .server_bidi => true,
            .client_uni => self.is_server,
            .server_uni => !self.is_server,
        };
        if (!recv_ok) return error.InvalidStreamState;
        if (self.stream_rx_stop_sending.count() > 0 and self.stream_rx_stop_sending.contains(stream_id)) return;
        if (self.stream_rx_stop_sending.count() >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
        if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return error.WouldBlock;
        try self.stream_rx_stop_sending.put(self.allocator, stream_id, error_code);
        errdefer _ = self.stream_rx_stop_sending.remove(stream_id);
        const id = self.retransmit_ledger.add(.{
            .stop_sending = .{ .id = @intCast(stream_id), .code = error_code },
        }, .application, 0, &.{}) catch |err| switch (err) {
            error.RangeLimit, error.PayloadLimit => return error.WouldBlock,
            else => return err,
        };
        errdefer self.retransmit_ledger.removeUnsent(id) catch {
            swallowed.note(.retransmit_cancel);
        };
        self.queueStreamRange(id, false) catch |err| switch (err) {
            error.WouldBlock => return error.WouldBlock,
            else => return err,
        };
    }

    pub fn handleShortPacket(self: *NativeConnection, raw_pkt: []const u8) !usize {
        return short_packet.handleShortPacket(self, raw_pkt);
    }

    /// 主动路径校验（PATH_CHALLENGE）。实现见 short_packet.zig。
    pub fn probePath(self: *NativeConnection, data: [8]u8) !void {
        return short_packet.probePath(self, data);
    }

    /// 对收到的 PATH_CHALLENGE 回送 PATH_RESPONSE。实现见 short_packet.zig。
    pub fn queuePathResponse(self: *NativeConnection, data: [8]u8) !void {
        return short_packet.queuePathResponse(self, data);
    }

    /// 校验 PATH_RESPONSE 是否匹配 outstanding challenge。实现见 short_packet.zig。
    pub fn onPathResponse(self: *NativeConnection, data: [8]u8) bool {
        return short_packet.onPathResponse(self, data);
    }

    // ── 连接迁移候选校验见 connection_migration.zig（主候选 + 并发候选）──
    pub const datagramAddr = @import("connection_migration.zig").datagramAddr;
    pub const isCandidateDatagram = @import("connection_migration.zig").isCandidateDatagram;
    pub const startMigrationFromDatagram = @import("connection_migration.zig").startMigrationFromDatagram;
    pub const startMigrationTo = @import("connection_migration.zig").startMigrationTo;
    pub const applyPreferredAddress = @import("connection_migration.zig").applyPreferredAddress;

    pub const noteCandidateBytesReceived = @import("connection_migration.zig").noteCandidateBytesReceived;
    pub const noteCandidateBytesReceivedFor = @import("connection_migration.zig").noteCandidateBytesReceivedFor;
    pub const noteCandidateBytesSent = @import("connection_migration.zig").noteCandidateBytesSent;
    pub const expireCandidateIfTimedOut = @import("connection_migration.zig").expireCandidateIfTimedOut;
    pub const ingestValidationDatagram = @import("connection_migration.zig").ingestValidationDatagram;
    pub const ingestValidationDatagramFrom = @import("connection_migration.zig").ingestValidationDatagramFrom;
    pub const candidateAllows = @import("connection_migration.zig").candidateAllows;
    pub const candidateAllowsFor = @import("connection_migration.zig").candidateAllowsFor;
    pub const promoteCandidate = @import("connection_migration.zig").promoteCandidate;

    // ── 路径 MTU / PMTUD 见 connection_mtu.zig（per-path MTU）──
    pub const mtuCeiling = @import("connection_mtu.zig").mtuCeiling;
    pub const effectiveMaxDatagramSize = @import("connection_mtu.zig").effectiveMaxDatagramSize;
    pub const setPathMtu = @import("connection_mtu.zig").setPathMtu;
    pub const beginMtuProbe = @import("connection_mtu.zig").beginMtuProbe;
    pub const onMtuProbeAcked = @import("connection_mtu.zig").onMtuProbeAcked;
    pub const onMtuProbeLost = @import("connection_mtu.zig").onMtuProbeLost;
    pub const noteMtuProbePn = @import("connection_mtu.zig").noteMtuProbePn;
    pub const mtuProbeAckHook = @import("connection_mtu.zig").mtuProbeAckHook;
    pub const queueMtuProbe = @import("connection_mtu.zig").queueMtuProbe;
};

test {
    _ = @import("connection_test.zig");
    _ = @import("connection_test_part2.zig");
}
