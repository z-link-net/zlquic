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

pub const ConnectionId = trait.ConnectionId;
pub const RemoteAddr = trait.RemoteAddr;
pub const Header = packet.Header;
pub const PacketType = packet.PacketType;
pub const Frame = frame.Frame;
pub const FrameWriter = frame.FrameWriter;
pub const FrameIterator = frame.FrameIterator;
pub const LevelCrypto = crypto.LevelCrypto;
pub const Stream = stream_mod.Stream;
pub const StreamMap = conn_mod.StreamMap;

pub const Http3Dispatcher = trait.Http3Dispatcher;

pub const ConnectionState = enum(u8) {
    initial,
    handshaking,
    established,
    closing,
    draining,
    closed,
};

pub const PnSpace = struct {
    crypto_keys: LevelCrypto = .{},
    next_tx_pn: u64 = 0,
    largest_rx_pn: ?u64 = null,
    /// P0-opt: largest_rx_pn 所在数据报的接收时刻（ns）。出向 ACK 的 ack_delay
    /// 自此计时（RFC 9000 §19.3.1）；0 表示未采样（上报 0）。
    largest_rx_ts: u64 = 0,
    /// P0-opt: 接收包号区间集合，用于生成带 gap 的完整 ACK（取代只确认 largest）。
    /// 与 largest_rx_pn 同步更新；仅在 deinit/空间丢弃时重置。
    rx_pns: frame.RxPacketRanges = .{},
    largest_acked_pn: ?u64 = null,
    ack_needed: bool = false,
    /// P3-opt: ACK Decimation (RFC 9002 §2.1) 累计未确认的 ack-eliciting 包数
    ack_eliciting_rx_count: u8 = 0,
    crypto_tx_offset: u64 = 0,
    crypto_rx_offset: u64 = 0,
    sent_numbers: recovery.SentNumberHistory = .{},

    pub fn deinit(self: *PnSpace, prov: cp.CryptoProvider) void {
        self.crypto_keys.deinit(prov);
        self.* = .{};
    }
};

pub const TxSpace = enum { initial, handshake, app };

pub const PendingTxPacket = struct {
    len: usize = 0,
    pn: u64 = 0,
    retransmit_reservation: ?retransmit.Reservation = null,
    space: TxSpace = .app,
    tracked: bool = false,
    pto_probe: bool = false,
    response_fin: bool = false,
    ack_eliciting: bool = true,
    data: [1500]u8 = undefined,

    pub fn slice(self: *const PendingTxPacket) []const u8 {
        return self.data[0..self.len];
    }
};

pub const MAX_PENDING_TX: usize = 8;
const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;
const MAX_CLIENT_FINISHED_BYTES: usize = 4 * 1024;
/// 服务端握手飞行可能包含 ML-DSA 叶+CA 链与 OCSP staple，允许 64 KiB。
const MAX_SERVER_HANDSHAKE_FLIGHT_BYTES: usize = 64 * 1024;

const CryptoMessage = struct {
    bytes: []u8 = &.{},
    seen: []u8 = &.{},
    contiguous: usize = 0,
    message_len: ?usize = null,

    fn deinit(self: *CryptoMessage, allocator: std.mem.Allocator) void {
        if (self.bytes.len > 0) allocator.free(self.bytes);
        if (self.seen.len > 0) allocator.free(self.seen);
        self.* = .{};
    }

    fn append(self: *CryptoMessage, allocator: std.mem.Allocator, offset: u64, data: []const u8, expected_type: u8, max_len: usize) !?[]const u8 {
        if (offset > max_len or data.len > max_len - @as(usize, @intCast(offset))) return error.CryptoMessageTooLarge;
        const start: usize = @intCast(offset);
        if (self.message_len) |total| {
            if (start > total or data.len > total - start) return error.CryptoDataBeyondMessage;
        }
        if (self.bytes.len == 0) {
            self.bytes = try allocator.alloc(u8, max_len);
            errdefer {
                allocator.free(self.bytes);
                self.bytes = &.{};
            }
            self.seen = try allocator.alloc(u8, max_len);
            @memset(self.seen, 0);
        }
        for (data, 0..) |byte, i| {
            const pos = start + i;
            if (self.seen[pos] != 0) {
                if (self.bytes[pos] != byte) return error.CryptoDataConflict;
            } else {
                self.bytes[pos] = byte;
                self.seen[pos] = 1;
            }
        }
        while (self.contiguous < max_len and self.seen[self.contiguous] != 0) self.contiguous += 1;
        if (self.message_len == null and self.contiguous >= 4) {
            if (self.bytes[0] != expected_type) return error.UnexpectedCryptoMessage;
            const body_len = (@as(usize, self.bytes[1]) << 16) | (@as(usize, self.bytes[2]) << 8) | self.bytes[3];
            if (body_len > max_len - 4) return error.CryptoMessageTooLarge;
            self.message_len = body_len + 4;
        }
        if (self.message_len) |total| {
            if (self.contiguous > total) return error.CryptoDataBeyondMessage;
            if (self.contiguous == total) return self.bytes[0..total];
        }
        return null;
    }
};

/// Reassembles multi-message client handshake CRYPTO stream (EE + Cert + CV + Finished).
const CryptoStreamBuffer = struct {
    bytes: []u8 = &.{},
    seen: []u8 = &.{},
    contiguous: usize = 0,

    fn deinit(self: *CryptoStreamBuffer, allocator: std.mem.Allocator) void {
        if (self.bytes.len > 0) allocator.free(self.bytes);
        if (self.seen.len > 0) allocator.free(self.seen);
        self.* = .{};
    }

    fn append(self: *CryptoStreamBuffer, allocator: std.mem.Allocator, offset: u64, data: []const u8, max_len: usize) ![]const u8 {
        if (offset > max_len or data.len > max_len - @as(usize, @intCast(offset))) return error.CryptoMessageTooLarge;
        const start: usize = @intCast(offset);
        if (self.bytes.len == 0) {
            self.bytes = try allocator.alloc(u8, max_len);
            errdefer {
                allocator.free(self.bytes);
                self.bytes = &.{};
            }
            self.seen = try allocator.alloc(u8, max_len);
            @memset(self.seen, 0);
        }
        for (data, 0..) |byte, i| {
            const pos = start + i;
            if (self.seen[pos] != 0) {
                if (self.bytes[pos] != byte) return error.CryptoDataConflict;
            } else {
                self.bytes[pos] = byte;
                self.seen[pos] = 1;
            }
        }
        while (self.contiguous < max_len and self.seen[self.contiguous] != 0) self.contiguous += 1;
        return self.bytes[0..self.contiguous];
    }
};

pub const CryptoLevel = enum { initial, handshake };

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
const MAX_RETAINED_STREAMS: usize = @intCast(transport_params.native_max_retained_streams);
const MAX_PENDING_RESPONSE_BYTES: usize = 1024 * 1024;
const PendingResponse = struct { bytes: []const u8, cursor: usize = 0, owned: bool = false };
const PeerConnectionId = struct { sequence: u64, cid: ConnectionId, reset_token: [16]u8 };

pub fn InlineStreamSet(comptime CAPACITY: usize) type {
    return struct {
        items: [CAPACITY]i64 = undefined,
        len: usize = 0,

        pub inline fn count(self: *const @This()) usize {
            return self.len;
        }

        pub fn contains(self: *const @This(), id: i64) bool {
            for (self.items[0..self.len]) |sid| {
                if (sid == id) return true;
            }
            return false;
        }

        pub fn put(self: *@This(), allocator: std.mem.Allocator, id: i64, _: void) !void {
            _ = allocator;
            if (self.contains(id)) return;
            if (self.len >= CAPACITY) return error.StreamStateCapacity;
            self.items[self.len] = id;
            self.len += 1;
        }

        pub fn remove(self: *@This(), id: i64) bool {
            for (self.items[0..self.len], 0..) |sid, i| {
                if (sid == id) {
                    self.items[i] = self.items[self.len - 1];
                    self.len -= 1;
                    return true;
                }
            }
            return false;
        }

        pub const Iterator = struct {
            items: []const i64,
            index: usize = 0,

            pub fn next(it: *Iterator) ?*const i64 {
                if (it.index >= it.items.len) return null;
                const ptr = &it.items[it.index];
                it.index += 1;
                return ptr;
            }
        };

        pub fn keyIterator(self: *const @This()) Iterator {
            return .{ .items = self.items[0..self.len] };
        }

        pub fn clearRetainingCapacity(self: *@This()) void {
            self.len = 0;
        }

        pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            _ = self;
            _ = allocator;
        }
    };
}

const PendingResponses = struct {
    pub const CAPACITY: usize = 64;
    pub const Entry = struct {
        key: i64,
        value: PendingResponse,
    };

    items: [CAPACITY]Entry = undefined,
    len: usize = 0,

    pub inline fn count(self: *const PendingResponses) usize {
        return self.len;
    }

    pub fn getOrPut(self: *PendingResponses, allocator: std.mem.Allocator, stream_id: i64) !struct { found_existing: bool, value_ptr: *PendingResponse } {
        _ = allocator;
        for (self.items[0..self.len]) |*entry| {
            if (entry.key == stream_id) {
                return .{ .found_existing = true, .value_ptr = &entry.value };
            }
        }
        if (self.len >= CAPACITY) return error.StreamStateCapacity;
        const idx = self.len;
        self.items[idx] = .{
            .key = stream_id,
            .value = undefined,
        };
        self.len += 1;
        return .{ .found_existing = false, .value_ptr = &self.items[idx].value };
    }

    pub fn remove(self: *PendingResponses, stream_id: i64) bool {
        for (self.items[0..self.len], 0..) |*entry, i| {
            if (entry.key == stream_id) {
                self.items[i] = self.items[self.len - 1];
                self.len -= 1;
                return true;
            }
        }
        return false;
    }

    pub fn fetchRemove(self: *PendingResponses, stream_id: i64) ?Entry {
        for (self.items[0..self.len], 0..) |*entry, i| {
            if (entry.key == stream_id) {
                const ret = entry.*;
                self.items[i] = self.items[self.len - 1];
                self.len -= 1;
                return ret;
            }
        }
        return null;
    }

    pub const Iterator = struct {
        items: []Entry,
        index: usize = 0,

        pub fn next(it: *Iterator) ?struct { key_ptr: *const i64, value_ptr: *PendingResponse } {
            if (it.index >= it.items.len) return null;
            const item = &it.items[it.index];
            it.index += 1;
            return .{ .key_ptr = &item.key, .value_ptr = &item.value };
        }
    };

    pub fn iterator(self: *PendingResponses) Iterator {
        return .{ .items = self.items[0..self.len] };
    }

    pub const ValueIterator = struct {
        items: []Entry,
        index: usize = 0,

        pub fn next(it: *ValueIterator) ?*PendingResponse {
            if (it.index >= it.items.len) return null;
            const item = &it.items[it.index];
            it.index += 1;
            return &item.value;
        }
    };

    pub fn valueIterator(self: *PendingResponses) ValueIterator {
        return .{ .items = self.items[0..self.len] };
    }

    pub fn clearRetainingCapacity(self: *PendingResponses) void {
        self.len = 0;
    }

    pub fn deinit(self: *PendingResponses, allocator: std.mem.Allocator) void {
        _ = self;
        _ = allocator;
    }
};

const StreamPool = struct {
    items: [128]*Stream = undefined,
    len: usize = 0,

    pub fn popOrNull(self: *StreamPool) ?*Stream {
        if (self.len == 0) return null;
        self.len -= 1;
        return self.items[self.len];
    }

    pub fn append(self: *StreamPool, item: *Stream) bool {
        if (self.len >= self.items.len) return false;
        self.items[self.len] = item;
        self.len += 1;
        return true;
    }

    pub fn slice(self: *const StreamPool) []*Stream {
        return @constCast(self.items[0..self.len]);
    }
};

pub const TxFastGate = extern struct {
    tx_count: usize = 0,
    tx_head: usize = 0,
    tx_tail: usize = 0,
    next_pacing_ts: u64 = 0,
    bytes_sent: u64 = 0,
    bytes_received: u64 = 0,
    state: ConnectionState = .initial,
    in_tx_pending: bool = false,
    address_validated: bool = false,
    _pad: [13]u8 = [_]u8{0} ** 13,
};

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

    fn acquireStream(self: *NativeConnection, stream_id: i64) !*Stream {
        if (self.stream_pool.popOrNull()) |pooled| {
            pooled.resetForReuse(stream_id);
            return pooled;
        }
        return try Stream.init(self.allocator, stream_id);
    }

    fn releaseStream(self: *NativeConnection, stream: *Stream) void {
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

    fn takeApplicationLimitedSignal(self: *NativeConnection, pkt: *const PendingTxPacket, flight: usize) bool {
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
        if (self.gate.tx_count == 0) return;
        const pkt = &self.pending_tx[self.gate.tx_head];
        const history = switch (pkt.space) {
            .initial => &self.initial_space.sent_numbers,
            .handshake => &self.handshake_space.sent_numbers,
            .app => &self.app_space.sent_numbers,
        };
        history.record(pkt.pn) catch unreachable; // unreachable-proof: pn is reserved before record; duplicates are impossible
        if (pkt.retransmit_reservation) |reservation| {
            self.retransmit_ledger.commit(reservation) catch |err| switch (err) {
                error.AlreadyAcknowledged => {},
                else => unreachable,
            };
        }
        if (pkt.tracked) {
            const tracker = switch (pkt.space) {
                .initial => &self.initial_sent,
                .handshake => &self.handshake_sent,
                .app => &self.app_sent,
            };
            const flight = self.initial_sent.bytes_in_flight + self.handshake_sent.bytes_in_flight + self.app_sent.bytes_in_flight;
            const app_limited = self.takeApplicationLimitedSignal(pkt, flight);
            tracker.onPacketSent(.{
                .delivery = if (pkt.ack_eliciting) self.congestion_ctrl.delivery.sent(now_ts, flight, pkt.len, app_limited) else null,
                .pto_probe = pkt.pto_probe,
                .packet_number = pkt.pn,
                .time_sent_ns = now_ts,
                .bytes_sent = pkt.len,
                .ack_eliciting = pkt.ack_eliciting,
                .in_flight = pkt.ack_eliciting,
            }) catch unreachable; // unreachable-proof: pending TX capacity is reserved before send
            if (pkt.ack_eliciting and self.pto_deadline == null and self.gate.state != .closing and self.gate.state != .draining and self.gate.state != .closed) {
                self.pto_deadline = now_ts +| self.rtt.computePto(self.pto_count, self.ptoIncludesMaxAckDelay());
            }
        }
        self.gate.bytes_sent += pkt.len;
        self.gate.tx_head = (self.gate.tx_head + 1) % MAX_PENDING_TX;
        self.gate.tx_count -= 1;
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
    fn rollbackPendingTxSlot(self: *NativeConnection) void {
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
    fn ackDelayEncoded(self: *const NativeConnection, space: *const PnSpace) u64 {
        if (space.largest_rx_ts == 0 or self.last_activity_ts <= space.largest_rx_ts) return 0;
        const elapsed_us = (self.last_activity_ts - space.largest_rx_ts) / std.time.ns_per_us;
        const capped = @min(elapsed_us, self.config.max_ack_delay_ms *% std.time.ns_per_ms / std.time.ns_per_us);
        const exp: u6 = @intCast(@min(self.config.ack_delay_exponent, 63));
        return capped >> exp;
    }

    /// P0-opt: 生成某空间的 ACK 帧（含真实 ack_delay）。常规接收路径用 rx_pns 的
    /// 完整区间（含 gap）；若仅直接设置了 largest_rx_pn（少数单测）则退化为
    /// 「单区间确认 largest」。调用方均已确认 largest_rx_pn != null。
    fn appendAckFrame(self: *const NativeConnection, space: *const PnSpace, out: []u8) !usize {
        const delay = self.ackDelayEncoded(space);
        if (space.rx_pns.len != 0) return space.rx_pns.writeAck(out, delay);
        return FrameWriter.writeAck(out, space.largest_rx_pn.?, delay, 0);
    }

    fn protectApp(self: *NativeConnection, pn: u64, payload: []const u8, out: []u8) !usize {
        if (self.app_key_update) |*ku| return ku.protect(self.dcid, pn, 2, payload, out);
        return crypto.protectShortPacket(self.crypto_prov, &self.app_space.crypto_keys, self.dcid, pn, 2, payload, out);
    }

    fn queueHandshakeAck(self: *NativeConnection) !void {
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

    fn queueAppAck(self: *NativeConnection) !void {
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

    fn countQueued(self: *const NativeConnection, space: TxSpace) usize {
        var count: usize = 0;
        for (0..self.gate.tx_count) |i| {
            const pkt = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
            if (pkt.tracked and pkt.space == space) count += 1;
        }
        return count;
    }

    fn reserveSpace(self: *NativeConnection, space: TxSpace) !*PendingTxPacket {
        return self.reserveSpaceFor(space, false);
    }

    fn reserveSpaceFor(self: *NativeConnection, space: TxSpace, probe: bool) !*PendingTxPacket {
        if (!self.trackerHasCapacityFor(space, 1, probe) or (!probe and self.gate.tx_count >= MAX_PENDING_TX - 1)) return error.WouldBlock;
        const slot = try self.reservePendingTxSlot();
        slot.space = space;
        return slot;
    }

    fn trackerHasCapacity(self: *const NativeConnection, space: TxSpace, needed: usize) bool {
        return self.trackerHasCapacityFor(space, needed, false);
    }

    fn trackerHasCapacityFor(self: *const NativeConnection, space: TxSpace, needed: usize, probe: bool) bool {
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
    fn ptoIncludesMaxAckDelay(self: *const NativeConnection) bool {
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

    fn processLoss(self: *NativeConnection, space: retransmit.Space, result: recovery.SentPacketTracker.AckProcessResult, now_ts: u64) void {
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
        if (self.old_key_deadline) |deadline| {
            if (now_ts >= deadline) {
                if (self.app_key_update) |*ku| ku.retireOld();
                self.old_key_deadline = null;
            }
        }
        if (self.gate.state == .closing or self.gate.state == .draining or self.gate.state == .closed) return;
        if (self.lossDeadline()) |deadline| {
            if (deadline > now_ts) return;
            self.processLoss(.initial, self.initial_sent.detectLost(now_ts, self.rtt.smoothed_rtt, self.rtt.latest_rtt), now_ts);
            self.processLoss(.handshake, self.handshake_sent.detectLost(now_ts, self.rtt.smoothed_rtt, self.rtt.latest_rtt), now_ts);
            self.processLoss(.application, self.app_sent.detectLost(now_ts, self.rtt.smoothed_rtt, self.rtt.latest_rtt), now_ts);
            self.flushRetransmissions();
            if (self.initial_sent.bytes_in_flight == 0 and self.handshake_sent.bytes_in_flight == 0 and self.app_sent.bytes_in_flight == 0) self.pto_deadline = null;
            return;
        }
        self.pto_count +|= 1;
        const pto_dur = self.rtt.computePto(self.pto_count, self.ptoIncludesMaxAckDelay());
        self.pto_deadline = now_ts +| pto_dur;

        for ([_]TxSpace{ .initial, .handshake, .app }) |space| {
            const tracker = switch (space) {
                .initial => &self.initial_sent,
                .handshake => &self.handshake_sent,
                .app => &self.app_sent,
            };
            if (tracker.retireProbe()) |pn| self.retransmit_ledger.retireProbe(switch (space) {
                .initial => .initial,
                .handshake => .handshake,
                .app => .application,
            }, pn);
        }
        if (self.queueCrypto(.initial, true) catch {
            self.close(0x01, "CRYPTO retransmission failure");
            return;
        }) return;
        if (self.queueCrypto(.handshake, true) catch {
            self.close(0x01, "CRYPTO retransmission failure");
            return;
        }) return;
        if (self.queueStream(true) catch {
            self.close(0x01, "STREAM retransmission failure");
            return;
        }) return;

        // 若处于 established 状态且已就绪 1-RTT，按 RFC 9002 §6.2.4 发送 PING 探针驱动 ACK 与丢包检测
        if (self.gate.state == .established and self.appKeysReady()) {
            var ping_payload: [8]u8 = undefined;
            const ping_len = FrameWriter.writePing(&ping_payload) catch 0;
            if (ping_len > 0) {
                const slot = self.reserveSpaceFor(.app, true) catch return;
                const tx_pn = self.app_space.next_tx_pn;
                self.app_space.next_tx_pn += 1;
                slot.len = self.protectApp(tx_pn, ping_payload[0..ping_len], &slot.data) catch 0;
                if (slot.len > 0) {
                    slot.pn = tx_pn;
                    slot.tracked = true;
                    slot.pto_probe = true;
                    slot.space = .app;
                }
            }
        }
    }

    /// P0-opt: 把对端 ACK 的 ack_delay 编码值解码为 ns：raw µs×2^exponent，
    /// 封顶在对端宣告的 max_ack_delay（先除后乘避免移位溢出）。
    fn peerAckDelayNs(self: *const NativeConnection, raw: u64) u64 {
        const exp: u6 = @intCast(@min(self.peer_ack_delay_exponent, 63));
        const cap_us = self.peer_max_ack_delay_ns / std.time.ns_per_us;
        const scale: u64 = @as(u64, 1) << exp;
        const us = if (raw > cap_us / scale) cap_us else raw * scale;
        return us *% std.time.ns_per_us;
    }

    fn onAck(self: *NativeConnection, space: *PnSpace, tracker: *recovery.SentPacketTracker, ack: Frame.AckFrame) !void {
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

    fn onNewConnectionId(self: *NativeConnection, new_cid: Frame.NewConnectionIdFrame) !void {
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
    fn streamSentLimitBidi(self: *const NativeConnection) u64 {
        return if (self.max_streams_sent_bidi != 0) self.max_streams_sent_bidi else transport_params.nativeStreamLimits(self.config).bidi;
    }

    fn streamSentLimitUni(self: *const NativeConnection) u64 {
        return if (self.max_streams_sent_uni != 0) self.max_streams_sent_uni else transport_params.nativeStreamLimits(self.config).uni;
    }

    fn validatePeerSendStream(self: *const NativeConnection, id: i64) !void {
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

    fn validatePeerStreamCredit(self: *const NativeConnection, id: i64) !void {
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

    fn validateReclaimedStream(self: *const NativeConnection, id: i64, offset: u64, len: usize, fin: bool) !bool {
        const final_size = self.reclaimed_streams.get(id) orelse return false;
        const end = std.math.add(u64, offset, @intCast(len)) catch return error.FinalSizeViolation;
        if (end > final_size or (fin and end != final_size)) return error.FinalSizeViolation;
        return true;
    }

    fn onResetStream(self: *NativeConnection, reset: Frame.ResetStreamFrame) !void {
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

    fn onPeerClose(self: *NativeConnection) void {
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

    fn queueResponse(self: *NativeConnection, stream_id: i64, bytes: []const u8) !void {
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
    fn queueResponseOwned(self: *NativeConnection, stream_id: i64, owned: []u8) !void {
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
    fn queueResponseStatic(self: *NativeConnection, stream_id: i64, bytes: []const u8) !void {
        if (bytes.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) return error.ResponseTooLarge;
        const gop = try self.pending_responses.getOrPut(self.allocator, stream_id);
        if (gop.found_existing) return error.ResponseAlreadyQueued;
        gop.value_ptr.* = .{ .bytes = bytes, .cursor = 0, .owned = false };
        self.pending_response_bytes += bytes.len;
    }

    fn flushResponses(self: *NativeConnection) void {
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

    fn tryQueueClose(self: *NativeConnection) void {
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

    fn closeWithKind(self: *NativeConnection, is_app: bool, error_code: u64, reason: []const u8) void {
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
    fn sweepReclaimableStreams(self: *NativeConnection) void {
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

    fn handleInitialPacket(self: *NativeConnection, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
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

    fn processClientHelloAndReply(self: *NativeConnection, ch: []const u8) !void {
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

    fn flushRetransmissions(self: *NativeConnection) void {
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

    fn queueMessageResets(self: *NativeConnection) !void {
        while (self.pending_message_resets.count() != 0) {
            var keys = self.pending_message_resets.keyIterator();
            const stream_id = (keys.next() orelse break).*;
            if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
            const final_size = self.stream_tx_offsets.get(stream_id) orelse 0;
            _ = try self.retransmit_ledger.add(.{ .reset_stream = .{ .id = @intCast(stream_id), .code = 0x10e, .final_size = final_size } }, .application, 0, &.{});
            _ = self.pending_message_resets.remove(stream_id);
        }
    }

    fn queueConnectionCredit(self: *NativeConnection) !void {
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
    fn queueStreamLimits(self: *NativeConnection) !void {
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

    fn queueStreamCredits(self: *NativeConnection) !void {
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
    fn processPeerUniStream(self: *NativeConnection, id: i64, stream: *Stream) !void {
        var kind = self.peer_uni_types.get(id);
        if (kind == null) {
            const ty = http3_server.decodeVarInt(stream.getRxData()) catch return;
            const slot: ?*?i64 = switch (ty.val) {
                http3_server.StreamType.CONTROL => &self.peer_control_stream_id,
                http3_server.StreamType.QPACK_ENCODER => &self.peer_qpack_encoder_id,
                http3_server.StreamType.QPACK_DECODER => &self.peer_qpack_decoder_id,
                else => null,
            };
            if (slot) |critical| {
                if (critical.* != null and critical.*.? != id) {
                    self.closeWithKind(true, 0x103, "duplicate critical stream");
                    return;
                }
                critical.* = id;
            }
            try self.peer_uni_types.put(self.allocator, id, ty.val);
            kind = ty.val;
            // The SETTINGS parser expects the control stream type prefix.
            if (ty.val != http3_server.StreamType.CONTROL) try self.consumeStreamData(id, ty.len);
        }
        const critical = kind.? == http3_server.StreamType.CONTROL or kind.? == http3_server.StreamType.QPACK_ENCODER or kind.? == http3_server.StreamType.QPACK_DECODER;
        if (critical and stream.fin_received) {
            self.closeWithKind(true, 0x104, "critical stream closed");
            return;
        }
        if (kind.? == http3_server.StreamType.QPACK_ENCODER) {
            const bytes = stream.getRxData();
            // At capacity zero the only valid instruction is Set Capacity=0,
            // encoded as the single byte 0x20. Every other instruction either
            // exceeds our advertised capacity or references/inserts an entry.
            for (bytes) |byte| {
                if (byte != 0x20) {
                    self.closeWithKind(true, 0x201, "invalid QPACK encoder instruction");
                    return;
                }
            }
            try self.consumeStreamData(id, bytes.len);
            return;
        }
        if (kind.? == http3_server.StreamType.QPACK_DECODER) {
            while (true) {
                const bytes = stream.getRxData();
                if (bytes.len == 0) return;
                // Section Acknowledgment and Insert Count Increment are invalid:
                // this encoder never sends dynamic references or inserts.
                if (bytes[0] & 0xc0 != 0x40) {
                    self.closeWithKind(true, 0x202, "invalid QPACK decoder instruction");
                    return;
                }
                // Stream Cancellation is legal even without dynamic references.
                // Bound its prefixed integer to QUIC's 62-bit stream ID range.
                var length: usize = 1;
                if (bytes[0] & 0x3f == 0x3f) {
                    var value: u128 = 63;
                    var shift: u7 = 0;
                    while (true) {
                        if (length >= bytes.len) return;
                        if (length > 9) {
                            self.closeWithKind(true, 0x202, "QPACK integer too long");
                            return;
                        }
                        const byte = bytes[length];
                        value += @as(u128, byte & 0x7f) << shift;
                        length += 1;
                        if (value > (1 << 62) - 1) {
                            self.closeWithKind(true, 0x202, "QPACK stream ID too large");
                            return;
                        }
                        if (byte & 0x80 == 0) break;
                        shift += 7;
                    }
                }
                try self.consumeStreamData(id, length);
            }
        }
        if (kind.? != http3_server.StreamType.CONTROL) {
            try self.consumeStreamData(id, stream.getRxData().len);
            return;
        }
        if (!self.peer_settings.parsed) {
            const bytes = stream.getRxData();
            const ty = http3_server.decodeVarInt(bytes) catch return;
            const frame_type = http3_server.decodeVarInt(bytes[ty.len..]) catch return;
            if (frame_type.val != http3_server.FrameType.SETTINGS) {
                self.closeWithKind(true, 0x10a, "missing settings");
                return;
            }
            const frame_len = http3_server.decodeVarInt(bytes[ty.len + frame_type.len ..]) catch return;
            // Bound the incomplete SETTINGS frame before buffering its payload.
            if (frame_len.val > 4096) {
                self.closeWithKind(true, 0x107, "settings too large");
                return;
            }
            switch (http3_server.parsePeerControlStream(bytes, &self.peer_settings)) {
                .incomplete => return,
                .parsed => {},
                .malformed, .missing_settings, .settings_error, .excessive_load => |err| {
                    const code: u64 = switch (err) {
                        .malformed => 0x106,
                        .missing_settings => 0x10a,
                        .settings_error => 0x109,
                        .excessive_load => 0x107,
                        else => unreachable,
                    };
                    self.closeWithKind(true, code, "invalid control settings");
                    return;
                },
            }
            try self.consumeStreamData(id, ty.len + frame_type.len + frame_len.len + @as(usize, @intCast(frame_len.val)));
        }
        while (true) {
            const bytes = stream.getRxData();
            if (self.peer_control_skip != 0) {
                const n: usize = @intCast(@min(self.peer_control_skip, bytes.len));
                if (n == 0) return;
                self.peer_control_skip -= n;
                try self.consumeStreamData(id, n);
                continue;
            }
            const frame_type = http3_server.decodeVarInt(bytes) catch return;
            if (frame_type.val == http3_server.FrameType.SETTINGS or frame_type.val == http3_server.FrameType.DATA or frame_type.val == http3_server.FrameType.HEADERS) {
                self.closeWithKind(true, 0x105, "unexpected control frame");
                return;
            }
            const frame_len = http3_server.decodeVarInt(bytes[frame_type.len..]) catch return;
            self.peer_control_skip = frame_len.val;
            try self.consumeStreamData(id, frame_type.len + frame_len.len);
        }
    }

    fn consumeStreamData(self: *NativeConnection, stream_id: i64, count: usize) !void {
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

    fn queueStream(self: *NativeConnection, probe: bool) !bool {
        if (!probe and self.retransmit_ledger.ready_entry_counts[@intFromEnum(retransmit.Space.application)] == 0) return false;
        if (self.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.application)] == 0) return false;
        if (self.gate.state != .established or !self.appKeysReady() or self.gate.tx_count == MAX_PENDING_TX or !self.trackerHasCapacityFor(.app, 1, probe) or (!probe and (self.gate.tx_count >= MAX_PENDING_TX - 1 or (self.retransmit_ledger.copies.len > 3 and self.retransmit_ledger.free_copies <= 3)))) return false;
        if (probe and self.retransmit_ledger.free_copies == 0) return false;
        const range = self.retransmit_ledger.select(.application, probe) orelse return false;
        try self.queueStreamRange(range.id, probe);
        return true;
    }

    fn queueStreamRange(self: *NativeConnection, id: retransmit.RangeId, probe: bool) !void {
        const pn = self.app_space.next_tx_pn;
        const reservation = try self.retransmit_ledger.reserve(id, .application, pn, probe);
        errdefer self.retransmit_ledger.cancel(reservation) catch {
            swallowed.note(.retransmit_cancel);
        };
        const snapshot = try self.retransmit_ledger.getBorrowedPayload(reservation);
        var payload: [1400]u8 = undefined;
        var pos: usize = 0;
        const include_ack = self.app_space.ack_needed and self.app_space.largest_rx_pn != null;
        if (include_ack) pos += try self.appendAckFrame(&self.app_space, payload[pos..]);
        pos += switch (snapshot.kind) {
            .stream => |stream| try FrameWriter.writeStream(payload[pos..], @intCast(stream.id), snapshot.offset, snapshot.payload, stream.fin),
            .max_data => |credit| try FrameWriter.writeMaxData(payload[pos..], credit.maximum),
            .max_stream_data => |credit| try FrameWriter.writeMaxStreamData(payload[pos..], @intCast(credit.id), credit.maximum),
            .max_streams => |credit| try FrameWriter.writeMaxStreams(payload[pos..], credit.is_bidi, credit.maximum),
            .retire_connection_id => |sequence| try FrameWriter.writeRetireConnectionId(payload[pos..], sequence),
            .reset_stream => |reset| try FrameWriter.writeResetStream(payload[pos..], reset.id, reset.code, reset.final_size),
            .handshake_done => try FrameWriter.writeHandshakeDone(payload[pos..]),
            else => return error.InvalidRangeKind,
        };
        // P1-opt: 直接加密到出站槽位，省去 1500 字节 wire 暂存与二次 memcpy。
        // 账本预留已建立，加密失败必须一并回滚，交由调用方 flushRetransmissions 关连接。
        const slot = try self.reserveSpaceFor(.app, probe);
        const wire_len = self.protectApp(pn, payload[0..pos], slot.data[0..]) catch |err| {
            self.retransmit_ledger.cancel(reservation) catch unreachable; // unreachable-proof: reservation was created by add() above
            rollbackPendingTxSlot(self);
            return err;
        };
        slot.len = wire_len;
        slot.pn = pn;
        slot.tracked = true;
        slot.pto_probe = probe;
        slot.response_fin = switch (snapshot.kind) {
            .stream => |stream| stream.fin and (stream.id & 3) == 0,
            else => false,
        };
        slot.retransmit_reservation = reservation;
        self.app_space.next_tx_pn += 1;
        if (include_ack) {
            self.app_space.ack_needed = false;
            self.app_space.ack_eliciting_rx_count = 0;
        }
    }

    fn flushCrypto(self: *NativeConnection) void {
        for ([_]retransmit.Space{ .initial, .handshake }) |space| {
            while (self.queueCrypto(space, false) catch {
                self.close(0x01, "CRYPTO retransmission failure");
                return;
            }) {}
        }
    }

    fn queueCrypto(self: *NativeConnection, space: retransmit.Space, probe: bool) !bool {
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

    fn handleHandshakePacket(self: *NativeConnection, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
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

    fn sendStreamDataWithStatic(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool, is_static: bool) !void {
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

    fn handleShortPacket(self: *NativeConnection, raw_pkt: []const u8) !usize {
        if (self.app_key_update == null and self.app_space.crypto_keys.rx_aead == null) return error.KeyNotAvailable;
        const old_phase = if (self.app_key_update) |*ku| ku.rx_phase else false;

        const unprotect_res = if (self.app_key_update) |*ku|
            try ku.unprotect(raw_pkt, self.app_space.largest_rx_pn orelse 0, self.scid.len, &self.plaintext_scratch)
        else
            try crypto.unprotectPacket(self.crypto_prov, &self.app_space.crypto_keys, raw_pkt, self.app_space.largest_rx_pn orelse 0, self.scid.len, &self.plaintext_scratch);
        self.last_activity_ts = self.rx_datagram_ts;
        if (self.app_key_update) |*ku| {
            if (ku.rx_phase != old_phase) self.old_key_deadline = self.last_activity_ts +| (3 *| self.rtt.computePto(0, true));
        }

        const pn = unprotect_res.packet_number;
        const prev_largest = self.app_space.largest_rx_pn;
        const is_reordering = if (prev_largest) |lpn| pn < lpn or pn > lpn + 1 else false;
        if (self.app_space.largest_rx_pn == null or pn > self.app_space.largest_rx_pn.?) {
            self.app_space.largest_rx_pn = pn;
            self.app_space.largest_rx_ts = self.last_activity_ts;
        }
        self.app_space.rx_pns.insert(pn);
        var iter = FrameIterator.init(unprotect_res.payload);
        var packet_ack_counted = false;
        while (try iter.next()) |f| {
            var is_ack_eliciting = false;
            var immediate_ack = false;
            switch (f) {
                .ack, .padding, .connection_close => {},
                .ping => {
                    is_ack_eliciting = true;
                    immediate_ack = true;
                },
                .handshake_done => {
                    is_ack_eliciting = true;
                    immediate_ack = true;
                    if (!self.is_server and !self.handshake_confirmed) {
                        self.handshake_confirmed = true;
                        if (self.client_callbacks) |cb| {
                            if (cb.on_handshake_done) |cb_fn| cb_fn(cb.ctx, self);
                        }
                    }
                },
                .stream => |sf| {
                    is_ack_eliciting = true;
                    if (sf.fin) immediate_ack = true;
                },
                else => is_ack_eliciting = true,
            }
            if (is_ack_eliciting) {
                if (!packet_ack_counted) {
                    packet_ack_counted = true;
                    self.app_space.ack_eliciting_rx_count +|= 1;
                }
                // ACK Decimation (RFC 9002 §2.1): 乱序/空洞/PING/FIN 立即确认；稳态连续报文每 2 包回复一次
                if (is_reordering or immediate_ack or self.app_space.ack_eliciting_rx_count >= 2) {
                    self.app_space.ack_needed = true;
                }
            }
            switch (f) {
                .ack => |af| {
                    try self.onAck(&self.app_space, &self.app_sent, af);
                },
                .max_data => |limit| self.max_data_remote = @max(self.max_data_remote, limit),
                .max_stream_data => |credit| {
                    try self.validatePeerStreamCredit(credit.stream_id);
                    if (self.stream_tx_finished.contains(credit.stream_id) or self.reclaimed_streams.get(credit.stream_id) != null) continue;
                    const old = self.stream_tx_limits.get(credit.stream_id) orelse switch (stream_mod.StreamType.fromId(credit.stream_id)) {
                        .client_bidi => self.max_stream_data_remote_bidi_local,
                        .server_bidi => self.max_stream_data_remote_bidi_remote,
                        .server_uni => self.max_stream_data_remote_uni,
                        .client_uni => 0,
                    };
                    if (credit.max_data > old) {
                        if (!self.stream_tx_limits.contains(credit.stream_id) and self.stream_tx_limits.count() >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
                        try self.stream_tx_limits.put(self.allocator, credit.stream_id, credit.max_data);
                    }
                },
                .max_streams => |credit| {
                    if (credit.is_bidi) self.max_streams_remote_bidi = @max(self.max_streams_remote_bidi, credit.max_streams) else self.max_streams_remote_uni = @max(self.max_streams_remote_uni, credit.max_streams);
                },
                .new_connection_id => |cid| try self.onNewConnectionId(cid),
                .retire_connection_id => return error.ConnectionIdRetirementUnsupported,
                .stream => |sf| {
                    try self.validatePeerSendStream(sf.stream_id);
                    var st = self.streams.get(sf.stream_id);
                    if (st == null) {
                        if (try self.validateReclaimedStream(sf.stream_id, sf.offset, sf.data.len, sf.fin)) continue;
                        if (self.streams.count() + self.reclaimed_streams.range_count >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
                        const new_stream = try self.acquireStream(sf.stream_id);
                        errdefer self.releaseStream(new_stream);
                        try new_stream.configureRxFlowControl(transport_params.native_initial_max_stream_data, transport_params.native_initial_max_stream_data);
                        try self.streams.put(self.allocator, sf.stream_id, new_stream);
                        st = new_stream;
                    }
                    const delta = try st.?.previewRxFlowControlDelta(sf.offset, sf.data.len, sf.fin);
                    if (delta > self.max_data_local -| self.data_received) return error.FlowControlViolation;
                    if (st.?.reset_received) continue;
                    _ = try st.?.ingestRxDataAtOffset(sf.offset, sf.data, sf.fin);
                    self.data_received += delta;

                    // 流类型分派 (RFC 9000 §2.1 & RFC 9114 §6.2)
                    if (!self.is_server) {
                        const rx_all = st.?.getRxData();
                        const prev_delivered = self.stream_rx_delivered.get(sf.stream_id) orelse 0;
                        const new_bytes = if (rx_all.len > prev_delivered) rx_all[prev_delivered..] else &.{};
                        if (new_bytes.len > 0 or sf.fin) {
                            if (new_bytes.len > 0) {
                                try self.stream_rx_delivered.put(self.allocator, sf.stream_id, rx_all.len);
                            }
                            if (self.client_callbacks) |cb| {
                                if (cb.on_stream_data) |cb_fn| try cb_fn(cb.ctx, self, sf.stream_id, new_bytes, sf.fin);
                            }
                        }
                        continue;
                    }
                    const is_uni = (sf.stream_id & 0x02) != 0;
                    if (is_uni) {
                        try self.processPeerUniStream(sf.stream_id, st.?);
                        if (self.gate.state == .closing) return unprotect_res.consumed_bytes;
                    } else {
                        if (self.raw_stream_sink) |sink| {
                            const rx_all = st.?.getRxData();
                            const prev_delivered = self.stream_rx_delivered.get(sf.stream_id) orelse 0;
                            const new_bytes = if (rx_all.len > prev_delivered) rx_all[prev_delivered..] else &.{};
                            if (new_bytes.len > 0 or sf.fin) {
                                if (new_bytes.len > 0) {
                                    try self.stream_rx_delivered.put(self.allocator, sf.stream_id, rx_all.len);
                                }
                                try sink.on_bidi_data(sink.ctx, self, sf.stream_id, new_bytes, sf.fin);
                            }
                            if (sf.fin) {
                                _ = self.stream_rx_delivered.remove(sf.stream_id);
                                try self.consumeStreamData(sf.stream_id, rx_all.len);
                            }
                            continue;
                        }
                        // 客户端发起的双向业务请求流 (stream_id = 0, 4, 8...)
                        if (!st.?.response_sent and (st.?.fin_received or st.?.getRxData().len > 0)) {
                            var fba = std.heap.FixedBufferAllocator.init(&self.h3_scratch);
                            const scratch_allocator = fba.allocator();
                            var h3_h = h3_adapter.NativeH3Handler.init(scratch_allocator);
                            var is_scratch = true;
                            var dispatched = false;
                            var req_res = h3_h.tryProcessRequest(st.?);
                            if (req_res) |_| {} else |err| {
                                if (err == error.OutOfMemory) {
                                    is_scratch = false;
                                    var fallback_h = h3_adapter.NativeH3Handler.init(self.allocator);
                                    req_res = fallback_h.tryProcessRequest(st.?);
                                }
                            }
                            if (req_res) |req_val| {
                                if (req_val) |r| {
                                    var req = r;
                                    const req_allocator = if (is_scratch) scratch_allocator else self.allocator;
                                    defer req.deinit(req_allocator);

                                    var resp_status: u16 = 200;
                                    var resp_body: []const u8 = "Hello Native QUIC HTTP/3!";
                                    var default_headers = [_]http3_server.Header{
                                        .{ .name = ":status", .value = "200" },
                                        .{ .name = "server", .value = "zlquic-native" },
                                        .{ .name = "content-type", .value = "text/plain" },
                                    };
                                    var resp_headers: []const http3_server.Header = &default_headers;

                                    if (self.http3_dispatcher) |disp| {
                                        var resp = http3_server.Response{};
                                        if (disp.dispatch_fn(disp.ctx, &req, &resp, self.allocator)) {
                                            resp_status = resp.status;
                                            resp_body = resp.body;
                                            if (resp.headers.len > 0) resp_headers = resp.headers;
                                        } else |_| {
                                            resp_status = 500;
                                            resp_body = "Internal Server Error";
                                        }
                                    }

                                    // P0-opt: 端口感知预编码响应模板快路径（零分配、零压缩、零拷贝）
                                    const matched_template: ?[]const u8 = if (self.h3_tpl) |tpl|
                                        tpl.get(resp_status, resp_headers, resp_body)
                                    else
                                        http3_server.getResponseTemplate(resp_status, resp_headers, resp_body);

                                    if (matched_template) |tmpl| {
                                        try self.queueResponseStatic(sf.stream_id, tmpl);
                                        st.?.response_sent = true;
                                        dispatched = true;
                                    } else {
                                        var resp_arr = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                                        defer resp_arr.deinit(self.allocator);
                                        const h3_res = http3_server.Response{
                                            .status = resp_status,
                                            .headers = resp_headers,
                                            .body = resp_body,
                                        };
                                        try http3_server.encodeResponse(h3_res, &resp_arr, self.allocator);
                                        // P1-opt: 直接把编码缓冲的所有权移交入队，省去一次 dupe。
                                        const owned = try resp_arr.toOwnedSlice(self.allocator);
                                        try self.queueResponseOwned(sf.stream_id, owned);
                                        st.?.response_sent = true;
                                        dispatched = true;
                                    }
                                }
                            } else |err| {
                                switch (err) {
                                    error.IncompleteFrame => self.closeWithKind(true, 0x106, "incomplete HTTP/3 frame"),
                                    error.FrameUnexpected, error.BodyBeforeHeaders, error.TooManyHeadersFrames => self.closeWithKind(true, 0x105, "unexpected HTTP/3 frame"),
                                    error.QpackDecompressionFailed => self.closeWithKind(true, 0x200, "QPACK decompression failed"),
                                    error.MissingPseudoHeaderMethod, error.MissingPseudoHeaderPath, error.MissingPseudoHeaderScheme, error.InvalidContentLength, error.ContentLengthMismatch, error.InvalidMessage => {
                                        try self.pending_message_resets.put(self.allocator, sf.stream_id, {});
                                        errdefer _ = self.pending_message_resets.remove(sf.stream_id);
                                        if (!self.stream_tx_finished.contains(sf.stream_id) and self.stream_tx_finished.count() >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
                                        try self.stream_tx_finished.put(self.allocator, sf.stream_id, {});
                                        st.?.response_sent = true;
                                        try self.consumeStreamData(sf.stream_id, st.?.getRxData().len);
                                        continue;
                                    },
                                    else => return err,
                                }
                                return unprotect_res.consumed_bytes;
                            }
                            // The parsed request and the encoded response may
                            // borrow the receive buffer. Consume only after
                            // their scopes and defers have completed.
                            if (dispatched) {
                                try self.consumeStreamData(sf.stream_id, st.?.getRxData().len);
                            }
                        }
                    }
                },
                .reset_stream => |reset| {
                    if ((self.peer_control_stream_id != null and self.peer_control_stream_id.? == reset.stream_id) or
                        (self.peer_qpack_encoder_id != null and self.peer_qpack_encoder_id.? == reset.stream_id) or
                        (self.peer_qpack_decoder_id != null and self.peer_qpack_decoder_id.? == reset.stream_id))
                    {
                        self.closeWithKind(true, 0x104, "control stream reset");
                        return unprotect_res.consumed_bytes;
                    }
                    if (self.raw_stream_sink) |sink| {
                        if (sink.on_reset) |cb| cb(sink.ctx, self, reset.stream_id, reset.app_error_code);
                    }
                    try self.onResetStream(reset);
                },
                .connection_close => {
                    self.onPeerClose();
                    return unprotect_res.consumed_bytes;
                },
                else => {},
            }
        }
        return unprotect_res.consumed_bytes;
    }
};

test "connection: handshake ACK is sent in handshake packet number space" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const original = ConnectionId.init("original");
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), original, .{ .ip = 0x7f000001, .port = 443 }, prov, null, null, 1, .cubic);
    defer conn.deinit();
    var secrets = try crypto.deriveInitialKeys(prov, original);
    defer secrets.secureClear();
    conn.handshake_space.crypto_keys = try LevelCrypto.initServerInitial(prov, &secrets);
    var client_keys = try LevelCrypto.initClientInitial(prov, &secrets);
    defer client_keys.deinit(prov);
    conn.handshake_space.largest_rx_pn = 17;
    conn.handshake_space.ack_needed = true;
    try conn.queueHandshakeAck();
    const queued = conn.peekPendingTx().?;
    try testing.expectEqual(TxSpace.handshake, queued.space);
    try testing.expect(!queued.tracked);
    var wire: [1500]u8 = undefined;
    @memcpy(wire[0..queued.len], queued.data[0..queued.len]);
    const header = try Header.parseRaw(wire[0..queued.len], conn.scid.len);
    try testing.expectEqual(packet.PacketType.handshake, header.long_header.packet_type);
    var plain: [1500]u8 = undefined;
    const decoded = try crypto.unprotectPacket(prov, &client_keys, wire[0..queued.len], 0, conn.scid.len, &plain);
    var iter = FrameIterator.init(decoded.payload);
    try testing.expectEqual(@as(u64, 17), (try iter.next()).?.ack.largest_acknowledged);
    try testing.expect((try iter.next()) == null);
    try testing.expect(!conn.handshake_space.ack_needed);
}

test "connection: peer connection IDs are bounded and duplicate frames are idempotent" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("original"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    conn.first_client_scid = ConnectionId.init("client01");
    const item = Frame.NewConnectionIdFrame{ .sequence = 1, .retire_prior_to = 0, .connection_id = "client02", .reset_token = [_]u8{1} ** 16 };
    try conn.onNewConnectionId(item);
    try conn.onNewConnectionId(item);
    try testing.expectEqual(@as(usize, 1), conn.peer_cids.items.len);
    var conflicting = item;
    conflicting.connection_id = "client03";
    try testing.expectError(error.InvalidPeerConnectionId, conn.onNewConnectionId(conflicting));
    conflicting.sequence = 2;
    conflicting.reset_token = [_]u8{2} ** 16;
    try testing.expectError(error.PeerConnectionIdLimit, conn.onNewConnectionId(conflicting));
    conflicting.retire_prior_to = 1;
    try conn.onNewConnectionId(conflicting);
    try testing.expect(conn.dcid.eql(ConnectionId.init("client02")));
    try testing.expectEqual(@as(u64, 1), conn.peer_retire_prior_to);
    const retirement = conn.retransmit_ledger.select(.application, false).?;
    try testing.expectEqual(@as(u64, 0), retirement.kind.retire_connection_id);
}

test "connection: RESET_STREAM validates final size and accounts connection credit once" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    const reset = Frame.ResetStreamFrame{ .stream_id = 0, .app_error_code = 1, .final_size = 10 };
    try conn.onResetStream(reset);
    try conn.onResetStream(reset);
    try testing.expectEqual(@as(u64, 10), conn.data_received);
    const stream = conn.streams.get(0).?;
    try testing.expect(stream.reset_received);
    try testing.expectError(error.FinalSizeViolation, conn.onResetStream(.{ .stream_id = 0, .app_error_code = 1, .final_size = 9 }));
    try testing.expectError(error.FinalSizeViolation, stream.previewRxFlowControlDelta(10, 1, false));
    try testing.expectEqual(@as(u64, 0), try stream.previewRxFlowControlDelta(0, 10, true));
    conn.max_data_local = 10;
    try testing.expectError(error.FlowControlViolation, conn.onResetStream(.{ .stream_id = 4, .app_error_code = 0, .final_size = 1 }));
    try testing.expect(conn.streams.get(4) == null);
    // Model a full retained stream table without allocating thousands of streams.
    conn.streams.active_count = MAX_RETAINED_STREAMS;
    try conn.onResetStream(reset); // Existing tombstones remain usable at capacity.
    try testing.expectError(error.StreamStateCapacity, conn.onResetStream(.{ .stream_id = 4, .app_error_code = 0, .final_size = 0 }));
    conn.streams.active_count = 1;
    try testing.expectError(error.InvalidStreamState, conn.validatePeerSendStream(3));
    try testing.expectError(error.InvalidStreamState, conn.validatePeerSendStream(1));
    try conn.validatePeerStreamCredit(0);
    try testing.expectError(error.InvalidStreamState, conn.validatePeerStreamCredit(2));
    try testing.expectError(error.InvalidStreamState, conn.validatePeerStreamCredit(3));
    try conn.stream_tx_offsets.put(testing.allocator, 3, 0);
    try conn.validatePeerStreamCredit(3);
    const limit: i64 = @intCast(transport_params.nativeStreamLimits(conn.config).bidi * 4);
    try testing.expectError(error.StreamLimitViolation, conn.validatePeerSendStream(limit));
}

test "connection: retained reset streams preserve final sizes over 30000 streams" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    for (0..30000) |i| {
        try conn.onResetStream(.{ .stream_id = @intCast(i * 4), .app_error_code = 0, .final_size = 0 });
    }
    try testing.expectEqual(@as(usize, 30000), conn.streams.count());
    try conn.onResetStream(.{ .stream_id = 0, .app_error_code = 0, .final_size = 0 });
    try testing.expectError(error.FinalSizeViolation, conn.onResetStream(.{ .stream_id = 0, .app_error_code = 0, .final_size = 1 }));
}

test "connection: peer CID switch rebuilds queued ledger packets and preserves ACK" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    conn.first_client_scid = ConnectionId.init("client01");
    const id = try conn.retransmit_ledger.add(.{ .stream = .{ .id = 0, .fin = false } }, .application, 0, "data");
    const reservation = try conn.retransmit_ledger.reserve(id, .application, 7, false);
    const slot = try conn.reservePendingTxSlot();
    slot.space = .app;
    slot.retransmit_reservation = reservation;
    conn.app_space.largest_rx_pn = 4;
    conn.app_space.ack_needed = false;
    try conn.onNewConnectionId(.{ .sequence = 1, .retire_prior_to = 1, .connection_id = "client02", .reset_token = [_]u8{1} ** 16 });
    try testing.expectEqual(@as(usize, 0), conn.gate.tx_count);
    try testing.expect(conn.app_space.ack_needed);
    try testing.expect(conn.dcid.eql(ConnectionId.init("client02")));
    try testing.expectEqual(id, conn.retransmit_ledger.select(.application, false).?.id);
}

test "connection: peer CID retirement retransmits and rolls back on ledger exhaustion" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    conn.first_client_scid = ConnectionId.init("client01");
    const item = Frame.NewConnectionIdFrame{ .sequence = 1, .retire_prior_to = 1, .connection_id = "client02", .reset_token = [_]u8{1} ** 16 };
    conn.retransmit_ledger.deinit();
    conn.retransmit_ledger = try retransmit.Ledger.init(testing.allocator, 0, 1, 0);
    try testing.expectError(error.RangeLimit, conn.onNewConnectionId(item));
    try testing.expectEqual(@as(u64, 0), conn.peer_retire_prior_to);
    try testing.expectEqual(@as(usize, 0), conn.peer_cids.items.len);
    conn.retransmit_ledger.deinit();
    conn.retransmit_ledger = try retransmit.Ledger.init(testing.allocator, 2, 2, 0);
    try conn.onNewConnectionId(item);
    const range = conn.retransmit_ledger.select(.application, false).?;
    const first = try conn.retransmit_ledger.reserve(range.id, .application, 10, false);
    try conn.retransmit_ledger.commit(first);
    conn.retransmit_ledger.lost(.application, 10);
    const retry = conn.retransmit_ledger.select(.application, false).?;
    try testing.expectEqual(range.id, retry.id);
    var wire: [16]u8 = undefined;
    const len = try FrameWriter.writeRetireConnectionId(&wire, retry.kind.retire_connection_id);
    var iter = FrameIterator.init(wire[0..len]);
    try testing.expectEqual(@as(u64, 0), (try iter.next()).?.retire_connection_id);
    const second = try conn.retransmit_ledger.reserve(retry.id, .application, 11, false);
    try conn.retransmit_ledger.commit(second);
    try conn.retransmit_ledger.ackRanges(.application, &.{.{ .low = 10, .high = 10 }});
    try testing.expect(conn.retransmit_ledger.select(.application, true) == null);
}

// ============================================================================
// 单元测试：首包握手闭环与状态推进
// ============================================================================

test "connection: NativeConnection Client Initial ingestion produces Server Initial response" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const client_dcid = ConnectionId.init(&[_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 });
    const client_scid = ConnectionId.init(&[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd });
    const server_scid = ConnectionId.init(&[_]u8{ 0x99, 0x88, 0x77, 0x66 });
    const addr = RemoteAddr{ .ip = 0x7f000001, .port = 12345 };

    // 创建服务端 NativeConnection
    var conn = try NativeConnection.init(
        testing.allocator,
        server_scid,
        client_dcid,
        addr,
        prov,
        null, // 测试模式
        null, // 无需额外 dispatcher
        1000,
        .cubic,
    );
    defer conn.deinit();

    try testing.expectEqual(ConnectionState.initial, conn.gate.state);

    // 客户端生成包含 CRYPTO 帧的 Client Initial 数据报
    var client_sec = try crypto.deriveInitialKeys(prov, client_dcid);
    defer client_sec.secureClear();
    var client_keys = try LevelCrypto.initClientInitial(prov, &client_sec);
    defer client_keys.deinit(prov);

    var client_payload: [256]u8 = undefined;
    var cpos: usize = 0;
    cpos += try FrameWriter.writeCrypto(client_payload[cpos..], 0, "CLIENT_HELLO_DATA");
    // PADDING 填充
    cpos += try FrameWriter.writePadding(client_payload[cpos..], 120 - cpos);

    var wire_pkt: [1200]u8 = undefined;
    const wire_len = try crypto.protectLongPacket(
        prov,
        &client_keys,
        .initial,
        packet.QUIC_VERSION_V1,
        client_dcid,
        client_scid,
        &.{},
        0, // PN = 0
        2, // 2-byte PN
        client_payload[0..cpos],
        &wire_pkt,
    );

    // 服务端接收数据报
    try conn.ingestDatagram(wire_pkt[0..wire_len], 1001);
    try testing.expectEqual(ConnectionState.initial, conn.gate.state);
    @memset(wire_pkt[wire_len..], 0);
    try conn.ingestDatagram(&wire_pkt, 1002);

    // 验证状态推进至 handshaking
    try testing.expectEqual(ConnectionState.handshaking, conn.gate.state);

    // 验证待发送队列中已生成 Server Initial 响应报文
    const resp_pkt = conn.popPendingTx();
    try testing.expect(resp_pkt != null);
    const server_pkt_bytes = resp_pkt.?.slice();
    try testing.expect(server_pkt_bytes.len > 0);

    // 客户端解密服务端 Initial 报文
    var client_rx_buf: [1500]u8 = undefined;
    var server_pkt_copy: [1500]u8 = undefined;
    @memcpy(server_pkt_copy[0..server_pkt_bytes.len], server_pkt_bytes);

    const client_unprotect = try crypto.unprotectPacket(
        prov,
        &client_keys,
        server_pkt_copy[0..server_pkt_bytes.len],
        0,
        server_scid.len,
        &client_rx_buf,
    );

    try testing.expectEqual(@as(u64, 0), client_unprotect.packet_number);

    // 验证有效载荷中包含确认客户端 PN=0 的 ACK 帧与包含 "SHLO_TEST_OK" 的 CRYPTO 帧
    var resp_iter = FrameIterator.init(client_unprotect.payload);
    const f_ack = (try resp_iter.next()).?;
    switch (f_ack) {
        .ack => |af| {
            try testing.expectEqual(@as(u64, 0), af.largest_acknowledged);
        },
        else => unreachable,
    }

    const f_crypto = (try resp_iter.next()).?;
    switch (f_crypto) {
        .crypto => |cf| {
            try testing.expectEqualSlices(u8, "SHLO_TEST_OK", cf.data);
        },
        else => unreachable,
    }
}

test "connection: NativeConnection Coalesced Packet, Steady-State ACK & PTO Probe & CONNECTION_CLOSE" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const client_dcid = ConnectionId.init(&[_]u8{ 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa });
    const client_scid = ConnectionId.init(&[_]u8{ 0x11, 0x22, 0x33, 0x44 });
    const server_scid = ConnectionId.init(&[_]u8{ 0x55, 0x66, 0x77, 0x88 });

    const conn = try NativeConnection.init(
        testing.allocator,
        server_scid,
        client_dcid,
        .{ .ip = 0x7f000001, .port = 443 },
        prov,
        null,
        null,
        1000,
        .cubic,
    );
    defer conn.deinit();

    // 1. 测试 Coalesced Packet: 构造包含 Initial + PADDING 的单个 1200 字节 UDP 报文
    var sec = try crypto.deriveInitialKeys(prov, client_dcid);
    defer sec.secureClear();
    var client_keys = try LevelCrypto.initClientInitial(prov, &sec);
    defer client_keys.deinit(prov);

    var client_payload: [256]u8 = undefined;
    var cpos: usize = 0;
    cpos += try FrameWriter.writeCrypto(client_payload[cpos..], 0, "CHLO");
    cpos += try FrameWriter.writePing(client_payload[cpos..]);

    var coalesced_dgram: [1200]u8 = undefined;
    const pkt1_len = try crypto.protectLongPacket(
        prov,
        &client_keys,
        .initial,
        packet.QUIC_VERSION_V1,
        client_dcid,
        client_scid,
        &.{},
        0,
        2,
        client_payload[0..cpos],
        coalesced_dgram[0..],
    );

    // 在同个 UDP 数据报紧接着填充 0x00 PADDING
    @memset(coalesced_dgram[pkt1_len..1200], 0x00);

    // 服务端摄入合并报文，验证循环解包不发生截断且正确消费
    try conn.ingestDatagram(coalesced_dgram[0..1200], 1005);
    try testing.expect(conn.gate.bytes_received == 1200);
    try testing.expect(conn.gate.tx_count > 0);

    // 2. 测试稳态 1-RTT ACK 进数据路径更新 RTT 与 PTO
    conn.gate.state = .established;
    const test_key = [_]u8{0x55} ** 16;
    const test_iv = [_]u8{0x66} ** 12;
    const test_hp = [_]u8{0x77} ** 16;

    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &test_iv);

    conn.app_space.crypto_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    conn.app_space.crypto_keys.tx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&conn.app_space.crypto_keys.tx_iv, &test_iv);

    // 模拟服务端发包登记到 sent_tracker
    try conn.app_space.sent_numbers.record(10);
    try conn.app_sent.onPacketSent(.{
        .packet_number = 10,
        .time_sent_ns = 1000,
        .bytes_sent = 100,
        .in_flight = true,
    });

    // 客户端构造 1-RTT 短包携带确认服务端 PN=10 的 ACK 帧
    var client_app_keys = LevelCrypto{};
    defer client_app_keys.deinit(prov);
    client_app_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    client_app_keys.tx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&client_app_keys.tx_iv, &test_iv);

    var ack_frame_buf: [32]u8 = undefined;
    const ack_len = try FrameWriter.writeAck(&ack_frame_buf, 10, 0, 0);

    var ack_wire: [64]u8 = undefined;
    const ack_wire_len = try crypto.protectShortPacket(
        prov,
        &client_app_keys,
        conn.scid,
        1,
        2,
        ack_frame_buf[0..ack_len],
        &ack_wire,
    );

    // 摄入短包 ACK
    try conn.ingestDatagram(ack_wire[0..ack_wire_len], 1020);

    // 验证 RTT 采样成功更新（1020 - 1000 = 20ns）
    try testing.expect(conn.rtt.smoothed_rtt > 0);
    try testing.expectEqual(@as(?u64, null), conn.pto_deadline);

    // 3. 验证稳态 PTO 超时并触发 PING 探针发包
    const prev_tx_count = conn.gate.tx_count;
    conn.handleTimeout(1050);
    try testing.expect(conn.gate.tx_count == prev_tx_count + 1);

    // 4. 验证本地主动 CONNECTION_CLOSE 进入 closing
    conn.close(0x0a, "Test Close");
    try testing.expectEqual(ConnectionState.closing, conn.gate.state);
    try testing.expect(conn.draining_deadline != null);
}

test "connection: NativeConnection Large Data Packetizer, HTTP3 Uni Control Stream & Congestion Event" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const client_dcid = ConnectionId.init(&[_]u8{ 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 });
    const server_scid = ConnectionId.init(&[_]u8{ 0x66, 0x77, 0x88, 0x99 });

    const conn = try NativeConnection.init(
        testing.allocator,
        server_scid,
        client_dcid,
        .{ .ip = 0x7f000001, .port = 443 },
        prov,
        null,
        null,
        1000,
        .cubic,
    );
    defer conn.deinit();

    conn.gate.state = .established;
    const test_key = [_]u8{0x33} ** 16;
    const test_iv = [_]u8{0x44} ** 12;
    const test_hp = [_]u8{0x55} ** 16;

    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &test_iv);

    conn.app_space.crypto_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    conn.app_space.crypto_keys.tx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&conn.app_space.crypto_keys.tx_iv, &test_iv);

    // 1. 测试超大流数据发包器自动分块 Packetization：发送 3000 字节数据（应切分为至少 3 个短包）
    var large_body: [3000]u8 = undefined;
    @memset(&large_body, 'A');
    try conn.sendStreamData(0, &large_body, true);
    // 验证出站队列中已生成多个分块报文（3000 / 1200 = 3 chunks）
    try testing.expect(conn.gate.tx_count >= 3);

    // 2. 测试 HTTP/3 客户端单向控制流 (Stream 2) SETTINGS 帧的解析
    var ctrl_init_buf = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer ctrl_init_buf.deinit(testing.allocator);
    try http3_server.encodeControlStreamInit(&ctrl_init_buf, testing.allocator);

    // 客户端构造 1-RTT 短包，携带 stream_id = 2 (客户端单向流: 2 % 4 == 2) 的 STREAM 帧
    var client_app_keys = LevelCrypto{};
    defer client_app_keys.deinit(prov);
    client_app_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    client_app_keys.tx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&client_app_keys.tx_iv, &test_iv);

    var sf_buf: [256]u8 = undefined;
    const sf_len = try FrameWriter.writeStream(&sf_buf, 2, 0, ctrl_init_buf.items, false);

    var sf_wire: [300]u8 = undefined;
    const sf_wire_len = try crypto.protectShortPacket(
        prov,
        &client_app_keys,
        conn.scid,
        2,
        2,
        sf_buf[0..sf_len],
        &sf_wire,
    );

    // 摄入客户端控制流
    try conn.ingestDatagram(sf_wire[0..sf_wire_len], 1025);
    // 验证 peer_settings 已成功解析标记
    try testing.expect(conn.peer_settings.parsed == true);

    // 3. 验证丢包触发拥塞事件 (Congestion Event & Recovery)
    // 模拟服务端发包 50, 51, 52, 53, 54
    for (50..55) |pn| {
        try conn.app_space.sent_numbers.record(pn);
        try conn.app_sent.onPacketSent(.{
            .packet_number = pn,
            .time_sent_ns = 1000,
            .bytes_sent = 1200,
            .in_flight = true,
        });
    }

    // 客户端回复 ACK 确认 PN=54，但 first_ack_range=0（只有 54 被确认，50~53 形成跨度 >= 3 的空洞）
    var loss_ack_buf: [32]u8 = undefined;
    const loss_ack_len = try FrameWriter.writeAck(&loss_ack_buf, 54, 0, 0);

    var loss_wire: [64]u8 = undefined;
    const loss_wire_len = try crypto.protectShortPacket(
        prov,
        &client_app_keys,
        conn.scid,
        3,
        2,
        loss_ack_buf[0..loss_ack_len],
        &loss_wire,
    );

    try conn.ingestDatagram(loss_wire[0..loss_wire_len], 1050);
    // 验证拥塞控制器成功捕获丢包并切入 recovery 状态
    try testing.expectEqual(congestion.CongestionState.recovery, conn.congestion_ctrl.state);
}

comptime {
    std.debug.assert(@sizeOf(TxFastGate) == 64);
    std.debug.assert(@alignOf(TxFastGate) == 8);
}

test "connection: pending queue never overwrites and local close waits for capacity" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, dcp.provider(), null, null, 1000, .cubic);
    defer conn.deinit();
    for (0..MAX_PENDING_TX) |i| {
        const slot = try conn.reservePendingTxSlot();
        slot.len = 1;
        slot.pn = @intCast(i);
        slot.data[0] = @intCast(i);
    }
    try testing.expectError(error.WouldBlock, conn.reservePendingTxSlot());
    try testing.expectEqual(@as(u8, 0), conn.peekPendingTx().?.data[0]);
    conn.close(0, "closing");
    try testing.expectEqual(ConnectionState.closing, conn.gate.state);
    try testing.expect(conn.close_pending);
    try testing.expectEqual(@as(usize, MAX_PENDING_TX), conn.gate.tx_count);
    _ = conn.popPendingTx();
    try testing.expect(!conn.close_pending);
    try testing.expectEqual(@as(usize, MAX_PENDING_TX), conn.gate.tx_count);
    conn.onPeerClose();
    try testing.expectEqual(ConnectionState.draining, conn.gate.state);
    try testing.expectEqual(@as(usize, 0), conn.gate.tx_count);
    try testing.expectEqual(@as(?u64, null), conn.pto_deadline);
}

test "connection: full response queue releases transferred buffer" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    for (0..PendingResponses.CAPACITY) |i| {
        try conn.queueResponseStatic(@intCast(i * 4), "x");
    }
    const owned = try testing.allocator.dupe(u8, "dynamic");
    try testing.expectError(error.StreamStateCapacity, conn.queueResponseOwned(1024, owned));
    try testing.expectEqual(PendingResponses.CAPACITY, conn.pending_responses.count());
}

test "connection: HTTP3 response remains owned across queue refill" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, prov, null, null, 1000, .cubic);
    defer conn.deinit();
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    conn.app_space.crypto_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    conn.app_space.crypto_keys.tx_hp = try prov.hpCreate(&hp);
    @memcpy(&conn.app_space.crypto_keys.tx_iv, &iv);
    conn.gate.state = .established;
    const body = try testing.allocator.alloc(u8, 11 * 1200);
    defer testing.allocator.free(body);
    @memset(body, 'x');
    try conn.queueResponse(0, body);
    // queueResponse 仅入队；出站由包末/引擎驱动的统一 flush 点执行（回收与帧处理指针隔离）。
    conn.flushResponses();
    try testing.expectEqual(@as(usize, MAX_PENDING_TX - 1), conn.gate.tx_count);
    try testing.expectEqual(@as(usize, 1), conn.pending_responses.count());
    var sent: usize = 0;
    while (conn.popPendingTx()) |_| {
        sent += 1;
        if (sent > 20) return error.UnexpectedPacketCount;
    }
    try testing.expectEqual(@as(usize, 11), sent);
    try testing.expectEqual(@as(usize, 0), conn.pending_responses.count());
    try testing.expectEqual(@as(usize, 0), conn.pending_response_bytes);
    try testing.expectEqual(@as(u64, body.len), conn.stream_tx_offsets.get(0).?);
}

test "connection: CRYPTO message reassembles out of order and rejects conflicting replay" {
    const testing = std.testing;
    var message = CryptoMessage{};
    defer message.deinit(testing.allocator);
    const hello = [_]u8{ 0x01, 0, 0, 6, 'h', 'e', 'l', 'l', 'o', '!' };
    try testing.expectEqual(@as(?[]const u8, null), try message.append(testing.allocator, 6, hello[6..], 0x01, 32));
    try testing.expectEqual(@as(?[]const u8, null), try message.append(testing.allocator, 0, hello[0..3], 0x01, 32));
    try testing.expectEqual(@as(?[]const u8, null), try message.append(testing.allocator, 0, hello[0..3], 0x01, 32));
    const complete = (try message.append(testing.allocator, 3, hello[3..6], 0x01, 32)).?;
    try testing.expectEqualSlices(u8, &hello, complete);
    try testing.expectEqualSlices(u8, &hello, (try message.append(testing.allocator, 6, hello[6..], 0x01, 32)).?);
    try testing.expectError(error.CryptoDataConflict, message.append(testing.allocator, 6, "X", 0x01, 32));
    try testing.expectError(error.CryptoDataBeyondMessage, message.append(testing.allocator, hello.len, "X", 0x01, 32));
}

test "connection: CRYPTO message enforces declared length and level type" {
    const testing = std.testing;
    var oversized = CryptoMessage{};
    defer oversized.deinit(testing.allocator);
    try testing.expectError(error.CryptoMessageTooLarge, oversized.append(testing.allocator, 0, &.{ 0x01, 0, 1, 0 }, 0x01, 64));
    var wrong_type = CryptoMessage{};
    defer wrong_type.deinit(testing.allocator);
    try testing.expectError(error.UnexpectedCryptoMessage, wrong_type.append(testing.allocator, 0, &.{ 0x14, 0, 0, 0 }, 0x01, 64));
    var finished = CryptoMessage{};
    defer finished.deinit(testing.allocator);
    try testing.expectEqual(@as(?[]const u8, null), try finished.append(testing.allocator, 0, &.{ 0x14, 0 }, 0x14, 64));
    try testing.expectEqualSlices(u8, &.{ 0x14, 0, 0, 2, 0xaa, 0xbb }, (try finished.append(testing.allocator, 2, &.{ 0, 2, 0xaa, 0xbb }, 0x14, 64)).?);
}

test "connection: encrypted Initial CRYPTO fragments call TLS provider once" {
    const testing = std.testing;
    const Mock = struct {
        calls: usize = 0,
        frees: usize = 0,
        client_scid: ConnectionId,
        params: [32]u8 = undefined,
        params_len: usize = 0,

        fn hello(ctx: *anyopaque, _: std.mem.Allocator, data: []const u8, server_params: []const u8) anyerror!tp.ServerFlight {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            try testing.expectEqualSlices(u8, &.{ 0x01, 0, 0, 6, 'h', 'e', 'l', 'l', 'o', '!' }, data);
            try testing.expect(server_params.len > 0);
            self.calls += 1;
            self.params[0] = 0x0f;
            self.params[1] = self.client_scid.len;
            @memcpy(self.params[2..][0..self.client_scid.len], self.client_scid.slice());
            self.params_len = 2 + self.client_scid.len;
            return .{ .server_hello = "SHLO", .handshake_flight = &.{}, .client_transport_params = self.params[0..self.params_len] };
        }
        fn finished(_: *anyopaque, _: std.mem.Allocator, _: *anyopaque, _: []const u8) anyerror!tp.AppSecrets {
            return error.UnexpectedFinished;
        }
        fn freeFlight(ctx: *anyopaque, _: std.mem.Allocator, _: *tp.ServerFlight) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.frees += 1;
        }
        fn freeSecrets(_: *anyopaque, _: std.mem.Allocator, _: *tp.AppSecrets) void {}
        const vtable = tp.TlsHandshakeProvider.VTable{ .processClientHello = hello, .processClientFinished = finished, .freeFlight = freeFlight, .freeSecrets = freeSecrets };
    };
    const Send = struct {
        fn fragment(conn: *NativeConnection, keys: *LevelCrypto, prov: cp.CryptoProvider, dcid: ConnectionId, scid: ConnectionId, pn: u64, offset: u64, data: []const u8) !void {
            var payload: [128]u8 = undefined;
            var pos = try FrameWriter.writeCrypto(&payload, offset, data);
            pos += try FrameWriter.writePadding(payload[pos..], 80 - pos);
            var wire: [1200]u8 = undefined;
            const len = try crypto.protectLongPacket(prov, keys, .initial, packet.QUIC_VERSION_V1, dcid, scid, &.{}, pn, 2, payload[0..pos], &wire);
            @memset(wire[len..], 0);
            try conn.ingestDatagram(&wire, 1000 + pn);
        }
    };
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();
    const dcid = ConnectionId.init("client01");
    const scid = ConnectionId.init("peer");
    var mock = Mock{ .client_scid = scid };
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), dcid, .{ .ip = 0x7f000001, .port = 443 }, prov, .{ .ptr = &mock, .vtable = &Mock.vtable }, null, 1000, .cubic);
    var secrets = try crypto.deriveInitialKeys(prov, dcid);
    defer secrets.secureClear();
    var client_keys = try LevelCrypto.initClientInitial(prov, &secrets);
    defer client_keys.deinit(prov);
    const message = [_]u8{ 0x01, 0, 0, 6, 'h', 'e', 'l', 'l', 'o', '!' };
    try Send.fragment(conn, &client_keys, prov, dcid, scid, 0, 6, message[6..]);
    try testing.expectEqual(@as(usize, 0), mock.calls);
    try Send.fragment(conn, &client_keys, prov, dcid, scid, 1, 0, message[0..3]);
    try testing.expectEqual(@as(usize, 0), mock.calls);
    try Send.fragment(conn, &client_keys, prov, dcid, scid, 2, 3, message[3..6]);
    try testing.expectEqual(@as(usize, 1), mock.calls);
    try testing.expectEqual(ConnectionState.handshaking, conn.gate.state);
    try Send.fragment(conn, &client_keys, prov, dcid, scid, 3, 6, message[6..]);
    try testing.expectEqual(@as(usize, 1), mock.calls);
    conn.deinit();
    try testing.expectEqual(@as(usize, 1), mock.frees);
}

test "connection: CRYPTO loss retransmits with a new packet number and late ACK retires it" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 100, .cubic);
    defer conn.deinit();
    conn.gate.state = .handshaking;
    _ = try conn.retransmit_ledger.add(.{ .crypto = {} }, .initial, 0, "hello");
    conn.flushCrypto();
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqual(@as(u64, 0), conn.peekPendingTx().?.pn);
    conn.consumePendingTxAt(100);
    try testing.expect(conn.retransmit_ledger.select(.initial, false) == null);
    try testing.expectError(error.AckOfUnsentPacket, conn.onAck(&conn.initial_space, &conn.initial_sent, .{ .largest_acknowledged = 3, .ack_delay = 0, .first_ack_range = 0 }));
    for (1..4) |pn| try conn.initial_space.sent_numbers.record(pn);
    conn.initial_space.next_tx_pn = 4;
    try conn.initial_sent.onPacketSent(.{ .packet_number = 3, .time_sent_ns = 110, .bytes_sent = 10 });
    conn.last_activity_ts = 120;
    try conn.onAck(&conn.initial_space, &conn.initial_sent, .{ .largest_acknowledged = 3, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqual(@as(u64, 4), conn.peekPendingTx().?.pn);
    try conn.onAck(&conn.initial_space, &conn.initial_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
    conn.consumePendingTxAt(130);
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}

test "connection: CRYPTO PTO copies an in-flight range and queue saturation defers it" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server02"), ConnectionId.init("client02"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 100, .cubic);
    defer conn.deinit();
    conn.gate.state = .handshaking;
    _ = try conn.retransmit_ledger.add(.{ .crypto = {} }, .initial, 0, "hello");
    conn.flushCrypto();
    try testing.expectEqual(@as(usize, 1200), conn.peekPendingTx().?.len);
    conn.consumePendingTxAt(100);
    for (0..MAX_PENDING_TX) |i| {
        const slot = try conn.reservePendingTxSlot();
        slot.pn = @intCast(i);
    }
    conn.handleTimeout(200);
    try testing.expectEqual(@as(usize, MAX_PENDING_TX), conn.gate.tx_count);
    // Drop the synthetic queue without sending it; the in-flight range remains.
    conn.gate.tx_count = 0;
    conn.gate.tx_head = 0;
    conn.gate.tx_tail = 0;
    conn.handleTimeout(300);
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqual(@as(u64, 1), conn.peekPendingTx().?.pn);
    var secrets = try crypto.deriveInitialKeys(provider.provider(), conn.original_dcid);
    defer secrets.secureClear();
    var client_keys = try LevelCrypto.initClientInitial(provider.provider(), &secrets);
    defer client_keys.deinit(provider.provider());
    var wire = conn.peekPendingTx().?.data;
    var plain: [1500]u8 = undefined;
    const decoded = try crypto.unprotectPacket(provider.provider(), &client_keys, wire[0..conn.peekPendingTx().?.len], 0, conn.scid.len, &plain);
    var iter = frame.FrameIterator.init(decoded.payload);
    const first = (try iter.next()).?;
    switch (first) {
        .crypto => |cf| try testing.expectEqualStrings("hello", cf.data),
        else => return error.TestUnexpectedResult,
    }
}

test "connection: CRYPTO capacity failure and close release queued reservations" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server03"), ConnectionId.init("client03"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 100, .cubic);
    defer conn.deinit();
    conn.retransmit_ledger.deinit();
    conn.retransmit_ledger = try retransmit.Ledger.init(testing.allocator, 1, 1, 1024);
    try testing.expectError(error.RangeLimit, blk: {
        _ = try conn.retransmit_ledger.add(.{ .crypto = {} }, .handshake, 0, "occupied");
        break :blk conn.processClientHelloAndReply("hello");
    });
    try testing.expectEqual(ConnectionState.closing, conn.gate.state);
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}

test "connection: CRYPTO copy exhaustion closes instead of stalling" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server04"), ConnectionId.init("client04"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 100, .cubic);
    defer conn.deinit();
    conn.retransmit_ledger.deinit();
    conn.retransmit_ledger = try retransmit.Ledger.init(testing.allocator, 1, 1, 1024);
    conn.gate.state = .handshaking;
    _ = try conn.retransmit_ledger.add(.{ .crypto = {} }, .initial, 0, "hello");
    conn.flushCrypto();
    conn.consumePendingTxAt(100);
    conn.handleTimeout(200);
    try testing.expectEqual(ConnectionState.closing, conn.gate.state);
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}

fn testStreamConnection(allocator: std.mem.Allocator, prov: cp.CryptoProvider) !*NativeConnection {
    const conn = try NativeConnection.init(allocator, ConnectionId.init("server05"), ConnectionId.init("client05"), .{ .ip = 0x7f000001, .port = 443 }, prov, null, null, 100, .cubic);
    errdefer conn.deinit();
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    conn.app_space.crypto_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    conn.app_space.crypto_keys.tx_hp = try prov.hpCreate(&hp);
    @memcpy(&conn.app_space.crypto_keys.tx_iv, &iv);
    conn.gate.state = .established;
    return conn;
}

test "connection: handshake done survives loss until an acknowledged copy" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try testStreamConnection(a, provider.provider());
    defer conn.deinit();
    conn.handshake_done_pending = true;
    conn.flushRetransmissions();
    const first_pn = conn.peekPendingTx().?.pn;
    try std.testing.expect(conn.peekPendingTx().?.retransmit_reservation != null);
    conn.consumePendingTxAt(100);
    conn.retransmit_ledger.lost(.application, first_pn);
    conn.flushRetransmissions();
    const second_pn = conn.peekPendingTx().?.pn;
    try std.testing.expect(second_pn != first_pn);
    conn.consumePendingTxAt(200);
    conn.retransmit_ledger.ack(.application, second_pn);
    try std.testing.expect(conn.retransmit_ledger.select(.application, true) == null);
}

test "connection: HTTP3 control stream retries after send queue backpressure" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try testStreamConnection(a, provider.provider());
    defer conn.deinit();
    for (0..MAX_PENDING_TX) |_| {
        const slot = try conn.reservePendingTxSlot();
        slot.space = .app;
        slot.pn = conn.app_space.next_tx_pn;
        conn.app_space.next_tx_pn += 1;
        slot.len = 1;
        slot.data[0] = 0;
    }
    conn.h3_control_pending = true;
    conn.flushRetransmissions();
    try std.testing.expect(conn.h3_control_pending);
    conn.consumePendingTxAt(100);
    try std.testing.expect(conn.h3_control_pending);
    conn.consumePendingTxAt(101);
    try std.testing.expect(!conn.h3_control_pending);
    try std.testing.expect(conn.stream_tx_offsets.contains(3));
}

test "connection: H3 request is dispatched and consumed only after contiguous FIN" {
    const testing = std.testing;
    const Mock = struct {
        calls: usize = 0,
        fn dispatch(ctx: ?*anyopaque, req: *const http3_server.Request, _: *http3_server.Response, _: std.mem.Allocator) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (!std.mem.eql(u8, req.method, "GET")) return error.UnexpectedMethod;
            self.calls += 1;
        }
    };
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    var mock = Mock{};
    conn.http3_dispatcher = .{ .ctx = &mock, .dispatch_fn = Mock.dispatch };
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &iv);
    var client_keys = LevelCrypto{};
    defer client_keys.deinit(prov);
    client_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    client_keys.tx_hp = try prov.hpCreate(&hp);
    @memcpy(&client_keys.tx_iv, &iv);
    var headers = [_]http3_server.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":scheme", .value = "https" },
    };
    var block = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer block.deinit(testing.allocator);
    try @import("../../http3/qpack.zig").encodeHeaders(&headers, &block, testing.allocator);
    var request: [256]u8 = undefined;
    request[0] = 1;
    const width = try packet.VarInt.encode(block.items.len, request[1..]);
    @memcpy(request[1 + width ..][0..block.items.len], block.items);
    const request_len = 1 + width + block.items.len;
    var payload: [512]u8 = undefined;
    var wire: [700]u8 = undefined;
    const first_len = try FrameWriter.writeStream(&payload, 0, 0, request[0..request_len], false);
    const first_wire = try crypto.protectShortPacket(prov, &client_keys, conn.scid, 0, 2, payload[0..first_len], &wire);
    try conn.ingestDatagram(wire[0..first_wire], 110);
    try testing.expectEqual(@as(usize, 0), mock.calls);
    try testing.expectEqual(@as(u64, 0), conn.data_consumed);
    const final_len = try FrameWriter.writeStream(&payload, 0, request_len, &.{}, true);
    const final_wire = try crypto.protectShortPacket(prov, &client_keys, conn.scid, 1, 2, payload[0..final_len], &wire);
    try conn.ingestDatagram(wire[0..final_wire], 120);
    try testing.expectEqual(@as(usize, 1), mock.calls);
    try testing.expectEqual(@as(u64, request_len), conn.data_consumed);
    try testing.expectEqual(@as(usize, 0), conn.streams.get(0).?.getRxData().len);
}

test "connection: application ACK is emitted for data but does not acknowledge an ACK" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &iv);
    var client = LevelCrypto{};
    defer client.deinit(prov);
    client.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    client.tx_hp = try prov.hpCreate(&hp);
    @memcpy(&client.tx_iv, &iv);
    client.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    client.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&client.rx_iv, &iv);
    var wire: [128]u8 = undefined;
    const first_len = try crypto.protectShortPacket(prov, &client, conn.scid, 0, 2, &.{ 1, 0 }, &wire);
    try conn.ingestDatagram(wire[0..first_len], 110);
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    const outgoing = conn.peekPendingTx().?;
    try testing.expect(!outgoing.ack_eliciting);
    try testing.expect(!outgoing.tracked);
    var response = outgoing.data;
    var plain: [1500]u8 = undefined;
    const decoded = try crypto.unprotectPacket(prov, &client, response[0..outgoing.len], 0, conn.dcid.len, &plain);
    var frames = FrameIterator.init(decoded.payload);
    try testing.expectEqual(@as(u64, 0), (try frames.next()).?.ack.largest_acknowledged);
    conn.consumePendingTxAt(120);
    var ack: [32]u8 = undefined;
    const ack_len = try FrameWriter.writeAck(&ack, 0, 0, 0);
    const ack_wire = try crypto.protectShortPacket(prov, &client, conn.scid, 1, 2, ack[0..ack_len], &wire);
    try conn.ingestDatagram(wire[0..ack_wire], 130);
    try testing.expectEqual(@as(usize, 0), conn.gate.tx_count);
}

test "connection: invalid HTTP3 frame closes with application error" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const cases = [_]struct { request: []const u8, code: u64 }{
        .{ .request = &.{ 1, 5, 0 }, .code = 0x106 }, // truncated HEADERS payload
        .{ .request = &.{0x40}, .code = 0x106 }, // truncated frame type
        .{ .request = &.{ 0, 0 }, .code = 0x105 }, // DATA before HEADERS
        .{ .request = &.{ 1, 4, 0, 0, 0xff, 0x7f }, .code = 0x200 }, // invalid QPACK index
    };
    for (cases) |case| {
        const conn = try testStreamConnection(testing.allocator, prov);
        defer conn.deinit();
        const key = [_]u8{0x11} ** 16;
        const iv = [_]u8{0x22} ** 12;
        const hp = [_]u8{0x33} ** 16;
        conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
        conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp);
        @memcpy(&conn.app_space.crypto_keys.rx_iv, &iv);
        var client = LevelCrypto{};
        defer client.deinit(prov);
        client.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
        client.tx_hp = try prov.hpCreate(&hp);
        @memcpy(&client.tx_iv, &iv);
        client.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
        client.rx_hp = try prov.hpCreate(&hp);
        @memcpy(&client.rx_iv, &iv);
        var payload: [128]u8 = undefined;
        const payload_len = try FrameWriter.writeStream(&payload, 0, 0, case.request, true);
        var wire: [256]u8 = undefined;
        const wire_len = try crypto.protectShortPacket(prov, &client, conn.scid, 0, 2, payload[0..payload_len], &wire);
        try conn.ingestDatagram(wire[0..wire_len], 110);
        try testing.expectEqual(ConnectionState.closing, conn.gate.state);
        const outgoing = conn.peekPendingTx().?;
        var response = outgoing.data;
        var plain: [1500]u8 = undefined;
        const decoded = try crypto.unprotectPacket(prov, &client, response[0..outgoing.len], 0, conn.dcid.len, &plain);
        var frames = FrameIterator.init(decoded.payload);
        const close_frame = (try frames.next()).?.connection_close;
        try testing.expect(close_frame.is_app);
        try testing.expectEqual(case.code, close_frame.error_code);
    }
}

test "connection: malformed HTTP3 message resets only its stream and retries reset" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &iv);
    var client = LevelCrypto{};
    defer client.deinit(prov);
    client.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    client.tx_hp = try prov.hpCreate(&hp);
    @memcpy(&client.tx_iv, &iv);
    client.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    client.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&client.rx_iv, &iv);
    var payload: [128]u8 = undefined;
    const payload_len = try FrameWriter.writeStream(&payload, 0, 0, &.{ 1, 2, 0, 0 }, true);
    var wire: [256]u8 = undefined;
    const wire_len = try crypto.protectShortPacket(prov, &client, conn.scid, 0, 2, payload[0..payload_len], &wire);
    try conn.ingestDatagram(wire[0..wire_len], 110);
    try testing.expectEqual(ConnectionState.established, conn.gate.state);
    try testing.expectEqual(@as(u64, 4), conn.data_consumed);
    try testing.expectError(error.StreamAlreadyFinished, conn.sendStreamData(0, "x", false));
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    conn.consumePendingTxAt(120);
    conn.handleTimeout(200);
    const outgoing = conn.peekPendingTx().?;
    var response = outgoing.data;
    var plain: [1500]u8 = undefined;
    const decoded = try crypto.unprotectPacket(prov, &client, response[0..outgoing.len], 0, conn.dcid.len, &plain);
    var frames = FrameIterator.init(decoded.payload);
    const reset = (try frames.next()).?.reset_stream;
    try testing.expectEqual(@as(i64, 0), reset.stream_id);
    try testing.expectEqual(@as(u64, 0x10e), reset.app_error_code);
    try testing.expectEqual(@as(u64, 0), reset.final_size);
    try conn.sendStreamData(4, "ok", true);
}

test "connection: message reset waits for retransmission ledger capacity" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    conn.retransmit_ledger.deinit();
    conn.retransmit_ledger = try retransmit.Ledger.init(testing.allocator, 1, 2, 64);
    try conn.sendStreamData(4, "x", false);
    conn.consumePendingTxAt(100);
    try conn.pending_message_resets.put(testing.allocator, 0, {});
    conn.flushRetransmissions();
    try testing.expectEqual(@as(usize, 1), conn.pending_message_resets.count());
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(usize, 0), conn.pending_message_resets.count());
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
}

test "connection: ACK decimation delays ACK until second packet or reordering or FIN" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &iv);
    var client = LevelCrypto{};
    defer client.deinit(prov);
    client.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    client.tx_hp = try prov.hpCreate(&hp);
    @memcpy(&client.tx_iv, &iv);

    // 1. Packet 0: normal stream data without FIN
    var payload: [128]u8 = undefined;
    const p0_len = try FrameWriter.writeStream(&payload, 0, 0, "hello", false);
    var wire: [256]u8 = undefined;
    const w0_len = try crypto.protectShortPacket(prov, &client, conn.scid, 0, 1, payload[0..p0_len], &wire);
    try conn.ingestDatagram(wire[0..w0_len], 100);

    // ACK Decimation: 第 1 个普通连续包不应立即回复 ACK (tx_count == 0)
    try testing.expectEqual(@as(usize, 0), conn.gate.tx_count);
    try testing.expect(!conn.app_space.ack_needed);
    try testing.expectEqual(@as(u8, 1), conn.app_space.ack_eliciting_rx_count);

    // 2. Packet 1: 连续第 2 个普通包 (pn=1)，应触发 ACK 发送
    const p1_len = try FrameWriter.writeStream(&payload, 0, 5, "world", false);
    const w1_len = try crypto.protectShortPacket(prov, &client, conn.scid, 1, 1, payload[0..p1_len], &wire);
    try conn.ingestDatagram(wire[0..w1_len], 110);

    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expect(!conn.app_space.ack_needed);
    try testing.expectEqual(@as(u8, 0), conn.app_space.ack_eliciting_rx_count);
    conn.consumePendingTxAt(120);

    // 3. Packet 3: 乱序跳号包 (pn=3，跳过了 pn=2)，检测到洞立即触发 ACK
    const p3_len = try FrameWriter.writeStream(&payload, 0, 10, "skip", false);
    const w3_len = try crypto.protectShortPacket(prov, &client, conn.scid, 3, 1, payload[0..p3_len], &wire);
    try conn.ingestDatagram(wire[0..w3_len], 130);

    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    conn.consumePendingTxAt(140);

    // 4. Packet 4: 带有 FIN 的包，必须立即触发 ACK
    const p4_len = try FrameWriter.writeStream(&payload, 0, 14, "!", true);
    const w4_len = try crypto.protectShortPacket(prov, &client, conn.scid, 4, 1, payload[0..p4_len], &wire);
    try conn.ingestDatagram(wire[0..w4_len], 150);

    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
}

test "connection: consumed connection credit is sent and survives a lost update" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    const window = transport_params.native_initial_max_data;
    conn.data_consumed = window / 2;
    conn.flushRetransmissions();
    try testing.expectEqual(@as(u64, window + window / 2), conn.max_data_local);
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    conn.consumePendingTxAt(100);
    conn.handleTimeout(200);
    const pkt = conn.peekPendingTx().?;
    try testing.expectEqual(@as(u64, 1), pkt.pn);
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    var keys = LevelCrypto{};
    defer keys.deinit(prov);
    keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&keys.rx_iv, &iv);
    var wire = pkt.data;
    var plain: [1500]u8 = undefined;
    const decoded = try crypto.unprotectPacket(prov, &keys, wire[0..pkt.len], 0, conn.dcid.len, &plain);
    var iter = FrameIterator.init(decoded.payload);
    try testing.expectEqual(@as(u64, window + window / 2), (try iter.next()).?.max_data);
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    conn.consumePendingTxAt(201); // queued probe survives a late ACK safely
    try testing.expect(conn.retransmit_ledger.select(.application, true) == null);
}

test "connection: connection credit retries after ledger backpressure clears" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    conn.retransmit_ledger.deinit();
    conn.retransmit_ledger = try retransmit.Ledger.init(testing.allocator, 1, 2, 64);
    try conn.sendStreamData(0, "x", false);
    conn.consumePendingTxAt(100);
    const window = transport_params.native_initial_max_data;
    conn.data_consumed = window / 2;
    conn.flushRetransmissions();
    try testing.expectEqual(@as(u64, window), conn.max_data_local);
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(u64, window + window / 2), conn.max_data_local);
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
}

test "connection: stream credit waits for application consumption and retries on backpressure" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    conn.retransmit_ledger.deinit();
    conn.retransmit_ledger = try retransmit.Ledger.init(testing.allocator, 1, 2, 64);
    const stream = try Stream.init(testing.allocator, 0);
    try stream.configureRxFlowControl(8, 8);
    try conn.streams.put(testing.allocator, 0, stream);
    try stream.ingestRxDataAtOffset(0, "abcd", false);
    try conn.sendStreamData(4, "x", false);
    conn.consumePendingTxAt(100);
    try conn.consumeStreamData(0, 4);
    try testing.expectEqual(@as(u64, 4), conn.data_consumed);
    try testing.expectEqual(@as(u64, 8), stream.max_rx_data);
    try testing.expectEqual(@as(usize, 1), conn.pending_stream_credit.count());
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(u64, 12), stream.max_rx_data);
    try testing.expectEqual(@as(usize, 0), conn.pending_stream_credit.count());
    const pkt = conn.peekPendingTx().?;
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    var keys = LevelCrypto{};
    defer keys.deinit(prov);
    keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&keys.rx_iv, &iv);
    var wire = pkt.data;
    var plain: [1500]u8 = undefined;
    const decoded = try crypto.unprotectPacket(prov, &keys, wire[0..pkt.len], 0, conn.dcid.len, &plain);
    var iter = FrameIterator.init(decoded.payload);
    const credit = (try iter.next()).?.max_stream_data;
    try testing.expectEqual(@as(i64, 0), credit.stream_id);
    try testing.expectEqual(@as(u64, 12), credit.max_data);
}

test "connection: STREAM loss and late ACK preserve offsets and release reservation" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    conn.max_data_remote = 4;
    try conn.sendStreamData(0, "a", true);
    try testing.expectError(error.StreamAlreadyFinished, conn.sendStreamData(0, "b", false));
    for ([_]i64{ 4, 8, 12 }) |id| try conn.sendStreamData(id, "x", false);
    for (0..4) |i| conn.consumePendingTxAt(100 + i);
    conn.last_activity_ts = 104;
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 3, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqual(@as(u64, 4), conn.peekPendingTx().?.pn);
    try testing.expectEqual(@as(u64, 4), conn.data_sent);
    try testing.expectEqual(@as(u64, 1), conn.stream_tx_offsets.get(0).?);
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    var keys = LevelCrypto{};
    defer keys.deinit(prov);
    keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&keys.rx_iv, &iv);
    var wire = conn.peekPendingTx().?.data;
    var plain: [1500]u8 = undefined;
    const decoded = try crypto.unprotectPacket(prov, &keys, wire[0..conn.peekPendingTx().?.len], 0, conn.dcid.len, &plain);
    var frames = frame.FrameIterator.init(decoded.payload);
    switch ((try frames.next()).?) {
        .stream => |sf| {
            try testing.expectEqual(@as(i64, 0), sf.stream_id);
            try testing.expectEqual(@as(u64, 0), sf.offset);
            try testing.expect(sf.fin);
            try testing.expectEqualStrings("a", sf.data);
        },
        else => return error.TestUnexpectedResult,
    }
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    conn.consumePendingTxAt(105);
    try testing.expectEqual(@as(usize, 2), conn.retransmit_ledger.payload_bytes);
}

test "connection: STREAM admission rolls back allocation failure and enforces capacity" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    conn.retransmit_ledger.allocator = failing.allocator();
    var body: [1201]u8 = undefined;
    @memset(&body, 'a');
    try testing.expectError(error.OutOfMemory, conn.sendStreamData(0, &body, true));
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
    try testing.expectEqual(@as(u64, 0), conn.data_sent);
    try testing.expect(conn.stream_tx_offsets.get(0) == null);
    try testing.expect(!conn.stream_tx_finished.contains(0));
    try testing.expectEqual(@as(usize, 0), conn.gate.tx_count);
    conn.retransmit_ledger.allocator = testing.allocator;
    conn.retransmit_ledger.max_payload_bytes = 1200;
    try testing.expectError(error.WouldBlock, conn.sendStreamData(0, &body, true));
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
    try testing.expect(conn.stream_tx_offsets.get(0) == null);
}

test "connection: STREAM FIN-only PTO and close cleanup" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    try conn.sendStreamData(0, "", true);
    try testing.expectError(error.StreamAlreadyFinished, conn.sendStreamData(0, "", true));
    conn.consumePendingTxAt(100);
    conn.handleTimeout(200);
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqual(@as(u64, 1), conn.peekPendingTx().?.pn);
    try testing.expectEqual(@as(u64, 0), conn.data_sent);
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    conn.consumePendingTxAt(201);
    try testing.expect(conn.retransmit_ledger.select(.application, true) == null);
    try conn.sendStreamData(4, "pending", false);
    conn.close(0, "done");
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}

test "connection: STREAM packet construction failure rolls back every accepted resource" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    prov.hpDestroy(conn.app_space.crypto_keys.tx_hp.?);
    conn.app_space.crypto_keys.tx_hp = null;
    conn.app_space.ack_needed = true;
    conn.app_space.largest_rx_pn = 7;
    var body: [1201]u8 = undefined;
    @memset(&body, 'b');
    try testing.expectError(error.KeyNotAvailable, conn.sendStreamData(0, &body, true));
    try testing.expectEqual(@as(usize, 0), conn.gate.tx_count);
    try testing.expectEqual(@as(u64, 0), conn.app_space.next_tx_pn);
    try testing.expect(conn.app_space.ack_needed);
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
    try testing.expectEqual(@as(u64, 0), conn.data_sent);
    try testing.expect(conn.stream_tx_offsets.get(0) == null);
    try testing.expect(!conn.stream_tx_finished.contains(0));
}

test "connection: STREAM uncommitted packet cannot be acknowledged and queue full is backpressure" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    for (0..MAX_PENDING_TX - 1) |i| try conn.sendStreamData(@intCast(i * 4), "x", false);
    try testing.expectError(error.WouldBlock, conn.sendStreamData(40, "x", true));
    try testing.expect(conn.stream_tx_offsets.get(40) == null);
    conn.consumePendingTxAt(100);
    try testing.expectError(error.AckOfUnsentPacket, conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 1, .ack_delay = 0, .first_ack_range = 0 }));
    try testing.expectEqual(@as(usize, MAX_PENDING_TX - 1), conn.retransmit_ledger.payload_bytes);
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(usize, MAX_PENDING_TX - 2), conn.retransmit_ledger.payload_bytes);
    conn.onPeerClose();
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}

test "connection: peer control consumes split frames and detects duplicate qpack streams" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try NativeConnection.init(a, ConnectionId.init("server01"), ConnectionId.init("original"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    conn.gate.state = .established;
    const ctrl = try Stream.init(a, 2);
    try conn.streams.put(a, 2, ctrl);
    // SETTINGS frame split at every byte, followed by an unknown frame whose
    // payload is also split. The unknown payload is consumed as it arrives.
    const bytes = [_]u8{ 0, 4, 2, 1, 0, 0x21, 4, 1, 2, 3, 4 };
    for (bytes, 0..) |byte, i| {
        try ctrl.ingestRxDataAtOffset(i, &.{byte}, false);
        try conn.processPeerUniStream(2, ctrl);
        if (i >= 4) try std.testing.expect(ctrl.getRxData().len <= 1);
    }
    try std.testing.expect(conn.peer_settings.parsed);
    try std.testing.expectEqual(@as(u64, 0), conn.peer_control_skip);
    const enc = try Stream.init(a, 6);
    try conn.streams.put(a, 6, enc);
    try enc.ingestRxDataAtOffset(0, &.{2}, false);
    try conn.processPeerUniStream(6, enc);
    try std.testing.expectEqual(@as(usize, 0), enc.getRxData().len);
    const duplicate = try Stream.init(a, 10);
    try conn.streams.put(a, 10, duplicate);
    try duplicate.ingestRxDataAtOffset(0, &.{2}, false);
    try conn.processPeerUniStream(10, duplicate);
    try std.testing.expectEqual(@TypeOf(conn.gate.state).closing, conn.gate.state);
}

test "connection: peer qpack decoder FIN closes the connection" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try NativeConnection.init(a, ConnectionId.init("server01"), ConnectionId.init("original"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    conn.gate.state = .established;
    const stream = try Stream.init(a, 2);
    try conn.streams.put(a, 2, stream);
    try stream.ingestRxDataAtOffset(0, &.{3}, true);
    try conn.processPeerUniStream(2, stream);
    try std.testing.expectEqual(@TypeOf(conn.gate.state).closing, conn.gate.state);
}

test "connection: zero capacity QPACK instructions are validated incrementally" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try NativeConnection.init(a, ConnectionId.init("server01"), ConnectionId.init("original"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    conn.gate.state = .established;
    const enc = try Stream.init(a, 2);
    try conn.streams.put(a, 2, enc);
    // A non-minimal QUIC stream type split across packets, then capacity 0.
    try enc.ingestRxDataAtOffset(0, &.{0x40}, false);
    try conn.processPeerUniStream(2, enc);
    try enc.ingestRxDataAtOffset(1, &.{0x02}, false);
    try conn.processPeerUniStream(2, enc);
    try enc.ingestRxDataAtOffset(2, &.{0x20}, false);
    try conn.processPeerUniStream(2, enc);
    try std.testing.expectEqual(@as(usize, 0), enc.getRxData().len);
    const dec = try Stream.init(a, 6);
    try conn.streams.put(a, 6, dec);
    // Stream Cancellation with a split prefixed integer is legal at capacity 0.
    try dec.ingestRxDataAtOffset(0, &.{ 0x03, 0x7f }, false);
    try conn.processPeerUniStream(6, dec);
    try std.testing.expectEqual(@as(usize, 1), dec.getRxData().len);
    try dec.ingestRxDataAtOffset(2, &.{0x01}, false);
    try conn.processPeerUniStream(6, dec);
    try std.testing.expectEqual(@as(usize, 0), dec.getRxData().len);
    // Nonzero capacity is rejected immediately, without waiting for the integer.
    try enc.ingestRxDataAtOffset(3, &.{0x3f}, false);
    try conn.processPeerUniStream(2, enc);
    try std.testing.expectEqual(@TypeOf(conn.gate.state).closing, conn.gate.state);
    try std.testing.expectEqual(@as(u8, 0x1d), conn.close_payload[0]);
    try std.testing.expectEqual(@as(u8, 0x42), conn.close_payload[1]);
    try std.testing.expectEqual(@as(u8, 0x01), conn.close_payload[2]);
}

test "connection: zero capacity QPACK rejects invalid decoder acknowledgments" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try NativeConnection.init(a, ConnectionId.init("server01"), ConnectionId.init("original"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();
    conn.gate.state = .established;
    const dec = try Stream.init(a, 2);
    try conn.streams.put(a, 2, dec);
    try dec.ingestRxDataAtOffset(0, &.{ 3, 0x80 }, false);
    try conn.processPeerUniStream(2, dec);
    try std.testing.expectEqual(@TypeOf(conn.gate.state).closing, conn.gate.state);
    try std.testing.expectEqual(@as(u8, 0x42), conn.close_payload[1]);
    try std.testing.expectEqual(@as(u8, 0x02), conn.close_payload[2]);
}

test "connection: zero capacity QPACK rejects inserts and decoder increments" {
    const a = std.testing.allocator;
    for ([_][3]u8{ .{ 2, 0x80, 0x01 }, .{ 2, 0x40, 0x01 }, .{ 2, 0x00, 0x01 }, .{ 3, 0x01, 0x02 }, .{ 3, 0x00, 0x02 } }) |case| {
        var provider = cp.DefaultCryptoProvider.init(a);
        const conn = try NativeConnection.init(a, ConnectionId.init("server01"), ConnectionId.init("original"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
        defer conn.deinit();
        conn.gate.state = .established;
        const stream = try Stream.init(a, 2);
        try conn.streams.put(a, 2, stream);
        try stream.ingestRxDataAtOffset(0, case[0..2], false);
        try conn.processPeerUniStream(2, stream);
        try std.testing.expectEqual(@TypeOf(conn.gate.state).closing, conn.gate.state);
        try std.testing.expectEqual(case[2], conn.close_payload[2]);
    }
}

test "connection: ack_delay encodes from rx timestamp and decodes with peer parameters" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try NativeConnection.init(a, ConnectionId.init("server01"), ConnectionId.init("original"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .cubic);
    defer conn.deinit();

    // 发送侧：elapsed 按本端 exponent 缩放，并封顶在本端宣告的 max_ack_delay
    conn.config.max_ack_delay_ms = 25;
    conn.app_space.largest_rx_pn = 5;
    conn.app_space.largest_rx_ts = 1_000_000;
    conn.last_activity_ts = 1_009_000; // 9µs → 9 >> 3 = 1
    try std.testing.expectEqual(@as(u64, 1), conn.ackDelayEncoded(&conn.app_space));
    conn.app_space.largest_rx_ts = 0; // 未采样 → 0（旧行为/手设字段兼容）
    try std.testing.expectEqual(@as(u64, 0), conn.ackDelayEncoded(&conn.app_space));
    conn.config.max_ack_delay_ms = 1;
    conn.app_space.largest_rx_ts = 1_000_000;
    conn.last_activity_ts = 1_000_000_000; // ≈999ms ≫ 1ms 上限 → 1000µs >> 3 = 125
    try std.testing.expectEqual(@as(u64, 125), conn.ackDelayEncoded(&conn.app_space));

    // 接收侧：raw µs × 2^peer exponent → ns；超大 raw 封顶在 peer max_ack_delay
    conn.peer_ack_delay_exponent = 3;
    conn.peer_max_ack_delay_ns = 25 * std.time.ns_per_ms;
    try std.testing.expectEqual(@as(u64, 0), conn.peerAckDelayNs(0));
    try std.testing.expectEqual(@as(u64, 8_000), conn.peerAckDelayNs(1));
    try std.testing.expectEqual(@as(u64, 25 * std.time.ns_per_ms), conn.peerAckDelayNs(std.math.maxInt(u64)));
}

test "connection: out of order peer stream IDs remain independent" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const prov = provider.provider();
    const conn = try testStreamConnection(a, prov);
    defer conn.deinit();
    const key = [_]u8{0x11} ** 16;
    const iv = [_]u8{0x22} ** 12;
    const hp = [_]u8{0x33} ** 16;
    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &iv);
    var client = LevelCrypto{};
    defer client.deinit(prov);
    client.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    client.tx_hp = try prov.hpCreate(&hp);
    @memcpy(&client.tx_iv, &iv);
    var payload: [128]u8 = undefined;
    var wire: [256]u8 = undefined;
    for ([_]i64{ 4, 0 }, 0..) |id, pn| {
        const n = try FrameWriter.writeStream(&payload, id, 0, &.{1}, false);
        const w = try crypto.protectShortPacket(prov, &client, conn.scid, pn, 2, payload[0..n], &wire);
        try conn.ingestDatagram(wire[0..w], 110 + pn);
    }
    try std.testing.expect(conn.streams.get(4) != null);
    try std.testing.expect(conn.streams.get(0) != null);
}

test "connection: reclaimed stream preserves exact final size" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try testStreamConnection(a, provider.provider());
    defer conn.deinit();
    const st = try Stream.init(a, 4);
    try st.configureRxFlowControl(transport_params.native_initial_max_stream_data, transport_params.native_initial_max_stream_data);
    _ = try st.ingestRxDataAtOffset(0, "abc", true);
    try conn.streams.put(a, 4, st);
    try conn.pending_stream_reclaim.put(a, 4, {});
    conn.sweepReclaimableStreams();
    try std.testing.expect(conn.streams.get(4) == null);
    try std.testing.expect(try conn.validateReclaimedStream(4, 0, 3, true));
    try std.testing.expect(!try conn.validateReclaimedStream(0, 0, 0, false));
    try std.testing.expectError(error.FinalSizeViolation, conn.validateReclaimedStream(4, 0, 2, true));
    try std.testing.expectError(error.FinalSizeViolation, conn.validateReclaimedStream(4, 3, 1, false));
    try conn.onResetStream(.{ .stream_id = 4, .app_error_code = 0, .final_size = 3 });
    try std.testing.expectError(error.FinalSizeViolation, conn.onResetStream(.{ .stream_id = 4, .app_error_code = 0, .final_size = 2 }));
    try conn.onResetStream(.{ .stream_id = 0, .app_error_code = 0, .final_size = 0 });
    try std.testing.expect(conn.streams.get(0) != null);
}

test "connection: loss timer rearms ledger retransmission before PTO without backoff" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    _ = try conn.retransmit_ledger.add(.{ .crypto = {} }, .initial, 0, "lost flight");
    conn.flushCrypto();
    conn.consumePendingTxAt(0);
    const pn = conn.initial_space.next_tx_pn - 1;
    conn.initial_sent.largest_acked = pn + 1;
    _ = conn.initial_sent.detectLost(1, 8_000_000, 8_000_000);
    conn.rtt.smoothed_rtt = 8_000_000;
    conn.rtt.latest_rtt = 8_000_000;
    conn.pto_deadline = 2;
    conn.pto_count = 3;
    try testing.expectEqual(@as(?u64, 9_000_000), conn.recoveryDeadline());
    conn.handleTimeout(9_000_000);
    try testing.expectEqual(@as(u32, 3), conn.pto_count);
    try testing.expect(conn.peekPendingTx() != null);
    try testing.expectEqual(@as(usize, 0), conn.initial_sent.bytes_in_flight);
    try testing.expectEqual(@as(?u64, null), conn.lossDeadline());
    conn.handshake_sent.loss_time = 40;
    conn.app_sent.loss_time = 30;
    try testing.expectEqual(@as(?u64, 30), conn.recoveryDeadline());
    conn.close(0, "done");
    try testing.expectEqual(@as(?u64, null), conn.recoveryDeadline());
}

test "connection: tracked admission backpressures each packet number space without eviction" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 0, .cubic);
    defer conn.deinit();
    const trackers = [_]*recovery.SentPacketTracker{ &conn.initial_sent, &conn.handshake_sent, &conn.app_sent };
    const spaces = [_]TxSpace{ .initial, .handshake, .app };
    for (trackers, spaces) |tracker, space| {
        for (0..recovery.MAX_TRACKED_PACKETS) |i| try tracker.onPacketSent(.{ .packet_number = i, .bytes_sent = 1200 });
        try testing.expect(!conn.trackerHasCapacity(space, 1));
        _ = tracker.onAckReceived(1, 1, 0, 1, 1, 1);
        try testing.expect(conn.trackerHasCapacity(space, 1));
    }
}

test "connection: configured tracker sustains and releases more than 64 ledger packets" {
    if (recovery.MAX_TRACKED_PACKETS <= 64) return error.SkipZigTest;
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    const payload = [_]u8{'x'} ** 1024;
    const count: usize = @min(100, recovery.MAX_TRACKED_PACKETS);
    for (0..count) |i| {
        try conn.sendStreamData(0, &payload, false);
        conn.consumePendingTxAt(100 + i);
    }
    try testing.expectEqual(count, conn.app_sent.count);
    try testing.expectEqual(count * payload.len, conn.retransmit_ledger.payload_bytes);
    // Sparse ACKs retire out-of-order packets and mark sufficiently older packets lost.
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = count - 1, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expect(conn.app_sent.count < count);
    // ACK the whole window; ledger must release payload even for earlier lost copies.
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = count - 1, .ack_delay = 0, .first_ack_range = count - 1 });
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
    try testing.expectEqual(@as(usize, 0), conn.app_sent.bytes_in_flight);
}

test "connection: BBR application limit requires a completed response and spare transport capacity" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try NativeConnection.init(a, ConnectionId.init("server01"), ConnectionId.init("original"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 1, .bbr);
    defer conn.deinit();
    conn.gate.state = .established;
    conn.gate.tx_count = 1;
    var pending = PendingTxPacket{ .len = 100, .tracked = true, .response_fin = true };
    try std.testing.expect(!conn.takeApplicationLimitedSignal(&pending, 0));
    conn.response_producer_drained = true;
    try std.testing.expect(!conn.takeApplicationLimitedSignal(&pending, conn.congestion_ctrl.congestion_window - 100));
    pending.pto_probe = true;
    try std.testing.expect(!conn.takeApplicationLimitedSignal(&pending, 0));
    pending.pto_probe = false;
    conn.gate.tx_count = 2;
    try std.testing.expect(!conn.takeApplicationLimitedSignal(&pending, 0));
    conn.gate.tx_count = 1;
    try std.testing.expect(conn.takeApplicationLimitedSignal(&pending, 0));
    try std.testing.expect(!conn.takeApplicationLimitedSignal(&pending, 0));
}

test "connection: initClient submits padded Initial and opens bidi/uni streams" {
    const a = std.testing.allocator;
    var provider = cp.DefaultCryptoProvider.init(a);
    const conn = try NativeConnection.initClient(a, ConnectionId.init("client01"), ConnectionId.init("origdcid"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, 1, .cubic);
    defer conn.deinit();

    try conn.submitCryptoData(.initial, "CHLO_TEST");
    try std.testing.expectEqual(ConnectionState.handshaking, conn.gate.state);
    const pkt = conn.popPendingTx() orelse return error.MissingInitialPacket;
    try std.testing.expect(pkt.len >= 1200);

    try conn.installAppKeys([_]u8{1} ** 32, [_]u8{2} ** 32, [_]u8{3} ** 16, [_]u8{4} ** 12, [_]u8{5} ** 16, [_]u8{6} ** 16, [_]u8{7} ** 12, [_]u8{8} ** 16);
    try std.testing.expectEqual(ConnectionState.established, conn.gate.state);

    const s0 = try conn.openBidiStream();
    const s4 = try conn.openBidiStream();
    const s2 = try conn.openUniStream();
    try std.testing.expectEqual(@as(i64, 0), s0);
    try std.testing.expectEqual(@as(i64, 4), s4);
    try std.testing.expectEqual(@as(i64, 2), s2);

    try conn.sendStreamData(s2, "h3ctrl", false);
    try conn.sendStreamData(s0, "h3req", true);
    try std.testing.expect(conn.peekPendingTx() != null);
}
