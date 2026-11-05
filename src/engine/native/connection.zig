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
pub const recovery = @import("recovery.zig");
pub const congestion = @import("congestion.zig");
pub const QuicConfig = @import("../../config.zig").QuicConfig;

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

pub const Http3Dispatcher = struct {
    ctx: ?*anyopaque = null,
    dispatch_fn: *const fn (ctx: ?*anyopaque, req: *const http3_server.Request, resp: *http3_server.Response, allocator: std.mem.Allocator) anyerror!void,
};

pub const ConnectionState = enum {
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
    largest_acked_pn: ?u64 = null,
    ack_needed: bool = false,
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
    data: [1500]u8 = undefined,
    pn: u64 = 0,
    tracked: bool = false,
    space: TxSpace = .app,
    ack_eliciting: bool = true,
    retransmit_reservation: ?retransmit.Reservation = null,

    pub fn slice(self: *const PendingTxPacket) []const u8 {
        return self.data[0..self.len];
    }
};

pub const MAX_PENDING_TX: usize = 8;
const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;
const MAX_CLIENT_FINISHED_BYTES: usize = 4 * 1024;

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
const MAX_PENDING_RESPONSE_BYTES: usize = 1024 * 1024;
const PendingResponse = struct { bytes: []u8, cursor: usize = 0 };
const PeerConnectionId = struct { sequence: u64, cid: ConnectionId, reset_token: [16]u8 };

pub const NativeConnection = struct {
    allocator: std.mem.Allocator,
    crypto_prov: cp.CryptoProvider,
    config: QuicConfig = .{},
    tls_prov: ?tp.TlsHandshakeProvider = null,

    // 连接标识
    scid: ConnectionId,
    dcid: ConnectionId,
    original_dcid: ConnectionId,
    first_client_scid: ?ConnectionId = null,
    peer_cids: std.ArrayListUnmanaged(PeerConnectionId) = .{ .items = &.{}, .capacity = 0 },
    remote_addr: RemoteAddr,
    state: ConnectionState = .initial,

    // 三大包号空间
    initial_space: PnSpace = .{},
    handshake_space: PnSpace = .{},
    app_space: PnSpace = .{},
    app_key_update: ?key_update.KeyUpdate = null,
    old_key_deadline: ?u64 = null,

    // RFC 9002 丢包恢复与拥塞控制
    rtt: recovery.RttEstimator = .{},
    retransmit_ledger: retransmit.Ledger,
    initial_sent: recovery.SentPacketTracker = .{},
    handshake_sent: recovery.SentPacketTracker = .{},
    app_sent: recovery.SentPacketTracker = .{},
    congestion_ctrl: congestion.CongestionController = congestion.CongestionController.init(.cubic, 1200),

    // 流量控制 (RFC 9000 §4)
    max_data_local: u64 = 16 * 1024 * 1024, // 16MB 初始接收窗口
    max_data_remote: u64 = 16 * 1024 * 1024,
    max_stream_data_remote_bidi_local: u64 = 16 * 1024 * 1024,
    max_stream_data_remote_bidi_remote: u64 = 16 * 1024 * 1024,
    max_stream_data_remote_uni: u64 = 16 * 1024 * 1024,
    max_streams_remote_bidi: u64 = 262144,
    max_streams_remote_uni: u64 = 262144,
    data_received: u64 = 0,
    data_consumed: u64 = 0,
    pending_stream_credit: std.AutoHashMapUnmanaged(i64, void) = .{},
    data_sent: u64 = 0,
    stream_tx_offsets: std.AutoHashMapUnmanaged(i64, u64) = .{},
    stream_tx_finished: std.AutoHashMapUnmanaged(i64, void) = .{},
    stream_tx_limits: std.AutoHashMapUnmanaged(i64, u64) = .{},
    pending_responses: std.AutoHashMapUnmanaged(i64, PendingResponse) = .{},
    pending_response_bytes: usize = 0,

    // 流管理（集成已有的 StreamMap）
    streams: StreamMap = .{},

    // 统计与时间
    created_at_ts: u64,
    last_activity_ts: u64,
    bytes_received: u64 = 0,
    bytes_sent: u64 = 0,
    pto_deadline: ?u64 = null,

    // TLS 握手状态句柄（用于 processClientFinished）
    tls_state: ?*anyopaque = null,
    tls_flight: ?tp.ServerFlight = null,
    initial_crypto_rx: CryptoMessage = .{},
    handshake_crypto_rx: CryptoMessage = .{},

    // HTTP/3 派发器与对端设置
    http3_dispatcher: ?Http3Dispatcher = null,
    peer_settings: http3_server.PeerSettings = .{},

    // 入站解保护与解密专用暂存区，消灭上层栈拷贝与巨型栈帧
    rx_scratch: [1500]u8 = undefined,
    plaintext_scratch: [1500]u8 = undefined,
    draining_deadline: ?u64 = null,
    close_pending: bool = false,
    close_payload: [128]u8 = undefined,
    close_payload_len: usize = 0,

    // 零堆分配固定循环出站队列
    pending_tx: [MAX_PENDING_TX]PendingTxPacket = undefined,
    tx_head: usize = 0,
    tx_tail: usize = 0,
    tx_count: usize = 0,
    in_tx_pending: bool = false,
    pto_count: u32 = 0,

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
        var ledger = try retransmit.Ledger.init(allocator, 128, 256, 128 * 1024);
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
            .tx_head = 0,
            .tx_tail = 0,
            .tx_count = 0,
        };

        // 默认基于 original_dcid 立即派生 Initial Secrets 并装配服务端密钥
        var sec = try crypto.deriveInitialKeys(crypto_prov, dcid);
        defer sec.secureClear();
        self.initial_space.crypto_keys = try LevelCrypto.initServerInitial(crypto_prov, &sec);

        return self;
    }

    pub fn deinit(self: *NativeConnection) void {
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
        self.peer_cids.deinit(self.allocator);

        self.streams.deinit(self.allocator);
        self.stream_tx_offsets.deinit(self.allocator);
        self.stream_tx_finished.deinit(self.allocator);
        self.stream_tx_limits.deinit(self.allocator);
        self.pending_stream_credit.deinit(self.allocator);
        var responses = self.pending_responses.valueIterator();
        while (responses.next()) |pending| self.allocator.free(pending.bytes);
        self.pending_responses.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    /// 查看队首待发送数据报（零拷贝只读借用指针）
    pub fn peekPendingTx(self: *NativeConnection) ?*const PendingTxPacket {
        if (self.tx_count == 0) return null;
        return &self.pending_tx[self.tx_head];
    }

    /// Preflight the complete prefix because several packets may be offered in
    /// one batch before any are committed to the transport.
    pub fn canOfferPending(self: *const NativeConnection, index: usize) bool {
        var initial = self.initial_space.sent_numbers;
        var handshake = self.handshake_space.sent_numbers;
        var app = self.app_space.sent_numbers;
        for (0..index + 1) |i| {
            const pkt = &self.pending_tx[(self.tx_head + i) % MAX_PENDING_TX];
            const history = switch (pkt.space) { .initial => &initial, .handshake => &handshake, .app => &app };
            history.record(pkt.pn) catch return false;
        }
        return true;
    }

    /// 确认消费队首数据报，推进队列游标（零拷贝出队）
    pub fn consumePendingTxAt(self: *NativeConnection, now_ts: u64) void {
        if (self.tx_count == 0) return;
        const pkt = &self.pending_tx[self.tx_head];
        const history = switch (pkt.space) { .initial => &self.initial_space.sent_numbers, .handshake => &self.handshake_space.sent_numbers, .app => &self.app_space.sent_numbers };
        history.record(pkt.pn) catch unreachable;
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
            tracker.onPacketSent(.{
                .packet_number = pkt.pn,
                .time_sent_ns = now_ts,
                .bytes_sent = pkt.len,
                .ack_eliciting = pkt.ack_eliciting,
                .in_flight = pkt.ack_eliciting,
            });
            if (pkt.ack_eliciting and self.pto_deadline == null and self.state != .closing and self.state != .draining and self.state != .closed) {
                self.pto_deadline = now_ts +| self.rtt.computePto(self.pto_count);
            }
        }
        self.bytes_sent += pkt.len;
        self.tx_head = (self.tx_head + 1) % MAX_PENDING_TX;
        self.tx_count -= 1;
        if (self.state == .handshaking or self.state == .established) self.flushRetransmissions();
        if (self.close_pending) self.tryQueueClose();
        if (self.state == .established) self.flushResponses();
        if (self.state == .established) self.queueAppAck() catch {};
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
        if (self.tx_count == MAX_PENDING_TX) return error.WouldBlock;
        const slot = &self.pending_tx[self.tx_tail];
        slot.* = .{};
        slot.retransmit_reservation = null;
        slot.ack_eliciting = true;
        self.tx_tail = (self.tx_tail + 1) % MAX_PENDING_TX;
        self.tx_count += 1;
        return slot;
    }

    fn appKeysReady(self: *const NativeConnection) bool {
        return self.app_key_update != null or self.app_space.crypto_keys.tx_aead != null;
    }

    fn protectApp(self: *NativeConnection, pn: u64, payload: []const u8, out: []u8) !usize {
        if (self.app_key_update) |*ku| return ku.protect(self.dcid, pn, 2, payload, out);
        return crypto.protectShortPacket(self.crypto_prov, &self.app_space.crypto_keys, self.dcid, pn, 2, payload, out);
    }

    fn queueHandshakeAck(self: *NativeConnection) !void {
        if (!self.handshake_space.ack_needed) return;
        const largest = self.handshake_space.largest_rx_pn orelse return;
        var payload: [32]u8 = undefined;
        const payload_len = try FrameWriter.writeAck(&payload, largest, 0, 0);
        var wire: [1500]u8 = undefined;
        const pn = self.handshake_space.next_tx_pn;
        const wire_len = try crypto.protectLongPacket(self.crypto_prov, &self.handshake_space.crypto_keys, .handshake, packet.QUIC_VERSION_V1, self.dcid, self.scid, &.{}, pn, 2, payload[0..payload_len], &wire);
        const slot = try self.reservePendingTxSlot();
        @memcpy(slot.data[0..wire_len], wire[0..wire_len]);
        slot.len = wire_len;
        slot.space = .handshake;
        slot.pn = pn;
        slot.ack_eliciting = false;
        self.handshake_space.next_tx_pn += 1;
        self.handshake_space.ack_needed = false;
    }

    fn queueAppAck(self: *NativeConnection) !void {
        if (!self.app_space.ack_needed or !self.appKeysReady() or self.tx_count == MAX_PENDING_TX) return;
        const largest = self.app_space.largest_rx_pn orelse return;
        var payload: [32]u8 = undefined;
        const payload_len = try FrameWriter.writeAck(&payload, largest, 0, 0);
        var wire: [1500]u8 = undefined;
        const pn = self.app_space.next_tx_pn;
        const wire_len = try self.protectApp(pn, payload[0..payload_len], &wire);
        const slot = try self.reservePendingTxSlot();
        @memcpy(slot.data[0..wire_len], wire[0..wire_len]);
        slot.len = wire_len;
        slot.space = .app;
        slot.pn = pn;
        slot.ack_eliciting = false;
        self.app_space.next_tx_pn += 1;
        self.app_space.ack_needed = false;
    }

    fn countQueued(self: *const NativeConnection, space: TxSpace) usize {
        var count: usize = 0;
        for (0..self.tx_count) |i| {
            const pkt = &self.pending_tx[(self.tx_head + i) % MAX_PENDING_TX];
            if (pkt.tracked and pkt.space == space) count += 1;
        }
        return count;
    }

    fn reserveSpace(self: *NativeConnection, space: TxSpace) !*PendingTxPacket {
        if (!self.trackerHasCapacity(space, 1)) return error.WouldBlock;
        const slot = try self.reservePendingTxSlot();
        slot.space = space;
        return slot;
    }

    fn trackerHasCapacity(self: *const NativeConnection, space: TxSpace, needed: usize) bool {
        const tracker = switch (space) {
            .initial => &self.initial_sent,
            .handshake => &self.handshake_sent,
            .app => &self.app_sent,
        };
        const queued = self.countQueued(space);
        if (needed > recovery.MAX_TRACKED_PACKETS -| (tracker.count + queued)) return false;
        for (0..needed) |i| {
            if (tracker.slots[(tracker.tail + queued + i) % recovery.MAX_TRACKED_PACKETS] != null) return false;
        }
        return true;
    }

    /// 入队一个待发数据报（保留作为兼容入口）
    pub fn pushPendingTx(self: *NativeConnection, pkt: PendingTxPacket) !void {
        const slot = try self.reservePendingTxSlot();
        slot.* = pkt;
    }

    /// 超时处理与 PTO 退避（支持 handshaking 与 established 稳态探测）
    pub fn handleTimeout(self: *NativeConnection, now_ts: u64) void {
        if (self.old_key_deadline) |deadline| {
            if (now_ts >= deadline) {
                if (self.app_key_update) |*ku| ku.retireOld();
                self.old_key_deadline = null;
            }
        }
        if (self.state == .closing or self.state == .draining or self.state == .closed) return;
        self.pto_count +|= 1;
        const pto_dur = self.rtt.computePto(self.pto_count);
        self.pto_deadline = now_ts + pto_dur;

        if (self.queueCrypto(.initial, true) catch { self.close(0x01, "CRYPTO retransmission failure"); return; }) return;
        if (self.queueCrypto(.handshake, true) catch { self.close(0x01, "CRYPTO retransmission failure"); return; }) return;
        if (self.queueStream(true) catch { self.close(0x01, "STREAM retransmission failure"); return; }) return;

        // 若处于 established 状态且已就绪 1-RTT，按 RFC 9002 §6.2.4 发送 PING 探针驱动 ACK 与丢包检测
        if (self.state == .established and self.appKeysReady()) {
            var ping_payload: [8]u8 = undefined;
            const ping_len = FrameWriter.writePing(&ping_payload) catch 0;
            if (ping_len > 0) {
                const slot = self.reserveSpace(.app) catch return;
                const tx_pn = self.app_space.next_tx_pn;
                self.app_space.next_tx_pn += 1;
                slot.len = self.protectApp(tx_pn, ping_payload[0..ping_len], &slot.data) catch 0;
                if (slot.len > 0) {
                    slot.pn = tx_pn;
                    slot.tracked = true;
                    slot.space = .app;
                }
            }
        }
    }

    fn onAck(self: *NativeConnection, space: *PnSpace, tracker: *recovery.SentPacketTracker, ack: Frame.AckFrame) !void {
        const intervals = try recovery.decodeAckRanges(ack);
        try space.sent_numbers.validateAck(intervals.slice());
        const ledger_space: retransmit.Space = if (space == &self.initial_space) .initial else if (space == &self.handshake_space) .handshake else .application;
        try self.retransmit_ledger.ackRanges(ledger_space, intervals.slice());
        if (space.largest_acked_pn == null or ack.largest_acknowledged > space.largest_acked_pn.?) {
            space.largest_acked_pn = ack.largest_acknowledged;
        }
        const result = tracker.onAckFrame(ack, self.last_activity_ts, self.rtt.smoothed_rtt);
        for (result.lostPnSlice()) |pn| self.retransmit_ledger.lost(ledger_space, pn);
        self.flushRetransmissions();
        if (self.state == .established) self.flushResponses();
        if (result.rtt_sample) |sample| self.rtt.update(sample, 0);
        if (result.acked_bytes > 0) {
            self.congestion_ctrl.onPacketAcked(result.acked_bytes, self.last_activity_ts, self.rtt.smoothed_rtt);
            self.pto_count = 0;
        }
        if (result.lost_bytes > 0) {
            self.congestion_ctrl.onCongestionEvent(
                self.last_activity_ts,
                result.largest_lost_sent_time_ns orelse self.last_activity_ts,
                self.app_sent.bytes_in_flight,
                result.lost_bytes,
            );
        }
        if (result.acked_packets > 0 or result.lost_packets > 0) {
            if (self.initial_sent.bytes_in_flight == 0 and self.handshake_sent.bytes_in_flight == 0 and self.app_sent.bytes_in_flight == 0) {
                self.pto_deadline = null;
            } else if (result.acked_packets > 0) {
                self.pto_deadline = self.last_activity_ts +| self.rtt.computePto(self.pto_count);
            }
        }
    }

    fn onNewConnectionId(self: *NativeConnection, new_cid: Frame.NewConnectionIdFrame) !void {
        const initial = self.first_client_scid orelse return error.InvalidPeerConnectionId;
        if (initial.len == 0) return error.InvalidPeerConnectionId;
        // Retirement requires retransmittable RETIRE_CONNECTION_ID frames.
        // Do not change the active destination until that path is implemented.
        if (new_cid.retire_prior_to != 0) return error.ConnectionIdRetirementUnsupported;
        const cid = ConnectionId.init(new_cid.connection_id);
        if (new_cid.sequence == 0 or cid.eql(initial)) return error.InvalidPeerConnectionId;
        for (self.peer_cids.items) |existing| {
            const same_cid = existing.cid.eql(cid);
            const same_token = std.mem.eql(u8, &existing.reset_token, &new_cid.reset_token);
            if (existing.sequence == new_cid.sequence) {
                if (!same_cid or !same_token) return error.InvalidPeerConnectionId;
                return;
            }
            if (same_cid or same_token) return error.InvalidPeerConnectionId;
        }
        if (self.peer_cids.items.len + 1 >= self.config.active_connection_id_limit) return error.PeerConnectionIdLimit;
        try self.peer_cids.append(self.allocator, .{ .sequence = new_cid.sequence, .cid = cid, .reset_token = new_cid.reset_token });
    }

    fn onPeerClose(self: *NativeConnection) void {
        self.state = .draining;
        self.draining_deadline = self.last_activity_ts +| (3 *| self.rtt.computePto(0));
        self.pto_deadline = null;
        self.close_pending = false;
        self.retransmit_ledger.discardSpace(.initial);
        self.retransmit_ledger.discardSpace(.handshake);
        self.retransmit_ledger.discardSpace(.application);
        self.tx_head = 0;
        self.tx_tail = 0;
        self.tx_count = 0;
        var responses = self.pending_responses.valueIterator();
        while (responses.next()) |pending| self.allocator.free(pending.bytes);
        self.pending_responses.clearRetainingCapacity();
        self.pending_response_bytes = 0;
    }

    fn queueResponse(self: *NativeConnection, stream_id: i64, bytes: []const u8) !void {
        if (self.pending_responses.contains(stream_id)) return error.ResponseAlreadyQueued;
        if (bytes.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) return error.ResponseTooLarge;
        const owned = try self.allocator.dupe(u8, bytes);
        errdefer self.allocator.free(owned);
        try self.pending_responses.put(self.allocator, stream_id, .{ .bytes = owned });
        self.pending_response_bytes += owned.len;
        self.flushResponses();
    }

    fn flushResponses(self: *NativeConnection) void {
        if (self.state != .established) return;
        while (self.tx_count < MAX_PENDING_TX) {
            var iter = self.pending_responses.iterator();
            const entry = iter.next() orelse return;
            const stream_id = entry.key_ptr.*;
            const pending = entry.value_ptr;
            const remaining = pending.bytes.len - pending.cursor;
            const chunk_len = @min(remaining, 1200);
            self.sendStreamData(stream_id, pending.bytes[pending.cursor .. pending.cursor + chunk_len], pending.cursor + chunk_len == pending.bytes.len) catch |err| {
                std.log.warn("[NATIVE_CONN_TX] sendStreamData failed: {}", .{err});
                return;
            };
            pending.cursor += chunk_len;
            if (pending.cursor == pending.bytes.len) {
                const done = self.pending_responses.fetchRemove(stream_id).?;
                self.pending_response_bytes -= done.value.bytes.len;
                self.allocator.free(done.value.bytes);
            }
        }
    }

    fn tryQueueClose(self: *NativeConnection) void {
        if (!self.close_pending) return;
        if (self.appKeysReady()) {
            const slot = self.reserveSpace(.app) catch return;
            const pn = self.app_space.next_tx_pn;
            slot.len = self.protectApp(pn, self.close_payload[0..self.close_payload_len], &slot.data) catch {
                self.tx_tail = (self.tx_tail + MAX_PENDING_TX - 1) % MAX_PENDING_TX;
                self.tx_count -= 1;
                return;
            };
            self.app_space.next_tx_pn += 1;
            slot.pn = pn;
            slot.tracked = true;
        } else if (self.initial_space.crypto_keys.tx_aead != null) {
            const slot = self.reserveSpace(.initial) catch return;
            const pn = self.initial_space.next_tx_pn;
            slot.len = crypto.protectLongPacket(self.crypto_prov, &self.initial_space.crypto_keys, .initial, packet.QUIC_VERSION_V1, self.dcid, self.scid, &.{}, pn, 2, self.close_payload[0..self.close_payload_len], &slot.data) catch {
                self.tx_tail = (self.tx_tail + MAX_PENDING_TX - 1) % MAX_PENDING_TX;
                self.tx_count -= 1;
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
        if (self.state == .closing or self.state == .draining or self.state == .closed) return;
        self.state = .closing;
        for (0..self.tx_count) |i| {
            const queued = &self.pending_tx[(self.tx_head + i) % MAX_PENDING_TX];
            queued.retransmit_reservation = null;
        }
        self.retransmit_ledger.discardSpace(.initial);
        self.retransmit_ledger.discardSpace(.handshake);
        self.retransmit_ledger.discardSpace(.application);
        self.draining_deadline = self.last_activity_ts +| (3 *| self.rtt.computePto(0));

        self.close_payload_len = FrameWriter.writeConnectionClose(&self.close_payload, false, error_code, 0, reason) catch return;
        self.close_pending = true;
        self.tryQueueClose();
    }

    /// 接收并处理入站 UDP 报文（支持 RFC 9000 §12.2 Coalesced 合并包循环解包）
    pub fn ingestDatagram(self: *NativeConnection, raw_pkt: []u8, now_ts: u64) !void {
        self.last_activity_ts = now_ts;
        self.bytes_received += raw_pkt.len;
        if (raw_pkt.len == 0 or self.state == .closed or self.state == .draining) return;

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

                consumed = switch (lh.packet_type) {
                    .initial => try self.handleInitialPacket(remaining, lh),
                    .handshake => try self.handleHandshakePacket(remaining, lh),
                    .zero_rtt => remaining.len,
                    .retry, .version_negotiation => remaining.len,
                    .one_rtt => unreachable,
                };
            } else {
                consumed = try self.handleShortPacket(remaining);
            }

            if (consumed == 0 or consumed >= remaining.len) break;
            offset += consumed;
        }
        self.flushResponses();
        if (self.state == .established) try self.queueAppAck();
    }

    fn handleInitialPacket(self: *NativeConnection, raw_pkt: []u8, lh: Header.LongHeader) !usize {
        // 解除 Initial 保护
        const unprotect_res = try crypto.unprotectPacket(
            self.crypto_prov,
            &self.initial_space.crypto_keys,
            raw_pkt,
            self.initial_space.largest_rx_pn orelse 0,
            self.scid.len,
            &self.plaintext_scratch,
        );

        // 记下客户端 SCID（对端在此包后指定自己的 SCID 作为后续发包的 DCID）
        if (self.first_client_scid) |first| {
            if (!first.eql(lh.scid)) return error.InvalidInitialSourceConnectionId;
        } else self.first_client_scid = lh.scid;
        if (lh.scid.len > 0) self.dcid = lh.scid;

        const pn = unprotect_res.packet_number;
        if (self.initial_space.largest_rx_pn == null or pn > self.initial_space.largest_rx_pn.?) {
            self.initial_space.largest_rx_pn = pn;
        }
        self.initial_space.ack_needed = true;

        var client_hello_data: ?[]const u8 = null;

        // 遍历载荷帧
        var iter = FrameIterator.init(unprotect_res.payload);
        while (try iter.next()) |f| {
            switch (f) {
                .ack => |af| {
                    try self.onAck(&self.initial_space, &self.initial_sent, af);
                },
                .crypto => |cf| {
                    if (self.tls_prov != null) {
                        if (try self.initial_crypto_rx.append(self.allocator, cf.offset, cf.data, 0x01, MAX_CLIENT_HELLO_BYTES)) |complete| {
                            client_hello_data = complete;
                        }
                    } else if (self.state == .initial) {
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

        // 若收到了 ClientHello，推进握手
        if (client_hello_data) |ch| if (self.state == .initial) {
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
        self.state = .handshaking;
        self.flushCrypto();
    }

    fn flushRetransmissions(self: *NativeConnection) void {
        self.flushCrypto();
        if (self.state != .established) return;
        self.queueConnectionCredit() catch { self.close(0x01, "flow control update failure"); return; };
        self.queueStreamCredits() catch { self.close(0x01, "flow control update failure"); return; };
        while (self.queueStream(false) catch { self.close(0x01, "STREAM retransmission failure"); return; }) {}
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
        if (self.state != .established or !self.appKeysReady() or self.tx_count == MAX_PENDING_TX or !self.trackerHasCapacity(.app, 1)) return false;
        const range = self.retransmit_ledger.select(.application, probe) orelse return false;
        try self.queueStreamRange(range.id, probe);
        return true;
    }

    fn queueStreamRange(self: *NativeConnection, id: retransmit.RangeId, probe: bool) !void {
        const pn = self.app_space.next_tx_pn;
        const reservation = try self.retransmit_ledger.reserve(id, .application, pn, probe);
        errdefer self.retransmit_ledger.cancel(reservation) catch {};
        var data: [1200]u8 = undefined;
        const snapshot = try self.retransmit_ledger.copyPayload(reservation, &data);
        var payload: [1400]u8 = undefined;
        var pos: usize = 0;
        const include_ack = self.app_space.ack_needed and self.app_space.largest_rx_pn != null;
        if (include_ack) pos += try FrameWriter.writeAck(payload[pos..], self.app_space.largest_rx_pn.?, 0, 0);
        pos += switch (snapshot.kind) {
            .stream => |stream| try FrameWriter.writeStream(payload[pos..], @intCast(stream.id), snapshot.offset, data[0..snapshot.len], stream.fin),
            .max_data => |credit| try FrameWriter.writeMaxData(payload[pos..], credit.maximum),
            .max_stream_data => |credit| try FrameWriter.writeMaxStreamData(payload[pos..], @intCast(credit.id), credit.maximum),
            else => return error.InvalidRangeKind,
        };
        var wire: [1500]u8 = undefined;
        const wire_len = try self.protectApp(pn, payload[0..pos], &wire);
        const slot = try self.reserveSpace(.app);
        @memcpy(slot.data[0..wire_len], wire[0..wire_len]);
        slot.len = wire_len;
        slot.pn = pn;
        slot.tracked = true;
        slot.retransmit_reservation = reservation;
        self.app_space.next_tx_pn += 1;
        if (include_ack) self.app_space.ack_needed = false;
    }

    fn flushCrypto(self: *NativeConnection) void {
        for ([_]retransmit.Space{ .initial, .handshake }) |space| {
            while (self.queueCrypto(space, false) catch { self.close(0x01, "CRYPTO retransmission failure"); return; }) {}
        }
    }

    fn queueCrypto(self: *NativeConnection, space: retransmit.Space, probe: bool) !bool {
        if (self.state == .closing or self.state == .draining or self.state == .closed) return false;
        const tx_space: TxSpace = switch (space) { .initial => .initial, .handshake => .handshake, .application => return false };
        const pn_space = switch (space) { .initial => &self.initial_space, .handshake => &self.handshake_space, .application => unreachable };
        if (pn_space.crypto_keys.tx_aead == null or self.tx_count == MAX_PENDING_TX or !self.trackerHasCapacity(tx_space, 1)) return false;
        const range = self.retransmit_ledger.select(space, probe) orelse return false;
        const pn = pn_space.next_tx_pn;
        const reservation = try self.retransmit_ledger.reserve(range.id, space, pn, probe);
        errdefer self.retransmit_ledger.cancel(reservation) catch {};
        var data: [1200]u8 = undefined;
        const snapshot = try self.retransmit_ledger.copyPayload(reservation, &data);
        var payload: [1200]u8 = undefined;
        var pos: usize = 0;
        const include_ack = space == .initial and pn_space.ack_needed and pn_space.largest_rx_pn != null;
        if (include_ack) pos += try FrameWriter.writeAck(payload[pos..], pn_space.largest_rx_pn.?, 0, 0);
        pos += try FrameWriter.writeCrypto(payload[pos..], snapshot.offset, data[0..snapshot.len]);
        if (space == .initial) {
            // At this size the QUIC length field takes two bytes. Include the
            // complete long header, two-byte PN and 16-byte AEAD tag when
            // padding the UDP datagram to 1200 bytes.
            const overhead = 28 + @as(usize, self.dcid.len) + @as(usize, self.scid.len);
            const min_payload = 1200 - overhead;
            if (pos < min_payload) pos += try FrameWriter.writePadding(payload[pos..], min_payload - pos);
        }
        var wire: [1500]u8 = undefined;
        const wire_len = try crypto.protectLongPacket(self.crypto_prov, &pn_space.crypto_keys, if (space == .initial) .initial else .handshake, packet.QUIC_VERSION_V1, self.dcid, self.scid, &.{}, pn, 2, payload[0..pos], &wire);
        const slot = try self.reserveSpace(tx_space);
        @memcpy(slot.data[0..wire_len], wire[0..wire_len]);
        slot.len = wire_len;
        slot.pn = pn;
        slot.space = tx_space;
        slot.tracked = true;
        slot.retransmit_reservation = reservation;
        pn_space.next_tx_pn += 1;
        if (include_ack) pn_space.ack_needed = false;
        return true;
    }

    fn handleHandshakePacket(self: *NativeConnection, raw_pkt: []u8, lh: Header.LongHeader) !usize {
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

        const pn = unprotect_res.packet_number;
        if (self.handshake_space.largest_rx_pn == null or pn > self.handshake_space.largest_rx_pn.?) {
            self.handshake_space.largest_rx_pn = pn;
        }
        self.handshake_space.ack_needed = true;

        var client_finished_data: ?[]const u8 = null;

        var iter = FrameIterator.init(unprotect_res.payload);
        while (try iter.next()) |f| {
            switch (f) {
                .ack => |af| {
                    try self.onAck(&self.handshake_space, &self.handshake_sent, af);
                },
                .crypto => |cf| {
                    if (self.tls_prov != null) {
                        if (try self.handshake_crypto_rx.append(self.allocator, cf.offset, cf.data, 0x14, MAX_CLIENT_FINISHED_BYTES)) |complete| {
                            client_finished_data = complete;
                        }
                    } else if (self.state != .established) {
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

        // 处理客户端 Finished
        if (client_finished_data) |cf_data| {
            if (self.state == .established) return unprotect_res.consumed_bytes;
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
            self.state = .established;

            // 握手完成：发送 HANDSHAKE_DONE (RFC 9000 §19.20)
            if (self.appKeysReady()) {
                try self.queueHandshakeAck();
                var done_payload: [32]u8 = undefined;
                var dpos: usize = 0;
                dpos += try FrameWriter.writeHandshakeDone(done_payload[dpos..]);

                const done_slot = try self.reserveSpace(.app);
                const tx_pn = self.app_space.next_tx_pn;
                self.app_space.next_tx_pn += 1;

                done_slot.len = try self.protectApp(tx_pn, done_payload[0..dpos], &done_slot.data);
                done_slot.pn = tx_pn;
                done_slot.tracked = true;
                done_slot.space = .app;

                // 发送服务端 HTTP/3 控制流初始序列 (Stream Type 0x00 + SETTINGS 帧, RFC 9114 §6.2.1 / §7.2.4)
                // 服务端发起的单向流 stream_id = 3 (0b11)
                var ctrl_buf = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                defer ctrl_buf.deinit(self.allocator);
                if (http3_server.encodeControlStreamInit(&ctrl_buf, self.allocator)) {
                    _ = self.sendStreamData(3, ctrl_buf.items, false) catch {};
                } else |_| {}
            }
        }
        return unprotect_res.consumed_bytes;
    }

    /// 发送 1-RTT 流数据报文（支持自动分块 Packetization 与流控校验）
    pub fn sendStreamData(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) !void {
        if (self.state != .established or !self.appKeysReady()) return error.KeyNotAvailable;
        if (stream_id < 0 or stream_id > (1 << 62) - 1) return error.InvalidStreamId;
        if (self.stream_tx_finished.contains(stream_id)) return error.StreamAlreadyFinished;
        const chunk_size: usize = 1200;
        const needed = if (data.len == 0) @as(usize, @intFromBool(fin)) else 1 + (data.len - 1) / chunk_size;
        if (needed == 0) return;
        if (needed > MAX_PENDING_TX - self.tx_count or !self.trackerHasCapacity(.app, needed) or !self.retransmit_ledger.canAddAndReserve(needed, data.len)) return error.WouldBlock;
        if (data.len > self.max_data_remote -| self.data_sent) return error.StreamLimitReached;
        const stream_type = stream_mod.StreamType.fromId(stream_id);
        if (stream_type == .server_bidi and @as(u64, @intCast(@divTrunc(stream_id, 4))) >= self.max_streams_remote_bidi) return error.StreamLimitReached;
        if (stream_type == .server_uni and @as(u64, @intCast(@divTrunc(stream_id, 4))) >= self.max_streams_remote_uni) return error.StreamLimitReached;
        const initial_limit = switch (stream_type) {
            .client_bidi => self.max_stream_data_remote_bidi_local,
            .server_bidi => self.max_stream_data_remote_bidi_remote,
            .server_uni => self.max_stream_data_remote_uni,
            .client_uni => return error.StreamDirectionViolation,
        };
        const stream_limit = self.stream_tx_limits.get(stream_id) orelse initial_limit;
        const stream_offset = self.stream_tx_offsets.get(stream_id) orelse 0;
        if (data.len > stream_limit -| stream_offset or data.len > ((@as(u64, 1) << 62) - 1) -| stream_offset) return error.StreamLimitReached;

        const offset_entry = try self.stream_tx_offsets.getOrPut(self.allocator, stream_id);
        if (!offset_entry.found_existing) offset_entry.value_ptr.* = 0;
        errdefer if (!offset_entry.found_existing) { _ = self.stream_tx_offsets.remove(stream_id); };
        if (fin) try self.stream_tx_finished.put(self.allocator, stream_id, {});
        errdefer if (fin) { _ = self.stream_tx_finished.remove(stream_id); };

        var added: [MAX_PENDING_TX]retransmit.RangeId = undefined;
        var added_count: usize = 0;
        errdefer for (added[0..added_count]) |id| self.retransmit_ledger.removeUnsent(id) catch unreachable;
        var offset: usize = 0;
        while (added_count < needed) {
            const end = @min(offset + chunk_size, data.len);
            const id = self.retransmit_ledger.add(.{ .stream = .{ .id = @intCast(stream_id), .fin = fin and end == data.len } }, .application, stream_offset + offset, data[offset..end]) catch |err| switch (err) {
                error.RangeLimit, error.PayloadLimit => return error.WouldBlock,
                else => return err,
            };
            added[added_count] = id;
            added_count += 1;
            offset = end;
        }
        const old_tail = self.tx_tail;
        const old_count = self.tx_count;
        const old_pn = self.app_space.next_tx_pn;
        const old_ack = self.app_space.ack_needed;
        errdefer {
            for (old_count..self.tx_count) |i| {
                const queued = &self.pending_tx[(self.tx_head + i) % MAX_PENDING_TX];
                if (queued.retransmit_reservation) |reservation| self.retransmit_ledger.cancel(reservation) catch unreachable;
            }
            self.tx_tail = old_tail;
            self.tx_count = old_count;
            self.app_space.next_tx_pn = old_pn;
            self.app_space.ack_needed = old_ack;
        }
        for (added[0..added_count]) |id| self.queueStreamRange(id, false) catch |err| switch (err) {
            error.CopyLimit, error.WouldBlock => return error.WouldBlock,
            else => return err,
        };
        if (self.streams.get(stream_id) == null) {
            const new_stream = try Stream.init(self.allocator, stream_id);
            errdefer new_stream.deinit();
            try self.streams.put(self.allocator, stream_id, new_stream);
        }
        offset_entry.value_ptr.* = stream_offset + data.len;
        self.data_sent += data.len;
    }

    fn handleShortPacket(self: *NativeConnection, raw_pkt: []u8) !usize {
        if (self.app_key_update == null and self.app_space.crypto_keys.rx_aead == null) return error.KeyNotAvailable;
        const old_phase = if (self.app_key_update) |*ku| ku.rx_phase else false;

        const unprotect_res = if (self.app_key_update) |*ku|
            try ku.unprotect(raw_pkt, self.app_space.largest_rx_pn orelse 0, self.scid.len, &self.plaintext_scratch)
        else
            try crypto.unprotectPacket(self.crypto_prov, &self.app_space.crypto_keys, raw_pkt, self.app_space.largest_rx_pn orelse 0, self.scid.len, &self.plaintext_scratch);
        if (self.app_key_update) |*ku| {
            if (ku.rx_phase != old_phase) self.old_key_deadline = self.last_activity_ts +| (3 *| self.rtt.computePto(0));
        }

        const pn = unprotect_res.packet_number;
        if (self.app_space.largest_rx_pn == null or pn > self.app_space.largest_rx_pn.?) {
            self.app_space.largest_rx_pn = pn;
        }
        var iter = FrameIterator.init(unprotect_res.payload);
        while (try iter.next()) |f| {
            switch (f) {
                .ack, .padding, .connection_close => {},
                else => self.app_space.ack_needed = true,
            }
            switch (f) {
                .ack => |af| {
                    try self.onAck(&self.app_space, &self.app_sent, af);
                },
                .max_data => |limit| self.max_data_remote = @max(self.max_data_remote, limit),
                .max_stream_data => |credit| {
                    const old = self.stream_tx_limits.get(credit.stream_id) orelse switch (stream_mod.StreamType.fromId(credit.stream_id)) {
                        .client_bidi => self.max_stream_data_remote_bidi_local,
                        .server_bidi => self.max_stream_data_remote_bidi_remote,
                        .server_uni => self.max_stream_data_remote_uni,
                        .client_uni => 0,
                    };
                    if (credit.max_data > old) try self.stream_tx_limits.put(self.allocator, credit.stream_id, credit.max_data);
                },
                .max_streams => |credit| {
                    if (credit.is_bidi) self.max_streams_remote_bidi = @max(self.max_streams_remote_bidi, credit.max_streams)
                    else self.max_streams_remote_uni = @max(self.max_streams_remote_uni, credit.max_streams);
                },
                .new_connection_id => |cid| try self.onNewConnectionId(cid),
                .retire_connection_id => return error.ConnectionIdRetirementUnsupported,
                .stream => |sf| {
                    var st = self.streams.get(sf.stream_id);
                    if (st == null) {
                        const new_stream = try Stream.init(self.allocator, sf.stream_id);
                        errdefer new_stream.deinit();
                        try new_stream.configureRxFlowControl(transport_params.native_initial_max_stream_data, transport_params.native_initial_max_stream_data);
                        try self.streams.put(self.allocator, sf.stream_id, new_stream);
                        st = new_stream;
                    }
                    const delta = try st.?.previewRxFlowControlDelta(sf.offset, sf.data.len, sf.fin);
                    if (delta > self.max_data_local -| self.data_received) return error.FlowControlViolation;
                    _ = try st.?.ingestRxDataAtOffset(sf.offset, sf.data, sf.fin);
                    self.data_received += delta;

                    // 流类型分派 (RFC 9000 §2.1 & RFC 9114 §6.2)
                    const is_uni = (sf.stream_id & 0x02) != 0;
                    if (is_uni) {
                        // 客户端发起的单向控制流 (如 stream_id = 2)：解析对端 SETTINGS
                        const rx_bytes = st.?.getRxData();
                        if (rx_bytes.len > 0 and rx_bytes[0] == 0x00) {
                            _ = http3_server.parsePeerControlStream(rx_bytes, &self.peer_settings);
                        }
                    } else {
                        // 客户端发起的双向业务请求流 (stream_id = 0, 4, 8...)
                        if (!st.?.response_sent and (st.?.fin_received or st.?.getRxData().len > 0)) {
                            var h3_h = h3_adapter.NativeH3Handler.init(self.allocator);
                            var dispatched = false;
                            const req_res = h3_h.tryProcessRequest(st.?);
                            if (req_res) |req_val| {
                                if (req_val) |r| {
                                    var req = r;
                                    defer req.deinit(self.allocator);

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

                                    var resp_arr = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                                    defer resp_arr.deinit(self.allocator);
                                    const h3_res = http3_server.Response{
                                        .status = resp_status,
                                        .headers = resp_headers,
                                        .body = resp_body,
                                    };
                                    try http3_server.encodeResponse(h3_res, &resp_arr, self.allocator);
                                    try self.queueResponse(sf.stream_id, resp_arr.items);
                                    st.?.response_sent = true;
                                    dispatched = true;
                                }
                            } else |err| {
                                std.log.debug("tryProcessRequest err: {}", .{err});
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

test "handshake ACK is sent in handshake packet number space" {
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

test "peer connection IDs are bounded and duplicate frames are idempotent" {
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
    try testing.expectError(error.ConnectionIdRetirementUnsupported, conn.onNewConnectionId(conflicting));
    try testing.expect(conn.dcid.eql(ConnectionId.init("original")));
}

// ============================================================================
// 单元测试：首包握手闭环与状态推进
// ============================================================================

test "NativeConnection Client Initial ingestion produces Server Initial response" {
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

    try testing.expectEqual(ConnectionState.initial, conn.state);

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

    // 验证状态推进至 handshaking
    try testing.expectEqual(ConnectionState.handshaking, conn.state);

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

test "NativeConnection Coalesced Packet, Steady-State ACK & PTO Probe & CONNECTION_CLOSE" {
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
    try testing.expect(conn.bytes_received == 1200);
    try testing.expect(conn.tx_count > 0);

    // 2. 测试稳态 1-RTT ACK 进数据路径更新 RTT 与 PTO
    conn.state = .established;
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
    conn.app_sent.onPacketSent(.{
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
    const prev_tx_count = conn.tx_count;
    conn.handleTimeout(1050);
    try testing.expect(conn.tx_count == prev_tx_count + 1);

    // 4. 验证本地主动 CONNECTION_CLOSE 进入 closing
    conn.close(0x0a, "Test Close");
    try testing.expectEqual(ConnectionState.closing, conn.state);
    try testing.expect(conn.draining_deadline != null);
}

test "NativeConnection Large Data Packetizer, HTTP3 Uni Control Stream & Congestion Event" {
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

    conn.state = .established;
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
    try testing.expect(conn.tx_count >= 3);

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
        conn.app_sent.onPacketSent(.{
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

test "pending queue never overwrites and local close waits for capacity" {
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
    try testing.expectEqual(ConnectionState.closing, conn.state);
    try testing.expect(conn.close_pending);
    try testing.expectEqual(@as(usize, MAX_PENDING_TX), conn.tx_count);
    _ = conn.popPendingTx();
    try testing.expect(!conn.close_pending);
    try testing.expectEqual(@as(usize, MAX_PENDING_TX), conn.tx_count);
    conn.onPeerClose();
    try testing.expectEqual(ConnectionState.draining, conn.state);
    try testing.expectEqual(@as(usize, 0), conn.tx_count);
    try testing.expectEqual(@as(?u64, null), conn.pto_deadline);
}

test "HTTP3 response remains owned across queue refill" {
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
    conn.state = .established;
    const body = try testing.allocator.alloc(u8, 11 * 1200);
    defer testing.allocator.free(body);
    @memset(body, 'x');
    try conn.queueResponse(0, body);
    try testing.expectEqual(@as(usize, MAX_PENDING_TX), conn.tx_count);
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

test "CRYPTO message reassembles out of order and rejects conflicting replay" {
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

test "CRYPTO message enforces declared length and level type" {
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

test "encrypted Initial CRYPTO fragments call TLS provider once" {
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
            var wire: [256]u8 = undefined;
            const len = try crypto.protectLongPacket(prov, keys, .initial, packet.QUIC_VERSION_V1, dcid, scid, &.{}, pn, 2, payload[0..pos], &wire);
            try conn.ingestDatagram(wire[0..len], 1000 + pn);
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
    try testing.expectEqual(ConnectionState.handshaking, conn.state);
    try Send.fragment(conn, &client_keys, prov, dcid, scid, 3, 6, message[6..]);
    try testing.expectEqual(@as(usize, 1), mock.calls);
    conn.deinit();
    try testing.expectEqual(@as(usize, 1), mock.frees);
}

test "CRYPTO loss retransmits with a new packet number and late ACK retires it" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server01"), ConnectionId.init("client01"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 100, .cubic);
    defer conn.deinit();
    conn.state = .handshaking;
    _ = try conn.retransmit_ledger.add(.{ .crypto = {} }, .initial, 0, "hello");
    conn.flushCrypto();
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
    try testing.expectEqual(@as(u64, 0), conn.peekPendingTx().?.pn);
    conn.consumePendingTxAt(100);
    try testing.expect(conn.retransmit_ledger.select(.initial, false) == null);
    try testing.expectError(error.AckOfUnsentPacket, conn.onAck(&conn.initial_space, &conn.initial_sent, .{ .largest_acknowledged = 3, .ack_delay = 0, .first_ack_range = 0 }));
    for (1..4) |pn| try conn.initial_space.sent_numbers.record(pn);
    conn.initial_space.next_tx_pn = 4;
    conn.initial_sent.onPacketSent(.{ .packet_number = 3, .time_sent_ns = 110, .bytes_sent = 10 });
    conn.last_activity_ts = 120;
    try conn.onAck(&conn.initial_space, &conn.initial_sent, .{ .largest_acknowledged = 3, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
    try testing.expectEqual(@as(u64, 4), conn.peekPendingTx().?.pn);
    try conn.onAck(&conn.initial_space, &conn.initial_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
    conn.consumePendingTxAt(130);
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}

test "CRYPTO PTO copies an in-flight range and queue saturation defers it" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server02"), ConnectionId.init("client02"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 100, .cubic);
    defer conn.deinit();
    conn.state = .handshaking;
    _ = try conn.retransmit_ledger.add(.{ .crypto = {} }, .initial, 0, "hello");
    conn.flushCrypto();
    try testing.expectEqual(@as(usize, 1200), conn.peekPendingTx().?.len);
    conn.consumePendingTxAt(100);
    for (0..MAX_PENDING_TX) |i| {
        const slot = try conn.reservePendingTxSlot();
        slot.pn = @intCast(i);
    }
    conn.handleTimeout(200);
    try testing.expectEqual(@as(usize, MAX_PENDING_TX), conn.tx_count);
    // Drop the synthetic queue without sending it; the in-flight range remains.
    conn.tx_count = 0;
    conn.tx_head = 0;
    conn.tx_tail = 0;
    conn.handleTimeout(300);
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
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

test "CRYPTO capacity failure and close release queued reservations" {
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
    try testing.expectEqual(ConnectionState.closing, conn.state);
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}

test "CRYPTO copy exhaustion closes instead of stalling" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try NativeConnection.init(testing.allocator, ConnectionId.init("server04"), ConnectionId.init("client04"), .{ .ip = 0x7f000001, .port = 443 }, provider.provider(), null, null, 100, .cubic);
    defer conn.deinit();
    conn.retransmit_ledger.deinit();
    conn.retransmit_ledger = try retransmit.Ledger.init(testing.allocator, 1, 1, 1024);
    conn.state = .handshaking;
    _ = try conn.retransmit_ledger.add(.{ .crypto = {} }, .initial, 0, "hello");
    conn.flushCrypto();
    conn.consumePendingTxAt(100);
    conn.handleTimeout(200);
    try testing.expectEqual(ConnectionState.closing, conn.state);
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
    conn.state = .established;
    return conn;
}

test "H3 request is dispatched and consumed only after contiguous FIN" {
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

test "application ACK is emitted for data but does not acknowledge an ACK" {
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
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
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
    try testing.expectEqual(@as(usize, 0), conn.tx_count);
}

test "consumed connection credit is sent and survives a lost update" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    const window = transport_params.native_initial_max_data;
    conn.data_consumed = window / 2;
    conn.flushRetransmissions();
    try testing.expectEqual(@as(u64, window + window / 2), conn.max_data_local);
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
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

test "connection credit retries after ledger backpressure clears" {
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
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
}

test "stream credit waits for application consumption and retries on backpressure" {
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

test "STREAM loss and late ACK preserve offsets and release reservation" {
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
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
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

test "STREAM admission rolls back allocation failure and enforces capacity" {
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
    try testing.expectEqual(@as(usize, 0), conn.tx_count);
    conn.retransmit_ledger.allocator = testing.allocator;
    conn.retransmit_ledger.max_payload_bytes = 1200;
    try testing.expectError(error.WouldBlock, conn.sendStreamData(0, &body, true));
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
    try testing.expect(conn.stream_tx_offsets.get(0) == null);
}

test "STREAM FIN-only PTO and close cleanup" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    try conn.sendStreamData(0, "", true);
    try testing.expectError(error.StreamAlreadyFinished, conn.sendStreamData(0, "", true));
    conn.consumePendingTxAt(100);
    conn.handleTimeout(200);
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
    try testing.expectEqual(@as(u64, 1), conn.peekPendingTx().?.pn);
    try testing.expectEqual(@as(u64, 0), conn.data_sent);
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    conn.consumePendingTxAt(201);
    try testing.expect(conn.retransmit_ledger.select(.application, true) == null);
    try conn.sendStreamData(4, "pending", false);
    conn.close(0, "done");
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}

test "STREAM packet construction failure rolls back every accepted resource" {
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
    try testing.expectEqual(@as(usize, 0), conn.tx_count);
    try testing.expectEqual(@as(u64, 0), conn.app_space.next_tx_pn);
    try testing.expect(conn.app_space.ack_needed);
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
    try testing.expectEqual(@as(u64, 0), conn.data_sent);
    try testing.expect(conn.stream_tx_offsets.get(0) == null);
    try testing.expect(!conn.stream_tx_finished.contains(0));
}

test "STREAM uncommitted packet cannot be acknowledged and queue full is backpressure" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    for (0..MAX_PENDING_TX) |i| try conn.sendStreamData(@intCast(i * 4), "x", false);
    try testing.expectError(error.WouldBlock, conn.sendStreamData(40, "x", true));
    try testing.expect(conn.stream_tx_offsets.get(40) == null);
    conn.consumePendingTxAt(100);
    try testing.expectError(error.AckOfUnsentPacket, conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 1, .ack_delay = 0, .first_ack_range = 0 }));
    try testing.expectEqual(@as(usize, MAX_PENDING_TX), conn.retransmit_ledger.payload_bytes);
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expectEqual(@as(usize, MAX_PENDING_TX - 1), conn.retransmit_ledger.payload_bytes);
    conn.onPeerClose();
    try testing.expectEqual(@as(usize, 0), conn.retransmit_ledger.payload_bytes);
}
