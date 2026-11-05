// engine/native/engine.zig
// Native QUIC 传输引擎（纯 Zig 实现，零 C 依赖）
//
// 架构职责：
//   - 实现 QuicEngineV2 抽象契约
//   - 维护本 Worker 拥有的 QUIC 连接表 (Connection Registry)
//   - 调度数据报入站 (ingestBatch) 与出站 (pollTransmit)
//   - 精确驱动单调时钟超时 (nextDeadline / onTimeout)
//   - 承载 RFC 9000/9001/9002 纯 Zig 状态机

const std = @import("std");
const trait = @import("../trait.zig");
const cp = @import("../../crypto_provider.zig");
const tp = @import("../../tls_provider.zig");
const trans_p = @import("../../transport_provider.zig");
const config_mod = @import("../../config.zig");
const QuicConfig = config_mod.QuicConfig;
const http3_server = @import("../../http3/server.zig");

pub const packet = @import("packet.zig");
pub const frame = @import("frame.zig");
pub const crypto = @import("crypto.zig");
pub const connection = @import("connection.zig");
const transport_params = @import("transport_params.zig");

pub const NativeConnection = connection.NativeConnection;
pub const ConnectionState = connection.ConnectionState;
pub const Http3Dispatcher = connection.Http3Dispatcher;

pub const NativeQuicEngine = struct {
    allocator: std.mem.Allocator,
    config: QuicConfig,
    default_crypto: ?cp.DefaultCryptoProvider = null,
    crypto_prov: cp.CryptoProvider,
    tls_prov: ?tp.TlsHandshakeProvider = null,
    http3_dispatcher: ?Http3Dispatcher = null,

    // 连接表（支持 ConnectionIdWyhash）
    connections: std.HashMap(trait.ConnectionId, *NativeConnection, trait.ConnectionIdContext, std.hash_map.default_max_load_percentage),
    active_conns: std.ArrayListUnmanaged(*NativeConnection) = .{ .items = &.{}, .capacity = 0 },
    tx_pending_conns: std.ArrayListUnmanaged(*NativeConnection) = .{ .items = &.{}, .capacity = 0 },
    // pollTransmit borrows queued packets until onTxCommitted reports the
    // accepted prefix. Keep the connection for each offered datagram.
    tx_offered: [256]*NativeConnection = undefined,
    tx_offered_count: usize = 0,
    rotate_idx: usize = 0,

    cached_ts: u64 = 0,
    earliest_expiry: u64 = std.math.maxInt(u64),
    draining: bool = false,
    packets_ingested: u64 = 0,
    packets_sent: u64 = 0,
    next_scid_seq: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, cfg: QuicConfig) !*NativeQuicEngine {
        return initWithProviders(allocator, cfg, null, null);
    }

    pub fn initWithProviders(
        allocator: std.mem.Allocator,
        cfg: QuicConfig,
        custom_crypto: ?cp.CryptoProvider,
        tls_prov: ?tp.TlsHandshakeProvider,
    ) !*NativeQuicEngine {
        const self = try allocator.create(NativeQuicEngine);
        self.* = .{
            .allocator = allocator,
            .config = cfg,
            .connections = std.HashMap(trait.ConnectionId, *NativeConnection, trait.ConnectionIdContext, std.hash_map.default_max_load_percentage).init(allocator),
            .active_conns = .{ .items = &.{}, .capacity = 0 },
            .tx_pending_conns = .{ .items = &.{}, .capacity = 0 },
            .tls_prov = tls_prov,
            .crypto_prov = undefined,
        };

        if (custom_crypto) |c| {
            self.crypto_prov = c;
        } else {
            self.default_crypto = cp.DefaultCryptoProvider.init(allocator);
            self.crypto_prov = self.default_crypto.?.provider();
        }

        return self;
    }

    pub fn deinit(self: *NativeQuicEngine) void {
        var it = self.connections.iterator();
        // 因为同一连接可能通过 SCID 和 Initial DCID 两个 key 索引，避免重复 deinit
        var deinit_set = std.AutoHashMap(*NativeConnection, void).init(self.allocator);
        defer deinit_set.deinit();

        while (it.next()) |entry| {
            const conn = entry.value_ptr.*;
            if (!deinit_set.contains(conn)) {
                deinit_set.put(conn, {}) catch {};
                conn.deinit();
            }
        }
        self.connections.deinit();
        self.active_conns.deinit(self.allocator);
        self.tx_pending_conns.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn quicEngineV2(self: *NativeQuicEngine) trait.QuicEngineV2 {
        return .{
            .ptr = self,
            .vtable = &.{
                .deinit = v2Deinit,
                .ingestBatch = v2IngestBatch,
                .pollTransmit = v2PollTransmit,
                .onTxCommitted = v2OnTxCommitted,
                .nextDeadline = v2NextDeadline,
                .onTimeout = v2OnTimeout,
                .streamWrite = v2StreamWrite,
                .beginDrain = v2BeginDrain,
            },
        };
    }

    fn generateServerScid(self: *NativeQuicEngine) trait.ConnectionId {
        var cid_bytes: [8]u8 = undefined;
        cid_bytes[0] = self.config.worker_id;
        self.next_scid_seq +%= 1;
        var seq_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_buf, self.next_scid_seq, .big);
        @memcpy(cid_bytes[1..8], seq_buf[1..8]);
        return trait.ConnectionId.init(&cid_bytes);
    }

    fn v2Deinit(ctx: *anyopaque) void {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        self.deinit();
    }

    fn v2IngestBatch(ctx: *anyopaque, dgrams: []const trans_p.UdpDatagram, now_ts: u64) anyerror!u32 {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        // The caller must resolve the offered TX prefix before an RX callback
        // can close/drain and invalidate the queued packets being offered.
        if (self.tx_offered_count != 0) return error.PendingTransmitCommit;
        self.cached_ts = now_ts;
        var processed: u32 = 0;
        for (dgrams) |dgram| {
            if (dgram.data.len == 0) continue;

            const is_long = packet.Header.isLongHeader(dgram.data[0]);
            if (is_long) {
                const hdr_res = packet.Header.parseRaw(dgram.data, self.config.max_connection_id_length) catch {
                    continue;
                };
                const lh = hdr_res.long_header;

                var conn_opt = self.connections.get(lh.dcid);
                if (conn_opt == null and lh.packet_type == .initial) {
                    if (self.draining) continue;
                    // 首包 Client Initial：创建新 NativeConnection
                    const server_scid = self.generateServerScid();
                    const new_conn = try NativeConnection.init(
                        self.allocator,
                        server_scid,
                        lh.dcid,
                        dgram.toRemoteAddr(),
                        self.crypto_prov,
                        self.tls_prov,
                        self.http3_dispatcher,
                        now_ts,
                        self.config.congestion_control,
                    );
                    new_conn.config = self.config;
                    // Seed RFC 9000 §4.6 runtime stream credit from the advertised
                    // transport params so completed streams can re-open the window.
                    const h3_limits = transport_params.nativeStreamLimits(self.config);
                    new_conn.max_streams_sent_bidi = h3_limits.bidi;
                    new_conn.max_streams_sent_uni = h3_limits.uni;

                    // 注册路由表：按 Server SCID 与客户端指定 Initial DCID 双向索引
                    try self.connections.put(server_scid, new_conn);
                    try self.connections.put(lh.dcid, new_conn);
                    try self.active_conns.append(self.allocator, new_conn);

                    conn_opt = new_conn;
                }

                if (conn_opt) |conn| {
                    const len = @min(dgram.data.len, conn.rx_scratch.len);
                    @memcpy(conn.rx_scratch[0..len], dgram.data[0..len]);

                    conn.ingestDatagram(conn.rx_scratch[0..len], now_ts) catch |err| {
                        std.log.warn("ingestDatagram failed: {}", .{err});
                        closeForIngestError(conn, err);
                    };
                    if (conn.pto_deadline) |dl| {
                        self.earliest_expiry = @min(self.earliest_expiry, dl);
                    }
                    if (conn.draining_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                    if (conn.old_key_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                    if (conn.tx_count > 0) {
                        self.markTxPending(conn);
                    }
                    self.packets_ingested += 1;
                    processed += 1;
                }
            } else {
                // Short Header
                if (dgram.data.len <= self.config.max_connection_id_length) {
                    continue;
                }
                const dcid_slice = dgram.data[1 .. 1 + self.config.max_connection_id_length];
                const dcid = trait.ConnectionId.init(dcid_slice);

                if (self.connections.get(dcid)) |conn| {
                    const len = @min(dgram.data.len, conn.rx_scratch.len);
                    @memcpy(conn.rx_scratch[0..len], dgram.data[0..len]);

                    conn.ingestDatagram(conn.rx_scratch[0..len], now_ts) catch |err| {
                        std.log.warn("ingestDatagram short packet failed: {}", .{err});
                        closeForIngestError(conn, err);
                    };
                    if (conn.pto_deadline) |dl| {
                        self.earliest_expiry = @min(self.earliest_expiry, dl);
                    }
                    if (conn.draining_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                    if (conn.old_key_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                    if (conn.tx_count > 0) {
                        self.markTxPending(conn);
                    }
                    self.packets_ingested += 1;
                    processed += 1;
                }
            }
        }
        return processed;
    }

    fn closeForIngestError(conn: *NativeConnection, err: anyerror) void {
        switch (err) {
            error.FlowControlViolation => conn.close(0x03, "flow control violation"),
            error.FinalSizeViolation => conn.close(0x06, "final size violation"),
            error.InvalidConnectionIdFrame => conn.close(0x07, "invalid connection ID frame"),
            error.PeerConnectionIdLimit => conn.close(0x09, "connection ID limit"),
            error.InvalidPeerConnectionId, error.InvalidFrameForPacketType, error.AckOfUnsentPacket => conn.close(0x0a, "protocol violation"),
            error.InvalidAckRange => conn.close(0x07, "invalid ACK frame"),
            error.InvalidStreamState => conn.close(0x05, "invalid stream state"),
            error.StreamLimitViolation => conn.close(0x04, "stream limit exceeded"),
            error.ConnectionIdRetirementUnsupported => conn.close(0x01, "connection ID retirement unavailable"),
            error.ConnectionIdRetirementPendingTx => conn.abortCidRetirement(),
            error.RangeLimit, error.PayloadLimit, error.IdExhausted, error.OutOfMemory, error.StreamStateCapacity => conn.close(0x01, "connection resource exhausted"),
            else => {},
        }
    }

    fn v2PollTransmit(ctx: *anyopaque, out_dgrams: []trait.TransmitDatagram, now_ts: u64) u32 {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        self.cached_ts = now_ts;
        if (self.tx_pending_conns.items.len == 0 or out_dgrams.len == 0 or self.tx_offered_count != 0) return 0;

        var out_count: u32 = 0;
        for (self.tx_pending_conns.items) |conn| {
            // 本轮已预派发（尚未 commit）的在途字节，批量派发需按 RFC 9002 §7
            // 拥塞窗口做整批预算，避免单批突破 cwnd。
            var offered_inflight = conn.app_sent.bytes_in_flight;
            var packet_idx: usize = 0;
            while (packet_idx < conn.tx_count and out_count < out_dgrams.len and out_count < self.tx_offered.len) : (packet_idx += 1) {
                if (!conn.canOfferPending(packet_idx)) {
                    conn.close(0x01, "packet number history exhausted");
                    break;
                }
                const pkt = &conn.pending_tx[(conn.tx_head + packet_idx) % connection.MAX_PENDING_TX];
                // 拥塞控制门控：仅 1-RTT in-flight 应用数据受 cwnd 限制；
                // 握手空间报文与非 in-flight 控制报文（tracked=false，如纯 ACK）
                // 按 RFC 9002 不占窗口直接放行；closing/draining 的控制包（如
                // CONNECTION_CLOSE）同样放行避免延迟连接拆除。窗口不足时该连接
                // 剩余报文留在 pending_tx，ACK 释放窗口后经 ingest 重新触发派发。
                if (pkt.space == .app and pkt.tracked and conn.state == .established) {
                    if (!conn.congestion_ctrl.canSend(offered_inflight)) break;
                    offered_inflight += pkt.len;
                }
                const slot = &out_dgrams[out_count];
                // UDP datagrams must never be silently truncated.
                if (pkt.len == 0 or pkt.len > slot.data.len) break;
                @memcpy(slot.data[0..pkt.len], pkt.data[0..pkt.len]);
                slot.len = pkt.len;
                slot.dst_addr = conn.remote_addr;
                self.tx_offered[out_count] = conn;
                out_count += 1;
            }
            if (out_count == out_dgrams.len or out_count == self.tx_offered.len) break;
        }
        self.tx_offered_count = out_count;
        return out_count;
    }

    fn v2OnTxCommitted(ctx: *anyopaque, committed_count: u32) void {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        const accepted = @min(@as(usize, committed_count), self.tx_offered_count);
        for (self.tx_offered[0..accepted]) |conn| {
            conn.consumePendingTxAt(self.cached_ts);
            if (conn.pto_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
        }
        self.tx_offered_count = 0;
        var i: usize = 0;
        while (i < self.tx_pending_conns.items.len) {
            const conn = self.tx_pending_conns.items[i];
            if (conn.tx_count == 0) {
                conn.in_tx_pending = false;
                _ = self.tx_pending_conns.swapRemove(i);
            } else i += 1;
        }
        self.packets_sent += accepted;
    }

    fn v2NextDeadline(ctx: *anyopaque) ?u64 {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        if (self.earliest_expiry == std.math.maxInt(u64)) return null;
        return self.earliest_expiry;
    }

    fn v2OnTimeout(ctx: *anyopaque, now_ts: u64) void {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        self.cached_ts = now_ts;
        _ = self.checkAndHandleAllExpiries(now_ts, null);
    }

    fn v2StreamWrite(ctx: *anyopaque, conn_id: trait.ConnectionId, stream_id: i64, data: []const u8, fin: bool) anyerror!usize {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        const conn = self.connections.get(conn_id) orelse return error.ConnectionNotFound;
        try conn.sendStreamData(stream_id, data, fin);
        if (conn.tx_count > 0) {
            self.markTxPending(conn);
        }
        return data.len;
    }

    fn v2BeginDrain(ctx: *anyopaque) void {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        self.beginDrain();
    }

    // ========================================================================
    // 高层工作线程便捷方法（对齐 Worker.zig 鸭子类型，支持零感知接入）
    // ========================================================================

    pub fn markTxPending(self: *NativeQuicEngine, conn: *NativeConnection) void {
        if (conn.in_tx_pending) return;
        self.tx_pending_conns.append(self.allocator, conn) catch return;
        conn.in_tx_pending = true;
    }

    pub fn setTlsHandshakeProvider(self: *NativeQuicEngine, provider: tp.TlsHandshakeProvider) void {
        self.tls_prov = provider;
    }

    pub fn setHttp3Dispatcher(self: *NativeQuicEngine, dispatcher: Http3Dispatcher) void {
        self.http3_dispatcher = dispatcher;
    }

    pub fn getTimestamp(self: *NativeQuicEngine) u64 {
        if (self.cached_ts > 0) return self.cached_ts;
        return self.updateTimestamp();
    }

    pub fn clearCachedTimestamp(self: *NativeQuicEngine) void {
        self.cached_ts = 0;
    }

    pub fn getEarliestExpiry(self: *const NativeQuicEngine) ?u64 {
        if (self.earliest_expiry == std.math.maxInt(u64)) return null;
        return self.earliest_expiry;
    }

    pub fn checkAndHandleAllExpiries(self: *NativeQuicEngine, now_ts: u64, sender: anytype) usize {
        _ = sender;
        if (self.earliest_expiry > now_ts) return 0;

        var expired_count: usize = 0;
        var next_earliest: u64 = std.math.maxInt(u64);
        var i: usize = 0;
        while (i < self.active_conns.items.len) {
            const conn = self.active_conns.items[i];
            if (conn.draining_deadline) |dl| {
                if (now_ts >= dl) {
                    // A borrowed poll result must be committed (possibly with
                    // zero accepted) before its connection can be reclaimed.
                    if (std.mem.indexOfScalar(*NativeConnection, self.tx_offered[0..self.tx_offered_count], conn) != null) {
                        next_earliest = @min(next_earliest, dl);
                        i += 1;
                        continue;
                    }
                    self.removeConnection(conn);
                    expired_count += 1;
                    continue;
                }
                next_earliest = @min(next_earliest, dl);
            }
            if (conn.old_key_deadline) |dl| {
                if (now_ts >= dl) {
                    if (conn.app_key_update) |*key_state| key_state.retireOld();
                    conn.old_key_deadline = null;
                    expired_count += 1;
                } else next_earliest = @min(next_earliest, dl);
            }
            if (conn.pto_deadline) |dl| {
                if (now_ts >= dl) {
                    conn.handleTimeout(now_ts);
                    expired_count += 1;
                    if (conn.tx_count > 0) {
                        self.markTxPending(conn);
                    }
                }
                if (conn.pto_deadline) |new_dl| {
                    next_earliest = @min(next_earliest, new_dl);
                }
            }
            i += 1;
        }
        self.earliest_expiry = next_earliest;
        return expired_count;
    }

    pub fn updateTimestamp(self: *NativeQuicEngine) u64 {
        var ts: std.c.timespec = undefined;
        if (std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts) == 0) {
            const now: u64 = @intCast(@max(0, @as(i64, ts.sec) * 1_000_000_000 + ts.nsec));
            self.cached_ts = now;
            return now;
        }
        return self.cached_ts;
    }

    pub fn ingestPacketAndScheduleTx(
        self: *NativeQuicEngine,
        data: []const u8,
        remote_addr: trait.RemoteAddr,
        transport: anytype,
    ) !usize {
        const dgram = trans_p.UdpDatagram{
            .data = data,
            .remote_addr = remote_addr,
            .remote_ip = remote_addr.ip,
            .remote_port = remote_addr.port,
            .remote_family = remote_addr.family,
        };
        const dgrams = [_]trans_p.UdpDatagram{dgram};
        const ingested = try self.quicEngineV2().ingestBatch(&dgrams, self.cached_ts);
        if (ingested > 0) {
            _ = self.driveAllTx(transport) catch {};
        }
        return ingested;
    }

    pub fn driveAllTx(self: *NativeQuicEngine, transport: anytype) !usize {
        if (self.tx_offered_count != 0) return error.WouldBlock;
        var sent: usize = 0;
        var i: usize = 0;
        while (i < self.tx_pending_conns.items.len) {
            const conn = self.tx_pending_conns.items[i];
            while (conn.peekPendingTx()) |pkt| {
                if (!conn.canOfferPending(0)) {
                    conn.close(0x01, "packet number history exhausted");
                    break;
                }
                if (pkt.len > 0) {
                    const written = transport.sendToAddr(conn.remote_addr, pkt.data[0..pkt.len]) catch |err| {
                        std.log.warn("driveAllTx sendToAddr failed: {}", .{err});
                        break;
                    };
                    if (written != pkt.len) {
                        std.log.warn("driveAllTx refused partial UDP datagram: {d}/{d}", .{ written, pkt.len });
                        break;
                    }
                    sent += 1;
                }
                conn.consumePendingTxAt(self.cached_ts);
                if (conn.pto_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
            }
            if (conn.tx_count == 0) {
                conn.in_tx_pending = false;
                _ = self.tx_pending_conns.swapRemove(i);
            } else {
                i += 1;
            }
        }
        self.packets_sent += sent;
        return sent;
    }

    fn removeConnection(self: *NativeQuicEngine, conn: *NativeConnection) void {
        if (self.connections.get(conn.scid)) |entry| {
            if (entry == conn) _ = self.connections.remove(conn.scid);
        }
        if (self.connections.get(conn.original_dcid)) |entry| {
            if (entry == conn) _ = self.connections.remove(conn.original_dcid);
        }
        for (self.tx_pending_conns.items, 0..) |entry, idx| {
            if (entry == conn) {
                _ = self.tx_pending_conns.swapRemove(idx);
                break;
            }
        }
        for (self.active_conns.items, 0..) |entry, idx| {
            if (entry == conn) {
                _ = self.active_conns.swapRemove(idx);
                break;
            }
        }
        conn.deinit();
    }

    pub fn cleanupExpiredConnections(self: *NativeQuicEngine, now_ns: i128) usize {
        if (now_ns < 0 or now_ns > std.math.maxInt(u64)) return 0;
        return self.checkAndHandleAllExpiries(@intCast(now_ns), null);
    }

    pub fn beginDrain(self: *NativeQuicEngine) void {
        if (self.draining) return;
        self.draining = true;
        const now = self.getTimestamp();
        for (self.active_conns.items) |conn| {
            conn.last_activity_ts = now;
            conn.close(0, "server draining");
            if (conn.draining_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
            if (conn.tx_count > 0) self.markTxPending(conn);
        }
    }
};

// ============================================================================
// 单元测试：NativeQuicEngine 全链路端到端握手批处理与出站拉取
// ============================================================================

test "drain schedules close and reclaims aliases and pending references at deadline" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("server01");
    const odcid = trait.ConnectionId.init("client01");
    const conn = try NativeConnection.init(testing.allocator, scid, odcid, .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    try engine.connections.put(scid, conn);
    try engine.connections.put(odcid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    engine.cached_ts = 1000;
    engine.beginDrain();
    try testing.expect(engine.draining);
    try testing.expect(conn.state == .closing or conn.state == .draining);
    const deadline = conn.draining_deadline orelse return error.MissingDeadline;
    try testing.expectEqual(@as(?u64, deadline), engine.getEarliestExpiry());
    try testing.expect(conn.tx_count > 0);
    try testing.expectEqual(@as(usize, 0), engine.checkAndHandleAllExpiries(deadline - 1, null));
    try testing.expectEqual(@as(usize, 1), engine.checkAndHandleAllExpiries(deadline, null));
    try testing.expectEqual(@as(usize, 0), engine.active_conns.items.len);
    try testing.expectEqual(@as(usize, 0), engine.tx_pending_conns.items.len);
    try testing.expect(!engine.connections.contains(scid));
    try testing.expect(!engine.connections.contains(odcid));
    try testing.expectEqual(@as(?u64, null), engine.getEarliestExpiry());
}

test "pollTransmit retains uncommitted datagrams and never truncates" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("server02");
    const odcid = trait.ConnectionId.init("client02");
    const conn = try NativeConnection.init(testing.allocator, scid, odcid, .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    try engine.connections.put(scid, conn);
    try engine.connections.put(odcid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    for (0..3) |i| {
        conn.pending_tx[i] = .{ .len = 4, .pn = @intCast(i) };
        @memset(conn.pending_tx[i].data[0..4], @intCast(i + 1));
    }
    conn.tx_head = 0;
    conn.tx_tail = 3;
    conn.tx_count = 3;
    engine.markTxPending(conn);
    const v2 = engine.quicEngineV2();
    var tiny: [3]u8 = undefined;
    var too_small = [_]trait.TransmitDatagram{.{ .data = &tiny, .dst_addr = .{} }};
    try testing.expectEqual(@as(u32, 0), v2.pollTransmit(&too_small, 10));
    try testing.expectEqual(@as(usize, 3), conn.tx_count);
    var buffers: [3][8]u8 = undefined;
    var out: [3]trait.TransmitDatagram = undefined;
    for (&out, 0..) |*slot, i| slot.* = .{ .data = &buffers[i], .dst_addr = .{} };
    try testing.expectEqual(@as(u32, 3), v2.pollTransmit(&out, 10));
    try testing.expectEqual(@as(usize, 3), conn.tx_count);
    v2.onTxCommitted(2);
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
    try testing.expectEqualSlices(u8, &.{ 3, 3, 3, 3 }, conn.peekPendingTx().?.slice());
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(out[0..1], 11));
    v2.onTxCommitted(0);
    try testing.expectEqual(@as(usize, 1), conn.tx_count);
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(out[0..1], 12));
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(usize, 0), conn.tx_count);
}

test "PTO starts only after a tracked datagram is committed" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("server03");
    const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("client03"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    try engine.connections.put(scid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    const pkt = try conn.reservePendingTxSlot();
    pkt.len = 4;
    @memset(pkt.data[0..4], 1);
    pkt.space = .initial;
    pkt.pn = 0;
    pkt.tracked = true;
    engine.markTxPending(conn);
    const v2 = engine.quicEngineV2();
    var buffer: [8]u8 = undefined;
    var out = [_]trait.TransmitDatagram{.{ .data = &buffer, .dst_addr = .{} }};
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, 100));
    v2.onTxCommitted(0);
    try testing.expectEqual(@as(?u64, null), v2.nextDeadline());
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, 200));
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(?u64, 200 + conn.rtt.computePto(0)), conn.pto_deadline);
    try testing.expectEqual(conn.pto_deadline, v2.nextDeadline());
}

test "NativeQuicEngine full handshake ingest and transmit cycle" {
    const testing = std.testing;
    const cfg = QuicConfig{
        .worker_id = 1,
    };
    const engine = try NativeQuicEngine.init(testing.allocator, cfg);
    defer engine.deinit();

    const ev2 = engine.quicEngineV2();

    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const client_dcid = trait.ConnectionId.init(&[_]u8{ 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 });
    const client_scid = trait.ConnectionId.init(&[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd });

    // 客户端构造 Client Initial
    var client_sec = try crypto.deriveInitialKeys(prov, client_dcid);
    defer client_sec.secureClear();
    var client_keys = try crypto.LevelCrypto.initClientInitial(prov, &client_sec);
    defer client_keys.deinit(prov);

    var client_payload: [256]u8 = undefined;
    var cpos: usize = 0;
    cpos += try frame.FrameWriter.writeCrypto(client_payload[cpos..], 0, "CLIENT_HELLO");
    cpos += try frame.FrameWriter.writePadding(client_payload[cpos..], 120 - cpos);

    var wire_pkt: [1200]u8 = undefined;
    const wire_len = try crypto.protectLongPacket(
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
        &wire_pkt,
    );

    const dgrams = [_]trans_p.UdpDatagram{
        .{
            .data = wire_pkt[0..wire_len],
            .remote_ip = 0x7f000001,
            .remote_port = 54321,
        },
    };

    // 1. 引擎入站处理
    const ingested = try ev2.ingestBatch(&dgrams, 2000);
    try testing.expectEqual(@as(u32, 1), ingested);
    try testing.expectEqual(@as(usize, 1), engine.active_conns.items.len);

    const created_conn = engine.active_conns.items[0];
    try testing.expectEqual(ConnectionState.handshaking, created_conn.state);
    // 验证 Server SCID 首字节嵌入 worker_id = 1
    try testing.expectEqual(@as(u8, 1), created_conn.scid.data[0]);

    // 2. 引擎出站拉取
    var out_slot_buf: [1500]u8 = undefined;
    var out_slots = [_]trait.TransmitDatagram{
        .{
            .data = &out_slot_buf,
            .dst_addr = .{ .ip = 0, .port = 0 },
        },
    };

    const polled = ev2.pollTransmit(&out_slots, 2001);
    try testing.expectEqual(@as(u32, 1), polled);
    try testing.expect(out_slots[0].len > 0);
    try testing.expectEqual(@as(u32, 0x7f000001), out_slots[0].dst_addr.ip);
    try testing.expectEqual(@as(u16, 54321), out_slots[0].dst_addr.port);

    // 3. 确权
    ev2.onTxCommitted(1);
    try testing.expectEqual(@as(u64, 1), engine.packets_sent);

    // 4. 高层接口鸭子类型验证（ingestPacketAndScheduleTx 与 driveAllTx）
    const MockTransport = struct {
        sent_pkts: usize = 0,
        last_dst: trait.RemoteAddr = .{ .ip = 0, .port = 0 },

        pub fn sendToAddr(self: *@This(), dst: trait.RemoteAddr, data: []const u8) !usize {
            self.sent_pkts += 1;
            self.last_dst = dst;
            return data.len;
        }
    };

    var mock_tx = MockTransport{};
    const addr = trait.RemoteAddr{ .ip = 0x7f000001, .port = 54321 };

    // 传入新的 Initial 报文
    const client_dcid2 = trait.ConnectionId.init(&[_]u8{ 0x90, 0x80, 0x70, 0x60, 0x50, 0x40, 0x30, 0x20 });
    var sec2 = try crypto.deriveInitialKeys(prov, client_dcid2);
    defer sec2.secureClear();
    var ckeys2 = try crypto.LevelCrypto.initClientInitial(prov, &sec2);
    defer ckeys2.deinit(prov);

    var wire2: [1200]u8 = undefined;
    const wire2_len = try crypto.protectLongPacket(
        prov,
        &ckeys2,
        .initial,
        packet.QUIC_VERSION_V1,
        client_dcid2,
        client_scid,
        &.{},
        0,
        2,
        client_payload[0..cpos],
        &wire2,
    );

    const ing2 = try engine.ingestPacketAndScheduleTx(wire2[0..wire2_len], addr, &mock_tx);
    try testing.expectEqual(@as(usize, 1), ing2);
    // 验证 driveAllTx 自动触发并通过 mock_tx 发出了响应报文
    try testing.expect(mock_tx.sent_pkts >= 1);
    try testing.expectEqual(@as(u32, 0x7f000001), mock_tx.last_dst.ip);
    try testing.expectEqual(@as(u16, 54321), mock_tx.last_dst.port);
}

test "NativeQuicEngine with real POSIX UDP loopback socket handshake" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const transport_mod = @import("../../transport.zig");
    const UdpTransport = transport_mod.UdpTransport;
    const UdpDatagramView = transport_mod.UdpDatagramView;

    // 1. 创建监听在本地临时端口 (0) 的 UdpTransport
    var server_transport = try UdpTransport.init(0);
    defer server_transport.deinit();

    // 解析 server 的实际分配端口
    var raw_storage: [128]u8 align(8) = [_]u8{0} ** 128;
    var rx_len: std.posix.socklen_t = 128;
    const gs = std.os.linux.getsockname(@intCast(server_transport.udp_handle), @ptrCast(&raw_storage), &rx_len);
    if (std.os.linux.errno(gs) != .SUCCESS) return error.UnexpectedTestEnvironment;

    const fam = @as(*align(1) const u16, @ptrCast(&raw_storage)).*;
    const server_addr: trait.RemoteAddr = if (fam == 10) blk: {
        const sa6: *const std.posix.sockaddr.in6 = @ptrCast(&raw_storage);
        server_transport.local_port = std.mem.bigToNative(u16, sa6.port);
        break :blk .{
            .port = server_transport.local_port,
            .family = .ipv6,
            .ip6 = [_]u8{0} ** 15 ++ [_]u8{1},
        };
    } else blk: {
        const sa: *const std.posix.sockaddr.in = @ptrCast(&raw_storage);
        server_transport.local_port = std.mem.bigToNative(u16, sa.port);
        break :blk .{ .ip = 0x7f000001, .port = server_transport.local_port, .family = .ipv4 };
    };

    // 2. 初始化 NativeQuicEngine
    const engine = try NativeQuicEngine.init(allocator, .{
        .max_streams_bidi = 100,
        .max_streams_uni = 100,
        .idle_timeout_ms = 10000,
        .local_port = server_transport.local_port,
        .worker_id = 7,
    });
    defer engine.deinit();

    // 3. 创建客户端 UdpTransport
    var client_transport = try UdpTransport.init(0);
    defer client_transport.deinit();

    // 4. 构造合法 Client Initial 报文
    const client_dcid = trait.ConnectionId.init(&[_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 });
    const client_scid = trait.ConnectionId.init(&[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd });

    var sec = try crypto.deriveInitialKeys(engine.crypto_prov, client_dcid);
    defer sec.secureClear();
    var client_keys = try crypto.LevelCrypto.initClientInitial(engine.crypto_prov, &sec);
    defer client_keys.deinit(engine.crypto_prov);

    var client_payload: [1200]u8 = undefined;
    var cpos: usize = 0;
    const dummy_ch = [_]u8{ 0x01, 0x00, 0x00, 0x08, 0x03, 0x03, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    cpos += try frame.FrameWriter.writeCrypto(client_payload[cpos..], 0, &dummy_ch);
    @memset(client_payload[cpos..1100], 0x00);
    cpos = 1100;

    var wire_pkt: [1300]u8 = undefined;
    const wire_len = try crypto.protectLongPacket(
        engine.crypto_prov,
        &client_keys,
        .initial,
        packet.QUIC_VERSION_V1,
        client_dcid,
        client_scid,
        &.{},
        0,
        2,
        client_payload[0..cpos],
        &wire_pkt,
    );

    // 5. 客户端通过 real UDP socket 发送到服务端
    _ = try client_transport.sendToAddr(server_addr, wire_pkt[0..wire_len]);

    // 6. 服务端 UdpTransport 接收数据报
    var recv_views: [16]UdpDatagramView = undefined;
    var received_count: usize = 0;
    for (0..50) |_| {
        const n = server_transport.recvBatch(&recv_views) catch 0;
        if (n > 0) {
            received_count = n;
            break;
        }
        var pfd = [_]std.posix.pollfd{.{ .fd = @intCast(server_transport.udp_handle), .events = std.posix.POLL.IN, .revents = 0 }};
        _ = std.posix.poll(&pfd, 5) catch {};
    }
    try testing.expect(received_count >= 1);
    const view = &recv_views[0];
    defer view.release();

    // 7. 服务端 NativeQuicEngine 处理入站报文并触发 TX 回包
    const ing = try engine.ingestPacketAndScheduleTx(view.data, view.toRemoteAddr(), &server_transport);
    try testing.expectEqual(@as(usize, 1), ing);

    // 8. 客户端从自身 UdpTransport 接收服务端发回的 Server Initial 响应
    var client_views: [16]UdpDatagramView = undefined;
    var client_received: usize = 0;
    for (0..50) |_| {
        const n = client_transport.recvBatch(&client_views) catch 0;
        if (n > 0) {
            client_received = n;
            break;
        }
        var pfd = [_]std.posix.pollfd{.{ .fd = @intCast(client_transport.udp_handle), .events = std.posix.POLL.IN, .revents = 0 }};
        _ = std.posix.poll(&pfd, 5) catch {};
    }
    try testing.expect(client_received >= 1);
    const crx_view = &client_views[0];
    defer crx_view.release();

    // 9. 验证服务端回包符合 QUIC Long Header Initial 格式
    try testing.expect(packet.Header.isLongHeader(crx_view.data[0]));
    const hdr = try packet.Header.parseRaw(crx_view.data, 8);
    try testing.expectEqual(packet.PacketType.initial, hdr.long_header.packet_type);
    // 验证 Server 回包中嵌入了 worker_id = 7
    try testing.expectEqual(@as(u8, 7), hdr.long_header.scid.data[0]);
    // 验证 DCID 等于客户端的 SCID
    try testing.expectEqualSlices(u8, client_scid.slice(), hdr.long_header.dcid.slice());

    // 10. 在客户端视角解保护并解密服务端响应报文（client_keys.rx_aead 为 Server Key）
    var dec_buf: [1500]u8 = undefined;
    var server_rx_copy: [1500]u8 = undefined;
    @memcpy(server_rx_copy[0..crx_view.data.len], crx_view.data);
    const unprot = try crypto.unprotectPacket(
        engine.crypto_prov,
        &client_keys,
        server_rx_copy[0..crx_view.data.len],
        0,
        hdr.long_header.scid.len,
        &dec_buf,
    );
    try testing.expect(unprot.payload.len > 0);

    // 11. 解析解密载荷，确认包含 ACK 帧与 CRYPTO 帧
    var it = frame.FrameIterator.init(unprot.payload);
    var found_ack = false;
    var found_crypto = false;
    while (try it.next()) |f| {
        switch (f) {
            .ack => found_ack = true,
            .crypto => found_crypto = true,
            else => {},
        }
    }
    try testing.expect(found_ack);
    try testing.expect(found_crypto);
}
