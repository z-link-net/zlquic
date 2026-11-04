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
    rotate_idx: usize = 0,

    cached_ts: u64 = 0,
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
        self.cached_ts = now_ts;
        if (self.draining) return 0;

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
                    );

                    // 注册路由表：按 Server SCID 与客户端指定 Initial DCID 双向索引
                    try self.connections.put(server_scid, new_conn);
                    try self.connections.put(lh.dcid, new_conn);
                    try self.active_conns.append(self.allocator, new_conn);

                    conn_opt = new_conn;
                }

                if (conn_opt) |conn| {
                    // 原地解保护与解密需要切片引用，这里复制至临时栈/连接
                    var pkt_copy: [1500]u8 = undefined;
                    const len = @min(dgram.data.len, pkt_copy.len);
                    @memcpy(pkt_copy[0..len], dgram.data[0..len]);

                    conn.ingestDatagram(pkt_copy[0..len], now_ts) catch |err| {
                        std.log.warn("ingestDatagram failed: {}", .{err});
                    };
                    if (conn.tx_count > 0) {
                        self.markTxPending(conn);
                    }
                    self.packets_ingested += 1;
                    processed += 1;
                }
            } else {
                // Short Header
                if (dgram.data.len <= self.config.max_connection_id_length) continue;
                const dcid_slice = dgram.data[1 .. 1 + self.config.max_connection_id_length];
                const dcid = trait.ConnectionId.init(dcid_slice);

                if (self.connections.get(dcid)) |conn| {
                    var pkt_copy: [1500]u8 = undefined;
                    const len = @min(dgram.data.len, pkt_copy.len);
                    @memcpy(pkt_copy[0..len], dgram.data[0..len]);

                    conn.ingestDatagram(pkt_copy[0..len], now_ts) catch |err| {
                        std.log.warn("ingestDatagram short packet failed: {}", .{err});
                    };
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

    fn v2PollTransmit(ctx: *anyopaque, out_dgrams: []trait.TransmitDatagram, now_ts: u64) u32 {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        self.cached_ts = now_ts;
        if (self.tx_pending_conns.items.len == 0 or out_dgrams.len == 0) return 0;

        var out_count: u32 = 0;
        var i: usize = 0;
        while (i < self.tx_pending_conns.items.len and out_count < out_dgrams.len) {
            const conn = self.tx_pending_conns.items[i];
            while (out_count < out_dgrams.len) {
                if (conn.popPendingTx()) |pkt| {
                    var slot = &out_dgrams[out_count];
                    const write_len = @min(pkt.len, slot.data.len);
                    @memcpy(slot.data[0..write_len], pkt.data[0..write_len]);
                    slot.len = write_len;
                    slot.dst_addr = conn.remote_addr;
                    out_count += 1;
                } else {
                    break;
                }
            }
            if (conn.tx_count == 0) {
                conn.in_tx_pending = false;
                _ = self.tx_pending_conns.swapRemove(i);
            } else {
                i += 1;
            }
        }
        return out_count;
    }

    fn v2OnTxCommitted(ctx: *anyopaque, committed_count: u32) void {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        self.packets_sent += committed_count;
    }

    fn v2NextDeadline(ctx: *anyopaque) ?u64 {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        if (self.active_conns.items.len == 0) return null;
        var earliest: ?u64 = null;
        for (self.active_conns.items) |conn| {
            if (conn.pto_deadline) |dl| {
                if (earliest == null or dl < earliest.?) {
                    earliest = dl;
                }
            }
        }
        return earliest;
    }

    fn v2OnTimeout(ctx: *anyopaque, now_ts: u64) void {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        self.cached_ts = now_ts;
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
        self.draining = true;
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
        if (self.active_conns.items.len == 0) return null;
        var earliest: ?u64 = null;
        for (self.active_conns.items) |conn| {
            if (conn.pto_deadline) |dl| {
                if (earliest == null or dl < earliest.?) {
                    earliest = dl;
                }
            }
        }
        return earliest;
    }

    pub fn checkAndHandleAllExpiries(self: *NativeQuicEngine, now_ts: u64, sender: anytype) usize {
        _ = sender;
        var expired_count: usize = 0;
        for (self.active_conns.items) |conn| {
            if (conn.pto_deadline) |dl| {
                if (now_ts >= dl) {
                    conn.handleTimeout(now_ts);
                    expired_count += 1;
                    if (conn.tx_count > 0) {
                        self.markTxPending(conn);
                    }
                }
            }
        }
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
        var slot_bufs: [16][1500]u8 = undefined;
        var out_slots: [16]trait.TransmitDatagram = undefined;
        for (0..16) |i| {
            out_slots[i] = .{
                .data = &slot_bufs[i],
                .dst_addr = .{ .ip = 0, .port = 0 },
            };
        }

        const polled = self.quicEngineV2().pollTransmit(&out_slots, self.cached_ts);
        if (polled == 0) return 0;

        var sent: usize = 0;
        for (out_slots[0..polled]) |*slot| {
            if (slot.len > 0) {
                _ = transport.sendToAddr(slot.dst_addr, slot.data[0..slot.len]) catch |err| {
                    std.log.warn("driveAllTx sendToAddr failed: {}", .{err});
                    continue;
                };
                sent += 1;
            }
        }
        self.quicEngineV2().onTxCommitted(@intCast(sent));
        return sent;
    }

    pub fn cleanupExpiredConnections(self: *NativeQuicEngine, now_ns: i128) usize {
        _ = self;
        _ = now_ns;
        // 首期清理骨架
        return 0;
    }

    pub fn beginDrain(self: *NativeQuicEngine) void {
        self.draining = true;
    }
};

// ============================================================================
// 单元测试：NativeQuicEngine 全链路端到端握手批处理与出站拉取
// ============================================================================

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
