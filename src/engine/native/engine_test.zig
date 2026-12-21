//! Native QUIC 引擎单元测试。
const std = @import("std");
const trait = @import("../trait.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const connection = @import("connection.zig");
const cp = @import("../../crypto_provider.zig");
const trans_p = @import("../../transport_provider.zig");
const QuicConfig = @import("../../config.zig").QuicConfig;
const swallowed = @import("../../swallowed.zig");
const engine_mod = @import("engine.zig");
const NativeQuicEngine = engine_mod.NativeQuicEngine;
const NativeConnection = engine_mod.NativeConnection;
const ConnectionState = engine_mod.ConnectionState;
const Http3Dispatcher = engine_mod.Http3Dispatcher;
const TxCounters = engine_mod.TxCounters;
const txCountersSnapshot = engine_mod.txCountersSnapshot;
const txCountersReset = engine_mod.txCountersReset;
const txCountersRestore = engine_mod.txCountersRestore;

test "engine: drain schedules close and reclaims aliases and pending references at deadline" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("server01");
    const odcid = trait.ConnectionId.init("client01");
    const conn = try NativeConnection.init(testing.allocator, scid, odcid, .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    conn.gate.address_validated = true;
    try engine.connections.put(scid, conn);
    try engine.connections.put(odcid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    engine.cached_ts = 1000;
    engine.beginDrain();
    try testing.expect(engine.draining);
    try testing.expect(conn.gate.state == .closing or conn.gate.state == .draining);
    const deadline = conn.draining_deadline orelse return error.MissingDeadline;
    try testing.expectEqual(@as(?u64, deadline), engine.getEarliestExpiry());
    try testing.expect(conn.gate.tx_count > 0);
    try testing.expectEqual(@as(usize, 0), engine.checkAndHandleAllExpiries(deadline - 1, null));
    try testing.expectEqual(@as(usize, 1), engine.checkAndHandleAllExpiries(deadline, null));
    try testing.expectEqual(@as(usize, 0), engine.active_conns.items.len);
    try testing.expectEqual(@as(usize, 0), engine.tx_pending_conns.items.len);
    try testing.expect(!engine.connections.contains(scid));
    try testing.expect(!engine.connections.contains(odcid));
    try testing.expectEqual(@as(?u64, null), engine.getEarliestExpiry());
}

test "engine: pollTransmit retains uncommitted datagrams and never truncates" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("server02");
    const odcid = trait.ConnectionId.init("client02");
    const conn = try NativeConnection.init(testing.allocator, scid, odcid, .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    conn.gate.address_validated = true;
    try engine.connections.put(scid, conn);
    try engine.connections.put(odcid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    for (0..3) |i| {
        conn.pending_tx[i] = .{ .len = 4, .pn = @intCast(i) };
        @memset(conn.pending_tx[i].data[0..4], @intCast(i + 1));
    }
    conn.gate.tx_head = 0;
    conn.gate.tx_tail = 3;
    conn.gate.tx_count = 3;
    engine.markTxPending(conn);
    const v2 = engine.quicEngineV2();
    var tiny: [3]u8 = undefined;
    var too_small = [_]trait.TransmitDatagram{.{ .data = &tiny, .dst_addr = .{} }};
    try testing.expectEqual(@as(u32, 0), v2.pollTransmit(&too_small, 10));
    try testing.expectEqual(@as(usize, 3), conn.gate.tx_count);
    var buffers: [3][8]u8 = undefined;
    var out: [3]trait.TransmitDatagram = undefined;
    for (&out, 0..) |*slot, i| slot.* = .{ .data = &buffers[i], .dst_addr = .{} };
    try testing.expectEqual(@as(u32, 3), v2.pollTransmit(&out, 10));
    try testing.expectEqual(@as(usize, 3), conn.gate.tx_count);
    v2.onTxCommitted(2);
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqualSlices(u8, &.{ 3, 3, 3, 3 }, conn.peekPendingTx().?.slice());
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(out[0..1], 11));
    v2.onTxCommitted(0);
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(out[0..1], 12));
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(usize, 0), conn.gate.tx_count);
}

test "engine: pollTransmit paces established app data by self-clock" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("pace0001");
    const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("peer0001"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    conn.gate.address_validated = true;
    // 连接由 engine.deinit() 统一下线（connections 表持有所有权），此处不再 defer。
    try engine.connections.put(scid, conn);
    try engine.active_conns.append(testing.allocator, conn);

    // established 稳态：in-flight>0 令 pacing_active 生效；cwnd 足够宽，隔离出
    // pacing（而非 cwnd）作为唯一门控。RTT=20ms, mds=1200, cwnd=120000 →
    // pacing_interval = 20ms*1200/120000 = 200µs。
    conn.gate.state = .established;
    conn.rtt.smoothed_rtt = 20_000_000;
    conn.congestion_ctrl.congestion_window = 120_000;
    conn.app_sent.bytes_in_flight = 1_200;
    for (0..4) |i| {
        conn.pending_tx[i] = .{ .len = 4, .pn = @intCast(i), .space = .app, .tracked = true, .ack_eliciting = true };
        @memset(conn.pending_tx[i].data[0..4], @intCast(i + 1));
    }
    conn.gate.tx_head = 0;
    conn.gate.tx_tail = 4;
    conn.gate.tx_count = 4;
    engine.markTxPending(conn);
    const v2 = engine.quicEngineV2();

    var buffers: [4][8]u8 = undefined;
    var out: [4]trait.TransmitDatagram = undefined;
    for (&out, 0..) |*slot, i| slot.* = .{ .data = &buffers[i], .dst_addr = .{} };

    const T: u64 = 1_000_000_000;
    const interval: u64 = 200_000;

    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, T));
    v2.onTxCommitted(0);
    try testing.expectEqual(@as(u64, 0), conn.gate.next_pacing_ts);
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, T));
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(u64, T + interval), conn.gate.next_pacing_ts);
    try testing.expectEqual(@as(u32, 0), v2.pollTransmit(&out, T));
    // 唤醒合并：门控连接离开热队列，下一次起搏点由 onTimeout 重新入队。
    try testing.expectEqual(@as(usize, 0), engine.tx_pending_conns.items.len);
    try testing.expect(!conn.gate.in_tx_pending);
    try testing.expectEqual(@as(?u64, T + interval), v2.nextDeadline());
    try testing.expectEqual(@as(u32, 0), v2.pollTransmit(&out, T));
    v2.onTimeout(T + interval);
    try testing.expect(conn.gate.in_tx_pending);
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, T + interval));
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(u64, T + 2 * interval), conn.gate.next_pacing_ts);
}

test "engine: pacing can be disabled or relaxed to burst" {
    const testing = std.testing;
    const T: u64 = 1_000_000_000;
    const interval: u64 = 200_000;

    inline for (.{
        .{ .cfg = QuicConfig{ .enable_pacing = false }, .expect_count = @as(u32, 4), .expect_next = @as(u64, 0) },
        .{ .cfg = QuicConfig{ .enable_pacing = true, .pacing_burst_packets = 4 }, .expect_count = @as(u32, 4), .expect_next = T + 4 * interval },
    }, 0..) |case, case_idx| {
        const engine = try NativeQuicEngine.init(testing.allocator, case.cfg);
        defer engine.deinit();
        const scid = trait.ConnectionId.init(if (case_idx == 0) "burst001" else "burst002");
        const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("peer0002"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
        conn.gate.address_validated = true;
        conn.config = case.cfg;
        try engine.connections.put(scid, conn);
        try engine.active_conns.append(testing.allocator, conn);
        conn.gate.state = .established;
        conn.rtt.smoothed_rtt = 20_000_000;
        conn.congestion_ctrl.congestion_window = 120_000;
        conn.app_sent.bytes_in_flight = 1_200;
        for (0..4) |i| {
            conn.pending_tx[i] = .{ .len = 4, .pn = @intCast(i), .space = .app, .tracked = true, .ack_eliciting = true };
            @memset(conn.pending_tx[i].data[0..4], @intCast(i + 1));
        }
        conn.gate.tx_head = 0;
        conn.gate.tx_tail = 4;
        conn.gate.tx_count = 4;
        engine.markTxPending(conn);
        const v2 = engine.quicEngineV2();
        var buffers: [4][8]u8 = undefined;
        var out: [4]trait.TransmitDatagram = undefined;
        for (&out, 0..) |*slot, i| slot.* = .{ .data = &buffers[i], .dst_addr = .{} };
        try testing.expectEqual(case.expect_count, v2.pollTransmit(&out, T));
        v2.onTxCommitted(@intCast(case.expect_count));
        try testing.expectEqual(case.expect_next, conn.gate.next_pacing_ts);
    }
}

test "engine: pollTransmit bounds established app batch by congestion window" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("cwnd0001");
    const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("peer0001"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    conn.gate.address_validated = true;
    // 连接由 engine.deinit() 统一下线。
    try engine.connections.put(scid, conn);
    try engine.active_conns.append(testing.allocator, conn);

    // 隔离 cwnd 作为唯一门控：smoothed_rtt=0 使 pacing_interval=0（pacing 不生效），
    // cwnd=2500 且初始 in-flight=1200，每报文 1200B：整批预算最多再容纳 1 个。
    conn.gate.state = .established;
    conn.rtt.smoothed_rtt = 0;
    conn.congestion_ctrl.congestion_window = 2_500;
    conn.app_sent.bytes_in_flight = 1_200;
    for (0..4) |i| {
        conn.pending_tx[i] = .{ .len = 1_200, .pn = @intCast(i), .space = .app, .tracked = true, .ack_eliciting = true };
        @memset(conn.pending_tx[i].data[0..1_200], @intCast(i + 1));
    }
    conn.gate.tx_head = 0;
    conn.gate.tx_tail = 4;
    conn.gate.tx_count = 4;
    engine.markTxPending(conn);
    const v2 = engine.quicEngineV2();

    var buffers: [4][1_200]u8 = undefined;
    var out: [4]trait.TransmitDatagram = undefined;
    for (&out, 0..) |*slot, i| slot.* = .{ .data = &buffers[i], .dst_addr = .{} };

    // 1200 + 1200 可容纳，第二个报文就会超出窗口。
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, 1_000_000_000));
}

test "engine: tx counters record cwnd-gated batch and offer/commit" {
    const testing = std.testing;
    const saved = txCountersSnapshot();
    defer txCountersRestore(saved);
    txCountersReset();
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("cwcnt001");
    const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("peer0001"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    conn.gate.address_validated = true;
    // 连接由 engine.deinit() 统一下线（connections 表持有所有权）。
    try engine.connections.put(scid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    // 隔离 cwnd：smoothed_rtt=0 → pacing_interval=0（pacing 不生效）；cwnd=2500，
    // in-flight=1200，每报文 1200B → 整批仅容 1 个，第 2 个触发 cwnd 内门控。
    conn.gate.state = .established;
    conn.rtt.smoothed_rtt = 0;
    conn.congestion_ctrl.congestion_window = 2_500;
    conn.app_sent.bytes_in_flight = 1_200;
    for (0..4) |i| {
        conn.pending_tx[i] = .{ .len = 1_200, .pn = @intCast(i), .space = .app, .tracked = true, .ack_eliciting = true };
        @memset(conn.pending_tx[i].data[0..1_200], @intCast(i + 1));
    }
    conn.gate.tx_head = 0;
    conn.gate.tx_tail = 4;
    conn.gate.tx_count = 4;
    engine.markTxPending(conn);
    const v2 = engine.quicEngineV2();
    var buffers: [4][1_200]u8 = undefined;
    var out: [4]trait.TransmitDatagram = undefined;
    for (&out, 0..) |*slot, i| slot.* = .{ .data = &buffers[i], .dst_addr = .{} };
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, 1_000_000_000));
    const c = txCountersSnapshot();
    try testing.expectEqual(@as(u64, 1), c.offered);
    try testing.expectEqual(@as(u64, 1), c.cwnd_gated);
    try testing.expectEqual(@as(u64, 0), c.pacing_gated);
    try testing.expectEqual(@as(u64, 0), c.committed);
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(u64, 1), txCountersSnapshot().committed);
}

test "engine: tx counters record pacing-gated batch" {
    const testing = std.testing;
    const saved = txCountersSnapshot();
    defer txCountersRestore(saved);
    txCountersReset();
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("pacnt001");
    const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("peer0001"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    conn.gate.address_validated = true;
    try engine.connections.put(scid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    // 隔离 pacing：cwnd 足够宽（120000），in-flight=1200>0 令 pacing_active 生效；
    // RTT=20ms, mds=1200 → interval=200µs。首包放行后第 2 包未到起搏点被门控。
    conn.gate.state = .established;
    conn.rtt.smoothed_rtt = 20_000_000;
    conn.congestion_ctrl.congestion_window = 120_000;
    conn.app_sent.bytes_in_flight = 1_200;
    for (0..4) |i| {
        conn.pending_tx[i] = .{ .len = 4, .pn = @intCast(i), .space = .app, .tracked = true, .ack_eliciting = true };
        @memset(conn.pending_tx[i].data[0..4], @intCast(i + 1));
    }
    conn.gate.tx_head = 0;
    conn.gate.tx_tail = 4;
    conn.gate.tx_count = 4;
    engine.markTxPending(conn);
    const v2 = engine.quicEngineV2();
    var buffers: [4][8]u8 = undefined;
    var out: [4]trait.TransmitDatagram = undefined;
    for (&out, 0..) |*slot, i| slot.* = .{ .data = &buffers[i], .dst_addr = .{} };
    const T: u64 = 1_000_000_000;
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, T));
    const c = txCountersSnapshot();
    try testing.expectEqual(@as(u64, 1), c.offered);
    try testing.expectEqual(@as(u64, 1), c.pacing_gated);
    try testing.expectEqual(@as(u64, 0), c.cwnd_gated);
}

test "engine: pollTransmit coalesces Initial and Handshake into a single datagram" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("coalesc1");
    const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("peer0001"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    conn.gate.address_validated = true;
    try engine.connections.put(scid, conn);
    try engine.active_conns.append(testing.allocator, conn);

    // 构造 2 个待发报文：Slot 0 为 Initial (200B)，Slot 1 为 Handshake (600B)
    conn.pending_tx[0] = .{ .len = 200, .pn = 0, .space = .initial, .tracked = true, .ack_eliciting = true };
    @memset(conn.pending_tx[0].data[0..200], 0x11);
    conn.pending_tx[1] = .{ .len = 600, .pn = 0, .space = .handshake, .tracked = true, .ack_eliciting = true };
    @memset(conn.pending_tx[1].data[0..600], 0x22);
    conn.gate.tx_head = 0;
    conn.gate.tx_tail = 2;
    conn.gate.tx_count = 2;

    engine.markTxPending(conn);
    const v2 = engine.quicEngineV2();

    var buffer: [1500]u8 = undefined;
    var out = [_]trait.TransmitDatagram{.{ .data = &buffer, .dst_addr = .{} }};
    const produced = v2.pollTransmit(&out, 1_000_000_000);

    // RFC 9000 §12.2 Coalescing: 2 个报文应合并为 1 个 UDP 数据报产出
    try testing.expectEqual(@as(u32, 1), produced);
    // RFC 9000 §14.1 Padding: 包含 Initial 的合并包补齐至 1200 字节
    try testing.expectEqual(@as(usize, 1200), out[0].len);
    // 验证前 200 字节为 Initial 内容，接下来的 600 字节为 Handshake 内容
    try testing.expectEqual(@as(u8, 0x11), out[0].data[0]);
    try testing.expectEqual(@as(u8, 0x11), out[0].data[199]);
    try testing.expectEqual(@as(u8, 0x22), out[0].data[200]);
    try testing.expectEqual(@as(u8, 0x22), out[0].data[799]);
    // 尾部 400 字节为 0x00 PADDING
    try testing.expectEqual(@as(u8, 0x00), out[0].data[800]);
    try testing.expectEqual(@as(u8, 0x00), out[0].data[1199]);

    // onTxCommitted(1) 应同步消费掉 connection 的全部 2 个待发报文
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(usize, 0), conn.gate.tx_count);
}

test "engine: PTO starts only after a tracked datagram is committed" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("server03");
    const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("client03"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 1, .cubic);
    conn.gate.address_validated = true;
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
    // 未确认握手（state=initial，in-flight 为 Initial 空间包）：PTO 不含 max_ack_delay。
    try testing.expectEqual(@as(?u64, 200 + conn.rtt.computePto(0, false)), conn.pto_deadline);
    try testing.expectEqual(conn.pto_deadline, v2.nextDeadline());
}

test "engine: NativeQuicEngine full handshake ingest and transmit cycle" {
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

    var wire_pkt: [1200]u8 = @splat(0);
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

    _ = wire_len;
    const dgrams = [_]trans_p.UdpDatagram{
        .{
            .data = wire_pkt[0..],
            .remote_ip = 0x7f000001,
            .remote_port = 54321,
        },
    };

    const short_dgrams = [_]trans_p.UdpDatagram{.{ .data = wire_pkt[0..1199], .remote_ip = 0x7f000001, .remote_port = 54321 }};
    try testing.expectEqual(@as(u32, 0), try ev2.ingestBatch(&short_dgrams, 1999));
    try testing.expectEqual(@as(usize, 0), engine.active_conns.items.len);

    // 1. 引擎入站处理
    const ingested = try ev2.ingestBatch(&dgrams, 2000);
    try testing.expectEqual(@as(u32, 1), ingested);
    try testing.expectEqual(@as(usize, 1), engine.active_conns.items.len);

    try testing.expectEqual(@as(u32, 0), try ev2.ingestBatch(&short_dgrams, 2001));
    const created_conn = engine.active_conns.items[0];
    try testing.expectEqual(ConnectionState.handshaking, created_conn.gate.state);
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

    var wire2: [1200]u8 = @splat(0);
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

    _ = wire2_len;
    engine.config.max_connections = 1;
    try testing.expectEqual(@as(usize, 0), try engine.ingestPacketAndScheduleTx(wire2[0..], addr, &mock_tx));
    try testing.expectEqual(@as(usize, 1), engine.active_conns.items.len);
    engine.config.max_connections = 2;
    const ing2 = try engine.ingestPacketAndScheduleTx(wire2[0..], addr, &mock_tx);
    try testing.expectEqual(@as(usize, 1), ing2);
    // 验证 driveAllTx 自动触发并通过 mock_tx 发出了响应报文
    try testing.expect(mock_tx.sent_pkts >= 1);
    try testing.expectEqual(@as(u32, 0x7f000001), mock_tx.last_dst.ip);
    try testing.expectEqual(@as(u16, 54321), mock_tx.last_dst.port);
}

test "engine: invalid Initial does not publish or retain a connection" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{ .max_connections = 2 });
    defer engine.deinit();
    const ev2 = engine.quicEngineV2();
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const client_dcid = trait.ConnectionId.init(&[_]u8{ 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28 });
    const client_scid = trait.ConnectionId.init(&[_]u8{ 0x31, 0x32, 0x33, 0x34 });
    var client_sec = try crypto.deriveInitialKeys(prov, client_dcid);
    defer client_sec.secureClear();
    var client_keys = try crypto.LevelCrypto.initClientInitial(prov, &client_sec);
    defer client_keys.deinit(prov);

    var payload: [256]u8 = undefined;
    var ppos: usize = 0;
    ppos += try frame.FrameWriter.writeCrypto(payload[ppos..], 0, "CLIENT_HELLO");
    ppos += try frame.FrameWriter.writePadding(payload[ppos..], 120 - ppos);
    var wire: [1200]u8 = @splat(0);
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
        payload[0..ppos],
        &wire,
    );
    wire[wire_len - 1] ^= 0xFF;
    const dgrams = [_]trans_p.UdpDatagram{.{ .data = wire[0..], .remote_ip = 0x7f000001, .remote_port = 54321 }};
    for (0..4) |i| {
        try testing.expectEqual(@as(u32, 0), try ev2.ingestBatch(&dgrams, 1000 + i));
        try testing.expectEqual(@as(usize, 0), engine.connections.count());
        try testing.expectEqual(@as(usize, 0), engine.active_conns.items.len);
    }
}

test "engine: unvalidated Initial flood is bounded and evicts oldest pending connection" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{
        .max_unvalidated_connections = 2,
    });
    defer engine.deinit();
    const ev2 = engine.quicEngineV2();
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    var first_dcid: trait.ConnectionId = undefined;
    for (0..3) |i| {
        var dcid_bytes: [8]u8 = undefined;
        dcid_bytes[0] = 0x40 + @as(u8, @intCast(i));
        @memset(dcid_bytes[1..], 0x11 + @as(u8, @intCast(i)));
        const dcid = trait.ConnectionId.init(&dcid_bytes);
        if (i == 0) first_dcid = dcid;
        const scid = trait.ConnectionId.init(&[_]u8{ 0x90, 0x91, 0x92, 0x93 });
        var sec = try crypto.deriveInitialKeys(prov, dcid);
        defer sec.secureClear();
        var keys = try crypto.LevelCrypto.initClientInitial(prov, &sec);
        defer keys.deinit(prov);

        var payload: [256]u8 = undefined;
        var pos: usize = 0;
        pos += try frame.FrameWriter.writeCrypto(payload[pos..], 0, "CLIENT_HELLO");
        pos += try frame.FrameWriter.writePadding(payload[pos..], 120 - pos);
        var wire: [1200]u8 = @splat(0);
        const wire_len = try crypto.protectLongPacket(prov, &keys, .initial, packet.QUIC_VERSION_V1, dcid, scid, &.{}, 0, 2, payload[0..pos], &wire);
        const dgrams = [_]trans_p.UdpDatagram{.{ .data = wire[0..], .remote_ip = 0x7f000001, .remote_port = @intCast(54000 + i) }};
        _ = wire_len;
        try testing.expectEqual(@as(u32, 1), try ev2.ingestBatch(&dgrams, 1000 + i));
    }
    try testing.expectEqual(@as(usize, 2), engine.active_conns.items.len);
    try testing.expectEqual(@as(usize, 2), engine.unvalidated_count);
    try testing.expect(!engine.connections.contains(first_dcid));
}

test "engine: NativeQuicEngine with real POSIX UDP loopback socket handshake" {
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
    @memset(wire_pkt[wire_len..1200], 0);
    _ = try client_transport.sendToAddr(server_addr, wire_pkt[0..1200]);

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
        _ = std.posix.poll(&pfd, 5) catch {
            swallowed.note(.poll);
        };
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
        _ = std.posix.poll(&pfd, 5) catch {
            swallowed.note(.poll);
        };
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

test "generateServerScid: 首字节保留 worker_id 亲和位，尾字节跨引擎全局唯一" {
    const testing = std.testing;

    // 两个 worker_id 相同的引擎 ≙ 真机上两个 App 进程里的同号 worker（zlwebserver 的
    // worker_id 是进程内局部序号）。旧实现尾部从 1 自增，两者会逐字节签出同一串 CID，
    // daemon 的 CID 路由表因此被后发者覆盖，1-RTT 报文投错 App → 握手后静默。
    var eng_a = try NativeQuicEngine.init(testing.allocator, QuicConfig{ .worker_id = 3 });
    defer eng_a.deinit();
    var eng_b = try NativeQuicEngine.init(testing.allocator, QuicConfig{ .worker_id = 3 });
    defer eng_b.deinit();

    var issued: [128]trait.ConnectionId = undefined;
    var n: usize = 0;
    for (0..64) |_| {
        for ([2]*NativeQuicEngine{ eng_a, eng_b }) |eng| {
            const cid = eng.generateServerScid(trait.ConnectionId.init("")) orelse return error.ConnectionIdExhausted;
            try testing.expectEqual(@as(u8, 3), cid.data[0]); // App 内跨核转发契约不变
            try testing.expectEqual(@as(u8, 8), cid.len);
            for (issued[0..n]) |prev| try testing.expect(!prev.eql(cid)); // 含跨引擎比对
            issued[n] = cid;
            n += 1;
        }
    }
}

test "engine: native admission limits and handshake lifetime" {
    const testing = std.testing;
    try testing.expectError(error.InvalidConnectionIdLength, NativeQuicEngine.init(testing.allocator, .{ .max_connection_id_length = 7 }));
    const engine = try NativeQuicEngine.init(testing.allocator, .{ .max_connections = 0, .max_connection_id_length = 12, .idle_timeout_ms = 0, .handshake_timeout_ms = 10000 });
    defer engine.deinit();
    const cid = engine.generateServerScid(trait.ConnectionId.init("")) orelse return error.ConnectionIdExhausted;
    try testing.expectEqual(@as(u8, 12), cid.len);
    const conn = try NativeConnection.init(testing.allocator, cid, trait.ConnectionId.init("peer0001"), .{}, engine.crypto_prov, null, null, 10, .cubic);
    try engine.connections.put(cid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    conn.created_at_ts = 10;
    engine.config.idle_timeout_ms = 9000;
    conn.peer_idle_timeout_ms = 5000;
    try testing.expectEqual(@as(u64, 10 + 5 * std.time.ns_per_s), engine.connectionDeadline(conn));
    engine.config.idle_timeout_ms = 0;
    conn.peer_idle_timeout_ms = 0;
    engine.earliest_expiry = engine.connectionDeadline(conn);
    conn.last_activity_ts = 9 * std.time.ns_per_s;
    try testing.expectEqual(@as(usize, 0), engine.checkAndHandleAllExpiries(10 * std.time.ns_per_s + 9, null));
    try testing.expectEqual(@as(usize, 1), engine.checkAndHandleAllExpiries(10 * std.time.ns_per_s + 10, null));
}

test "engine: unvalidated transmit budget accounts for offered and committed bytes" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const cid = trait.ConnectionId.init("budget01");
    const conn = try NativeConnection.init(testing.allocator, cid, trait.ConnectionId.init("peer0001"), .{}, engine.crypto_prov, null, null, 1, .cubic);
    try engine.connections.put(cid, conn);
    conn.gate.bytes_received = 3;
    for (0..3) |i| conn.pending_tx[i] = .{ .len = 4, .pn = @intCast(i) };
    conn.gate.tx_count = 3;
    conn.gate.tx_tail = 3;
    engine.markTxPending(conn);
    var buffers: [3][8]u8 = undefined;
    var out: [3]trait.TransmitDatagram = undefined;
    for (&out, 0..) |*slot, i| slot.* = .{ .data = &buffers[i], .dst_addr = .{} };
    const v2 = engine.quicEngineV2();
    try testing.expectEqual(@as(u32, 2), v2.pollTransmit(&out, 2));
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(u64, 4), conn.gate.bytes_sent);
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, 3));
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(u32, 0), v2.pollTransmit(&out, 4));
    conn.gate.address_validated = true;
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, 5));
    v2.onTxCommitted(1);
}

test "engine: driveAllTx preserves packet on send failure or short datagram" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const cid = trait.ConnectionId.init("sendfail");
    const conn = try NativeConnection.init(testing.allocator, cid, trait.ConnectionId.init("peer0001"), .{}, engine.crypto_prov, null, null, 1, .cubic);
    try engine.connections.put(cid, conn);
    conn.gate.address_validated = true;
    conn.pending_tx[0] = .{ .len = 4, .pn = 0 };
    conn.gate.tx_count = 1;
    conn.gate.tx_tail = 1;
    engine.markTxPending(conn);
    const Sender = struct {
        short: bool,
        pub fn sendToAddr(self: *@This(), _: trait.RemoteAddr, _: []const u8) !usize {
            if (self.short) return 2;
            return error.WouldBlock;
        }
    };
    var sender = Sender{ .short = false };
    try testing.expectError(error.WouldBlock, engine.driveAllTx(&sender));
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqual(@as(u64, 0), conn.gate.bytes_sent);
    try testing.expectEqual(@as(usize, 0), engine.tx_offered_count);
    sender.short = true;
    try testing.expectError(error.PartialDatagram, engine.driveAllTx(&sender));
    try testing.expectEqual(@as(usize, 1), conn.gate.tx_count);
    try testing.expectEqual(@as(u64, 0), conn.gate.bytes_sent);
    try testing.expectEqual(@as(usize, 0), engine.tx_offered_count);
}

test "engine: engine loss deadline runs before PTO and clears after timed detection" {
    const testing = std.testing;
    const engine = try NativeQuicEngine.init(testing.allocator, .{});
    defer engine.deinit();
    const scid = trait.ConnectionId.init("loss0001");
    const conn = try NativeConnection.init(testing.allocator, scid, trait.ConnectionId.init("peer0001"), .{ .ip = 0x7f000001, .port = 1234 }, engine.crypto_prov, null, null, 0, .cubic);
    try engine.connections.put(scid, conn);
    try engine.active_conns.append(testing.allocator, conn);
    conn.rtt.smoothed_rtt = 8_000_000;
    conn.rtt.latest_rtt = 8_000_000;
    try conn.initial_sent.onPacketSent(.{ .packet_number = 0, .time_sent_ns = 0, .bytes_sent = 100 });
    try conn.initial_sent.onPacketSent(.{ .packet_number = 1, .time_sent_ns = 1_000_000, .bytes_sent = 100 });
    _ = conn.initial_sent.onAckReceived(1, 0, 0, 2_000_000, 8_000_000, 8_000_000);
    conn.pto_deadline = 90_000_000;
    engine.earliest_expiry = conn.recoveryDeadline().?;
    const v2 = engine.quicEngineV2();
    try testing.expectEqual(@as(?u64, 9_000_000), v2.nextDeadline());
    v2.onTimeout(9_000_000);
    try testing.expectEqual(@as(usize, 0), conn.initial_sent.bytes_in_flight);
    try testing.expectEqual(@as(u32, 0), conn.pto_count);
    try testing.expectEqual(@as(?u64, null), conn.recoveryDeadline());
}
