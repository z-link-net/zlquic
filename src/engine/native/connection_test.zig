//! Native QUIC connection behavior tests.
const std = @import("std");
const connection_mod = @import("connection.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const retransmit = @import("retransmit.zig");
const cp = @import("../../crypto_provider.zig");
const tp = @import("../../tls_provider.zig");
const http3_server = @import("../../http3/server.zig");
const transport_params = @import("transport_params.zig");
const recovery = @import("recovery.zig");
const congestion = @import("congestion.zig");

const NativeConnection = connection_mod.NativeConnection;
const ConnectionId = connection_mod.ConnectionId;
const RemoteAddr = connection_mod.RemoteAddr;
const Header = connection_mod.Header;
const PacketType = connection_mod.PacketType;
const Frame = connection_mod.Frame;
const FrameWriter = connection_mod.FrameWriter;
const FrameIterator = connection_mod.FrameIterator;
const LevelCrypto = connection_mod.LevelCrypto;
const Stream = connection_mod.Stream;
const ConnectionState = connection_mod.ConnectionState;
const TxSpace = connection_mod.TxSpace;
const PendingTxPacket = connection_mod.PendingTxPacket;
const MAX_PENDING_TX = connection_mod.MAX_PENDING_TX;
const TxFastGate = connection_mod.TxFastGate;
const CryptoMessage = connection_mod.CryptoMessage;
const MAX_RETAINED_STREAMS = connection_mod.MAX_RETAINED_STREAMS;
const PendingResponses = connection_mod.PendingResponses;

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
