//! Native QUIC 连接行为测试。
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

test "connection: RFC 9220 CONNECT tunnel dispatches HEADERS early and streams DATA" {
    const testing = std.testing;
    const Mock = struct {
        dispatches: usize = 0,
        ends: usize = 0,
        resets: usize = 0,
        data: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },

        fn dispatch(ctx: ?*anyopaque, req: *const http3_server.Request, resp: *http3_server.Response, _: std.mem.Allocator) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            try testing.expectEqualStrings("CONNECT", req.method);
            try testing.expectEqualStrings("websocket", req.protocol);
            try testing.expectEqualStrings("/chat", req.path);
            self.dispatches += 1;
            resp.deferred = true;
            resp.tunnel = true;
        }
        fn onData(ctx: ?*anyopaque, _: []const u8, stream_id: i64, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (stream_id != 0) return;
            self.data.appendSlice(testing.allocator, data) catch return;
        }
        fn onEnd(ctx: ?*anyopaque, _: []const u8, stream_id: i64) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (stream_id == 0) self.ends += 1;
        }
        fn onReset(ctx: ?*anyopaque, _: []const u8, stream_id: i64) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (stream_id == 4) self.resets += 1;
        }
    };

    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();
    var mock = Mock{};
    defer mock.data.deinit(testing.allocator);
    conn.http3_dispatcher = .{
        .ctx = &mock,
        .dispatch_fn = Mock.dispatch,
        .tunnel = .{ .on_data = Mock.onData, .on_end = Mock.onEnd, .on_reset = Mock.onReset },
    };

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
    client_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    client_keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&client_keys.rx_iv, &iv);

    var wire: [2048]u8 = undefined;
    var payload: [1024]u8 = undefined;
    var pn: u64 = 0;
    const sendStream = struct {
        fn send(c: *NativeConnection, p: cp.CryptoProvider, ck: *LevelCrypto, pp: []u8, w: []u8, seq: *u64, sid: i64, off: u64, bytes: []const u8, fin: bool) !void {
            const plen = try FrameWriter.writeStream(pp, sid, off, bytes, fin);
            const wlen = try crypto.protectShortPacket(p, ck, c.scid, seq.*, 2, pp[0..plen], w);
            seq.* += 1;
            try c.ingestDatagram(w[0..wlen], 100 + seq.*);
        }
    };

    // CONNECT + :protocol=websocket 的 HEADERS 帧：不 FIN 也必须立即派发。
    const fields = [_]http3_server.Header{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/chat" },
        .{ .name = ":authority", .value = "unit.test" },
    };
    var block = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer block.deinit(testing.allocator);
    try @import("../../http3/qpack.zig").encodeHeaders(&fields, &block, testing.allocator);
    var head_bytes = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer head_bytes.deinit(testing.allocator);
    try http3_server.encodeFrame(http3_server.FrameType.HEADERS, block.items, &head_bytes, testing.allocator);
    try sendStream.send(conn, prov, &client_keys, &payload, &wire, &pn, 0, 0, head_bytes.items, false);
    try testing.expectEqual(@as(usize, 1), mock.dispatches);
    try testing.expect(conn.streams.get(0).?.h3_tunnel);
    try testing.expectEqual(@as(usize, 0), conn.streams.get(0).?.getRxData().len);

    // DATA 帧跨 STREAM 分段到达：帧头与载荷拆开，载荷应增量交付一次 "hello"。
    var data_frame = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer data_frame.deinit(testing.allocator);
    try http3_server.encodeFrame(http3_server.FrameType.DATA, "hello", &data_frame, testing.allocator);
    var off: u64 = head_bytes.items.len;
    try sendStream.send(conn, prov, &client_keys, &payload, &wire, &pn, 0, off, data_frame.items[0..4], false);
    off += 4;
    try sendStream.send(conn, prov, &client_keys, &payload, &wire, &pn, 0, off, data_frame.items[4..], false);
    off += data_frame.items.len - 4;
    try testing.expectEqualStrings("hello", mock.data.items);
    try testing.expectEqual(@as(usize, 0), mock.ends);

    // 未知扩展帧必须跳过，后续 DATA 帧继续交付；空 FIN 触发 end 回调一次。
    var extra = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer extra.deinit(testing.allocator);
    try http3_server.encodeFrame(0x21, "xyz", &extra, testing.allocator);
    try http3_server.encodeFrame(http3_server.FrameType.DATA, "!", &extra, testing.allocator);
    try sendStream.send(conn, prov, &client_keys, &payload, &wire, &pn, 0, off, extra.items[0..2], false);
    off += 2;
    try sendStream.send(conn, prov, &client_keys, &payload, &wire, &pn, 0, off, extra.items[2..], true);
    try testing.expectEqualStrings("hello!", mock.data.items);
    try testing.expectEqual(@as(usize, 1), mock.ends);

    // 第二条隧道流被对端 RESET_STREAM 取消：通知 on_reset。
    try sendStream.send(conn, prov, &client_keys, &payload, &wire, &pn, 4, 0, head_bytes.items, false);
    try testing.expectEqual(@as(usize, 2), mock.dispatches);
    const rlen = try FrameWriter.writeResetStream(&payload, 4, 0x10c, @intCast(head_bytes.items.len));
    const wlen = try crypto.protectShortPacket(prov, &client_keys, conn.scid, pn, 2, payload[0..rlen], &wire);
    try conn.ingestDatagram(wire[0..wlen], 500);
    try testing.expectEqual(@as(usize, 1), mock.resets);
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
        .{ .request = &.{ 1, 5, 0 }, .code = 0x106 }, // 截断的 HEADERS 载荷
        .{ .request = &.{0x40}, .code = 0x106 }, // 截断的帧类型
        .{ .request = &.{ 0, 0 }, .code = 0x105 }, // HEADERS 之前的 DATA
        .{ .request = &.{ 1, 4, 0, 0, 0xff, 0x7f }, .code = 0x200 }, // 无效的 QPACK 索引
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

    // 1. 报文 0：不带 FIN 的普通流数据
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
    conn.consumePendingTxAt(201); // 已入队探测报文在迟到 ACK 下仍安全存活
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

test "connection: resetLocalStream sends RESET_STREAM once and blocks further writes" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    try conn.sendStreamData(3, "abc", false);
    conn.consumePendingTxAt(100);
    try conn.resetLocalStream(3, 0x10c);
    try testing.expect(conn.stream_tx_reset.contains(3));
    try testing.expectError(error.StreamAlreadyFinished, conn.sendStreamData(3, "d", false));
    const tx_before = conn.gate.tx_count;
    const ledger_before = conn.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.application)];
    try conn.resetLocalStream(3, 0x10c);
    try testing.expectEqual(tx_before, conn.gate.tx_count);
    try testing.expectEqual(ledger_before, conn.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.application)]);
    // 服务端本地连接上，client_bidi(0) 不是本端发起流。
    try testing.expectError(error.InvalidStreamState, conn.resetLocalStream(0, 0x10c));
}

test "connection: sendStopSending queues once and validates receive direction" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();
    // 服务端本地连接：client_uni(2) 是收到的单向流，允许 STOP_SENDING。
    try conn.sendStopSending(2, 0x10c);
    try testing.expect(conn.stream_rx_stop_sending.contains(2));
    const tx_before = conn.gate.tx_count;
    const ledger_before = conn.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.application)];
    try conn.sendStopSending(2, 0x10c);
    try testing.expectEqual(tx_before, conn.gate.tx_count);
    try testing.expectEqual(ledger_before, conn.retransmit_ledger.space_entry_counts[@intFromEnum(retransmit.Space.application)]);
    // server_uni(3) 是本端发送方向，禁止对其发 STOP_SENDING。
    try testing.expectError(error.InvalidStreamState, conn.sendStopSending(3, 0x10c));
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
    // SETTINGS 帧逐字节切分，后跟一个未知帧，其
    // 载荷同样切分。未知载荷在到达时被消费。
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
    // 非最小 QUIC 流类型跨报文切分，随后容量为 0。
    try enc.ingestRxDataAtOffset(0, &.{0x40}, false);
    try conn.processPeerUniStream(2, enc);
    try enc.ingestRxDataAtOffset(1, &.{0x02}, false);
    try conn.processPeerUniStream(2, enc);
    try enc.ingestRxDataAtOffset(2, &.{0x20}, false);
    try conn.processPeerUniStream(2, enc);
    try std.testing.expectEqual(@as(usize, 0), enc.getRxData().len);
    const dec = try Stream.init(a, 6);
    try conn.streams.put(a, 6, dec);
    // 带切分前缀整数的 Stream Cancellation 在容量 0 时合法。
    try dec.ingestRxDataAtOffset(0, &.{ 0x03, 0x7f }, false);
    try conn.processPeerUniStream(6, dec);
    try std.testing.expectEqual(@as(usize, 1), dec.getRxData().len);
    try dec.ingestRxDataAtOffset(2, &.{0x01}, false);
    try conn.processPeerUniStream(6, dec);
    try std.testing.expectEqual(@as(usize, 0), dec.getRxData().len);
    // 非零容量立即被拒绝，无需等待该整数。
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
    connection_response.sweepReclaimableStreams(conn);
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
        try testing.expect(!connection_tx.trackerHasCapacity(conn, space, 1));
        _ = tracker.onAckReceived(1, 1, 0, 1, 1, 1);
        try testing.expect(connection_tx.trackerHasCapacity(conn, space, 1));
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
    // 稀疏 ACK 会回收乱序报文，并将足够旧的报文标记为丢失。
    try conn.onAck(&conn.app_space, &conn.app_sent, .{ .largest_acknowledged = count - 1, .ack_delay = 0, .first_ack_range = 0 });
    try testing.expect(conn.app_sent.count < count);
    // ACK 整个窗口；即使更早的副本已丢失，账本也必须释放载荷。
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

test "connection: probePath records challenge and PATH_RESPONSE validates it" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    const token = [8]u8{ 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7 };
    try conn.probePath(token);
    try testing.expect(conn.path_challenge != null);
    try testing.expectEqualStrings(&token, &conn.path_challenge.?);
    try testing.expect(conn.peekPendingTx() != null);

    // 不匹配的 response 不得清除 outstanding challenge。
    var wrong = token;
    wrong[0] ^= 0xff;
    try testing.expect(!conn.onPathResponse(wrong));
    try testing.expect(conn.path_challenge != null);
    try testing.expect(!conn.path_validated);

    try testing.expect(conn.onPathResponse(token));
    try testing.expect(conn.path_challenge == null);
    try testing.expect(conn.path_validated);
    // 重复 response 不再重复确认。
    try testing.expect(!conn.onPathResponse(token));
}

test "connection: inbound PATH_CHALLENGE queues matching PATH_RESPONSE" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();

    const key = [_]u8{0x44} ** 16;
    const iv = [_]u8{0x55} ** 12;
    const hp = [_]u8{0x66} ** 16;
    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &iv);

    var peer_keys = LevelCrypto{};
    defer peer_keys.deinit(prov);
    peer_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key, &iv);
    peer_keys.tx_hp = try prov.hpCreate(&hp);
    @memcpy(&peer_keys.tx_iv, &iv);
    // 入向挑战用服务端 rx 密钥（与上面一致）；解出响应必须用服务端 tx 密钥。
    const server_tx_key = [_]u8{0x11} ** 16;
    const server_tx_iv = [_]u8{0x22} ** 12;
    const server_tx_hp = [_]u8{0x33} ** 16;
    peer_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &server_tx_key, &server_tx_iv);
    peer_keys.rx_hp = try prov.hpCreate(&server_tx_hp);
    @memcpy(&peer_keys.rx_iv, &server_tx_iv);

    const token = [8]u8{ 9, 8, 7, 6, 5, 4, 3, 2 };
    var plaintext: [9]u8 = undefined;
    _ = try FrameWriter.writePathChallenge(&plaintext, token);
    var wire: [1500]u8 = undefined;
    const wire_len = try crypto.protectShortPacket(prov, &peer_keys, ConnectionId.init("server05"), 0, 2, &plaintext, &wire);
    _ = try conn.handleShortPacket(wire[0..wire_len]);

    const pkt = conn.peekPendingTx() orelse return error.TestExpectedResponse;
    var out: [1500]u8 = undefined;
    const unprotected = try crypto.unprotectPacket(prov, &peer_keys, pkt.slice(), 0, 8, &out);
    var iter = FrameIterator.init(unprotected.payload);
    const f = (try iter.next()) orelse return error.TestExpectedResponse;
    switch (f) {
        .path_response => |data| try testing.expectEqualSlices(u8, &token, &data),
        else => return error.TestUnexpectedFrame,
    }
}

test "connection: migration challenge promotes candidate only after matching PATH_RESPONSE" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    const old = conn.remote_addr;
    const candidate = RemoteAddr{ .ip = 0x0a000001, .port = 5555, .family = .ipv4 };
    try testing.expect(conn.startMigrationTo(candidate, 100));
    conn.noteCandidateBytesReceived(1200);
    try testing.expect(conn.candidate_addr != null);
    try testing.expect(conn.candidate_addr.?.eql(candidate));
    const token = conn.path_challenge.?;
    const pkt = conn.peekPendingTx() orelse return error.TestExpectedChallenge;
    try testing.expect(pkt.dst_addr != null);
    try testing.expect(pkt.dst_addr.?.eql(candidate));

    var wrong = token;
    wrong[0] ^= 0xff;
    try testing.expect(!conn.onPathResponse(wrong));
    try testing.expect(conn.candidate_addr != null);
    try testing.expect(conn.remote_addr.eql(old));

    try testing.expect(conn.onPathResponse(token));
    try testing.expect(conn.remote_addr.eql(candidate));
    try testing.expect(conn.candidate_addr == null);
    try testing.expect(conn.path_validated);
}

test "connection: preferred_address starts migration to the advertised address" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    // IPv4 优先。
    const v4 = transport_params.PreferredAddress{ .ipv4_addr = .{ 10, 0, 0, 9 }, .ipv4_port = 4433 };
    try testing.expect(conn.applyPreferredAddress(v4, 100));
    try testing.expect(conn.candidate_addr != null);
    try testing.expect(conn.candidate_addr.?.eql(RemoteAddr{ .ip = 0x0a000009, .port = 4433, .family = .ipv4 }));

    // IPv4 未提供时回退 IPv6。
    const conn6 = try testStreamConnection(testing.allocator, provider.provider());
    defer conn6.deinit();
    const v6 = transport_params.PreferredAddress{
        .ipv6_addr = [_]u8{0} ** 15 ++ [_]u8{1},
        .ipv6_port = 4434,
    };
    try testing.expect(conn6.applyPreferredAddress(v6, 100));
    try testing.expect(conn6.candidate_addr != null);
    try testing.expect(conn6.candidate_addr.?.family == .ipv6);
}

test "connection: applyServerTransportParams applies peer limits and preferred address" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    const preferred = transport_params.PreferredAddress{ .ipv4_addr = .{ 10, 0, 0, 7 }, .ipv4_port = 4433 };
    var buf: [512]u8 = undefined;
    const encoded = try transport_params.encodeServerWithPreferred(&buf, .{}, ConnectionId.init("origdcid"), ConnectionId.init("serv01"), null, preferred);
    try conn.applyServerTransportParams(encoded, 100);
    try testing.expectEqual(@as(u64, 1472), conn.peer_max_udp_payload_size);
    try testing.expectEqual(transport_params.native_initial_max_data, conn.max_data_remote);
    try testing.expect(conn.candidate_addr != null);
    try testing.expect(conn.candidate_addr.?.eql(RemoteAddr{ .ip = 0x0a000007, .port = 4433, .family = .ipv4 }));
}

test "connection: disable_active_migration blocks preferred-address migration" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    const preferred = transport_params.PreferredAddress{ .ipv4_addr = .{ 10, 0, 0, 8 }, .ipv4_port = 4433 };
    var buf: [512]u8 = undefined;
    var cfg = @import("../../config.zig").QuicConfig{};
    cfg.enable_connection_migration = false;
    const disabled = try transport_params.encodeServerWithPreferred(&buf, cfg, ConnectionId.init("origdcid"), ConnectionId.init("serv01"), null, preferred);
    try conn.applyServerTransportParams(disabled, 100);
    try testing.expect(conn.peer_disable_active_migration);
    try testing.expect(conn.candidate_addr == null);
}

test "connection: multiple migration candidates validate concurrently" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    const a = RemoteAddr{ .ip = 0x0a00000a, .port = 5001, .family = .ipv4 };
    const b = RemoteAddr{ .ip = 0x0a00000b, .port = 5002, .family = .ipv4 };
    try testing.expect(conn.startMigrationTo(a, 100));
    try testing.expect(conn.candidate_addr != null and conn.candidate_addr.?.eql(a));
    // 主候选占用时，新地址作为并发候选追加，不抢占主候选。
    try testing.expect(conn.startMigrationTo(b, 100));
    try testing.expect(conn.candidate_addr.?.eql(a));
    try testing.expect(conn.extra_candidates[0] != null and conn.extra_candidates[0].?.addr.eql(b));

    // 两个候选各自累积抗放大额度并发出独立 token。
    conn.noteCandidateBytesReceived(1200);
    conn.noteCandidateBytesReceivedFor(b, 1200);
    const primary_token = conn.path_challenge orelse return error.TestExpectedChallenge;
    const extra_token = conn.extra_candidates[0].?.challenge orelse return error.TestExpectedChallenge;
    try testing.expect(!std.mem.eql(u8, &primary_token, &extra_token));

    // 响应并发候选的 token → 晋升到 b 并清空所有候选。
    try testing.expect(conn.onPathResponse(extra_token));
    try testing.expect(conn.remote_addr.eql(b));
    try testing.expect(conn.candidate_addr == null);
    try testing.expect(conn.extra_candidates[0] == null);
}

test "connection: per-path PMTUD raises MTU, caps on loss, resets on migration" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    // 默认关闭：不探测，MTU 保持 QUIC 最小值 1200。
    try testing.expectEqual(@as(u32, 1200), conn.effectiveMaxDatagramSize());
    try testing.expectEqual(@as(u32, 0), conn.beginMtuProbe(1_000));

    // 打开后探测到 1264，ACK 后提升。
    conn.config.enable_pmtud = true;
    const target1 = conn.beginMtuProbe(2_000_000_000);
    try testing.expectEqual(@as(u32, 1264), target1);
    connection_mtu.onMtuProbeAcked(conn);
    try testing.expectEqual(@as(u32, 1264), conn.effectiveMaxDatagramSize());

    // 下一次探测丢失 → 收紧上限，MTU 维持已确认值。
    const target2 = conn.beginMtuProbe(4_000_000_000);
    try testing.expectEqual(@as(u32, 1328), target2);
    connection_mtu.onMtuProbeLost(conn);
    try testing.expectEqual(@as(u32, 1264), conn.effectiveMaxDatagramSize());
    try testing.expect(conn.mtuCeiling() <= 1327);

    // 迁移晋升到新路径后回落到 1200。
    const cand = RemoteAddr{ .ip = 0x0a0000c8, .port = 5000, .family = .ipv4 };
    connection_migration.promoteCandidate(conn, cand);
    try testing.expectEqual(@as(u32, 1200), conn.effectiveMaxDatagramSize());
}

test "connection: validation ingress ignores app frames and applies PATH_RESPONSE" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = provider.provider();
    const conn = try testStreamConnection(testing.allocator, prov);
    defer conn.deinit();

    // 服务端 rx = peer tx（发往服务端的包）；服务端 tx 由 testStreamConnection 固定。
    const peer_key = [_]u8{0x77} ** 16;
    const peer_iv = [_]u8{0x88} ** 12;
    const peer_hp = [_]u8{0x99} ** 16;
    conn.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &peer_key, &peer_iv);
    conn.app_space.crypto_keys.rx_hp = try prov.hpCreate(&peer_hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &peer_iv);

    var peer_keys = LevelCrypto{};
    defer peer_keys.deinit(prov);
    peer_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &peer_key, &peer_iv);
    peer_keys.tx_hp = try prov.hpCreate(&peer_hp);
    @memcpy(&peer_keys.tx_iv, &peer_iv);

    const old = conn.remote_addr;
    const candidate = RemoteAddr{ .ip = 0x0a000002, .port = 6666, .family = .ipv4 };
    try testing.expect(conn.startMigrationTo(candidate, 100));
    conn.noteCandidateBytesReceived(1200);
    const token = conn.path_challenge.?;

    var wire: [1500]u8 = undefined;
    var app_payload: [64]u8 = undefined;
    const app_len = try FrameWriter.writeStream(&app_payload, 0, 0, "APP", false);
    const app_wire_len = try crypto.protectShortPacket(prov, &peer_keys, ConnectionId.init("server05"), 0, 2, app_payload[0..app_len], &wire);
    try connection_migration.ingestValidationDatagram(conn, wire[0..app_wire_len], 200);
    try testing.expectEqual(@as(usize, 0), conn.streams.count());
    try testing.expect(conn.remote_addr.eql(old));
    try testing.expect(conn.candidate_addr != null);
    try testing.expect(conn.path_challenge != null);

    var resp_payload: [9]u8 = undefined;
    _ = try FrameWriter.writePathResponse(&resp_payload, token);
    const resp_wire_len = try crypto.protectShortPacket(prov, &peer_keys, ConnectionId.init("server05"), 1, 2, &resp_payload, &wire);
    try connection_migration.ingestValidationDatagram(conn, wire[0..resp_wire_len], 300);
    try testing.expect(conn.remote_addr.eql(candidate));
    try testing.expect(conn.candidate_addr == null);
    try testing.expect(conn.path_validated);
}

test "connection: candidate path challenge waits for 3x amplification allowance" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    const candidate = RemoteAddr{ .ip = 0x0a000003, .port = 7777, .family = .ipv4 };
    try testing.expect(conn.startMigrationTo(candidate, 100));
    try testing.expect(conn.path_challenge == null);
    try testing.expect(conn.peekPendingTx() == null);

    // 10 字节只能放大到 30，低于挑战报文上界，必须继续等待。
    conn.noteCandidateBytesReceived(10);
    try testing.expect(conn.path_challenge == null);
    try testing.expect(!connection_migration.candidateAllows(conn, 64));
    try testing.expect(conn.peekPendingTx() == null);

    // 累计 110 字节后额度足够，发出挑战。
    conn.noteCandidateBytesReceived(100);
    try testing.expect(connection_migration.candidateAllows(conn, 64));
    try testing.expect(conn.path_challenge != null);
    try testing.expect(conn.peekPendingTx() != null);
}

test "connection: timed-out migration candidate is cleared so it can restart" {
    const testing = std.testing;
    var provider = cp.DefaultCryptoProvider.init(testing.allocator);
    const conn = try testStreamConnection(testing.allocator, provider.provider());
    defer conn.deinit();

    const candidate = RemoteAddr{ .ip = 0x0a000004, .port = 8888, .family = .ipv4 };
    try testing.expect(conn.startMigrationTo(candidate, 1_000));
    conn.noteCandidateBytesReceived(1200);
    try testing.expect(conn.path_challenge != null);
    try testing.expect(conn.candidate_addr != null);

    // 未超时不得清理。
    connection_migration.expireCandidateIfTimedOut(conn, 1_000 + std.time.ns_per_ms);
    try testing.expect(conn.candidate_addr != null);
    try testing.expect(conn.path_challenge != null);

    // 超过 max(3×PTO, 1s) 后清理，下一次陌生地址可重新发起。
    connection_migration.expireCandidateIfTimedOut(conn, 1_000 + 2 * std.time.ns_per_s);
    try testing.expect(conn.candidate_addr == null);
    try testing.expect(conn.path_challenge == null);
    try testing.expectEqual(@as(u64, 0), conn.candidate_bytes_received);
    try testing.expectEqual(@as(u64, 0), conn.candidate_bytes_sent);
    try testing.expect(conn.startMigrationTo(candidate, 1_000 + 3 * std.time.ns_per_s));
}

// ============================================================================
// H3 server push / priority
// ============================================================================

const short_packet = @import("short_packet.zig");
const connection_response = @import("connection_response.zig");
const connection_migration = @import("connection_migration.zig");
const connection_mtu = @import("connection_mtu.zig");
const connection_tx = @import("connection_tx.zig");

const push_headers = [_]http3_server.Header{
    .{ .name = "content-type", .value = "text/css" },
};

const PushDispatchCtx = struct {
    big: []const u8,
};

fn pushDispatch(
    ctx: ?*anyopaque,
    req: *const http3_server.Request,
    resp: *http3_server.Response,
    allocator: std.mem.Allocator,
) anyerror!void {
    _ = allocator;
    const c: *const PushDispatchCtx = @ptrCast(@alignCast(ctx.?));
    if (std.mem.eql(u8, req.path, "/style.css")) {
        resp.status = 200;
        resp.headers = &push_headers;
        resp.body = "body{}";
    } else if (std.mem.eql(u8, req.path, "/big")) {
        resp.status = 200;
        resp.body = c.big;
    } else {
        resp.status = 404;
    }
}

const H3PushFake = struct {
    allocator: std.mem.Allocator,
    http3_dispatcher: ?connection_mod.Http3Dispatcher = null,
    peer_max_push_id: ?u64 = 16,
    next_push_id: u64 = 0,
    next_server_uni_id: i64 = 7,
    max_streams_remote_uni: u64 = 100,
    stream_ids: std.ArrayListUnmanaged(i64) = .empty,
    payloads: std.ArrayListUnmanaged([]u8) = .empty,
    stream_priorities: std.AutoHashMapUnmanaged(i64, http3_server.PriorityField) = .empty,
    push_priorities: std.AutoHashMapUnmanaged(u64, http3_server.PriorityField) = .empty,
    push_stream_ids: std.AutoHashMapUnmanaged(u64, i64) = .empty,

    pub fn queueResponseOwned(self: *H3PushFake, stream_id: i64, owned: []u8) !void {
        try self.stream_ids.append(self.allocator, stream_id);
        try self.payloads.append(self.allocator, owned);
    }

    fn deinit(self: *H3PushFake) void {
        for (self.payloads.items) |p| self.allocator.free(p);
        self.payloads.deinit(self.allocator);
        self.stream_ids.deinit(self.allocator);
        self.stream_priorities.deinit(self.allocator);
        self.push_priorities.deinit(self.allocator);
        self.push_stream_ids.deinit(self.allocator);
    }
};

test "native: H3 push promise respects MAX_PUSH_ID and 64 KiB body cap" {
    var fake = H3PushFake{ .allocator = std.testing.allocator };
    defer fake.deinit();
    const big = try std.testing.allocator.alloc(u8, 64 * 1024 + 1);
    defer std.testing.allocator.free(big);
    @memset(big, 'x');
    var dctx = PushDispatchCtx{ .big = big };
    fake.http3_dispatcher = .{ .ctx = @ptrCast(&dctx), .dispatch_fn = &pushDispatch };

    const req = http3_server.Request{ .authority = "example.test", .scheme = "https" };
    var paths: [2][256]u8 = undefined;
    var lens: [2]usize = undefined;
    @memcpy(paths[0][0..10], "/style.css");
    lens[0] = 10;
    @memcpy(paths[1][0..4], "/big");
    lens[1] = 4;

    try fake.push_priorities.put(std.testing.allocator, 0, .{ .element_id = 0, .urgency = 1, .incremental = false });
    var promises = std.ArrayListUnmanaged(u8).empty;
    defer promises.deinit(std.testing.allocator);
    short_packet.executeH3PushPromises(&fake, &req, &paths, &lens, 2, &promises);

    try std.testing.expectEqual(@as(usize, 1), fake.stream_ids.items.len);
    try std.testing.expectEqual(@as(i64, 7), fake.stream_ids.items[0]);
    try std.testing.expectEqual(@as(u64, 1), fake.next_push_id);
    try std.testing.expectEqual(@as(i64, 11), fake.next_server_uni_id);
    try std.testing.expectEqual(@as(u8, 1), fake.stream_priorities.get(7).?.urgency);
    try std.testing.expectEqual(@as(i64, 7), fake.push_stream_ids.get(0).?);
    try std.testing.expect(promises.items.len > 0);
    try std.testing.expectEqual(@as(u8, 0x05), promises.items[0]); // PUSH_PROMISE
    try std.testing.expect(fake.payloads.items[0][0] == 0x01); // StreamType.PUSH
    try std.testing.expect(fake.payloads.items[0][1] == 0x00); // push_id 0

    // 未收到 MAX_PUSH_ID：不得推送。
    const before = promises.items.len;
    fake.peer_max_push_id = null;
    short_packet.executeH3PushPromises(&fake, &req, &paths, &lens, 1, &promises);
    try std.testing.expectEqual(@as(usize, 1), fake.stream_ids.items.len);
    try std.testing.expectEqual(before, promises.items.len);

    // 对端 server-uni 流额度不足：next_server_uni_id=11 → stream index 2。
    fake.peer_max_push_id = 16;
    fake.max_streams_remote_uni = 2;
    short_packet.executeH3PushPromises(&fake, &req, &paths, &lens, 1, &promises);
    try std.testing.expectEqual(@as(usize, 1), fake.stream_ids.items.len);
}

test "native: H3 priority ordering uses urgency then incremental" {
    var map: std.AutoHashMapUnmanaged(i64, http3_server.PriorityField) = .empty;
    defer map.deinit(std.testing.allocator);
    try map.put(std.testing.allocator, 1, .{ .element_id = 1, .urgency = 3, .incremental = false });
    try map.put(std.testing.allocator, 2, .{ .element_id = 2, .urgency = 1, .incremental = false });
    try map.put(std.testing.allocator, 3, .{ .element_id = 3, .urgency = 1, .incremental = true });
    const fake = struct {
        stream_priorities: *std.AutoHashMapUnmanaged(i64, http3_server.PriorityField),
    }{ .stream_priorities = &map };

    try std.testing.expect(connection_response.responsePriorityLess(fake, 2, 1));
    try std.testing.expect(!connection_response.responsePriorityLess(fake, 1, 2));
    try std.testing.expect(connection_response.responsePriorityLess(fake, 2, 3));
    try std.testing.expect(!connection_response.responsePriorityLess(fake, 3, 2));
    // 未知流按 urgency=3、非 incremental，与同为 3 的流 1 比较退化为 id 顺序。
    try std.testing.expect(connection_response.responsePriorityLess(fake, 1, 9));
}
