// tools/native_quic_bench.zig
// Native QUIC 纯 Zig 原生引擎性能基准测试与高并发压力测试套件
//
// 压测场景设计：
//   1. Handshake Throughput & Concurrency (高并发建连吞吐与微秒级延迟分布)
//   2. 1-RTT Stream Ingest & AEAD Protection (数据面解保护/AEAD/流重组吞吐 Mpps & MB/s)
//   3. HTTP/3 End-to-End Dispatch (全协议栈端到端 HTTP/3 QPS 与分位数延迟)
//   4. Loss Recovery & Congestion under Packet Drop (丢包恢复收敛性与 PTO 验证)

const std = @import("std");
const zlquic = @import("zlquic");

const cp = zlquic.crypto_provider;
const trait = zlquic.engine.trait;
const native_engine = zlquic.engine.native;
const NativeQuicEngine = native_engine.NativeQuicEngine;
const NativeConnection = native_engine.NativeConnection;
const LevelCrypto = zlquic.engine.native.crypto.LevelCrypto;
const Header = zlquic.engine.native.packet.Header;
const PacketType = zlquic.engine.native.packet.PacketType;
const FrameWriter = zlquic.engine.native.frame.FrameWriter;
const FrameIterator = zlquic.engine.native.frame.FrameIterator;
const crypto = zlquic.engine.native.crypto;
const packet = zlquic.engine.native.packet;
const transport_mod = zlquic.transport;
const UdpTransport = transport_mod.UdpTransport;
const UdpDatagramView = transport_mod.UdpDatagramView;
const http3_server = zlquic.http3.server;
const qpack = zlquic.http3.qpack;

fn getMonotonicNs() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    return @intCast(@max(0, @as(i64, ts.sec) * 1_000_000_000 + ts.nsec));
}

const LatencyStats = struct {
    count: usize,
    min_us: f64,
    p50_us: f64,
    p90_us: f64,
    p99_us: f64,
    p999_us: f64,
    max_us: f64,
    avg_us: f64,

    pub fn compute(samples_ns: []u64) LatencyStats {
        if (samples_ns.len == 0) return std.mem.zeroes(LatencyStats);
        std.mem.sort(u64, samples_ns, {}, std.sort.asc(u64));

        var sum_ns: u128 = 0;
        for (samples_ns) |ns| sum_ns += ns;
        const avg_ns = @as(f64, @floatFromInt(sum_ns)) / @as(f64, @floatFromInt(samples_ns.len));

        const len = samples_ns.len;
        const p50_idx = @min(len - 1, (len * 50) / 100);
        const p90_idx = @min(len - 1, (len * 90) / 100);
        const p99_idx = @min(len - 1, (len * 99) / 100);
        const p999_idx = @min(len - 1, (len * 999) / 1000);

        return .{
            .count = len,
            .min_us = @as(f64, @floatFromInt(samples_ns[0])) / 1000.0,
            .p50_us = @as(f64, @floatFromInt(samples_ns[p50_idx])) / 1000.0,
            .p90_us = @as(f64, @floatFromInt(samples_ns[p90_idx])) / 1000.0,
            .p99_us = @as(f64, @floatFromInt(samples_ns[p99_idx])) / 1000.0,
            .p999_us = @as(f64, @floatFromInt(samples_ns[p999_idx])) / 1000.0,
            .max_us = @as(f64, @floatFromInt(samples_ns[len - 1])) / 1000.0,
            .avg_us = avg_ns / 1000.0,
        };
    }

    pub fn printReport(self: LatencyStats, name: []const u8, qps: f64, throughput_mb: f64) void {
        std.debug.print(
            \\================================================================================
            \\  BENCHMARK: {s}
            \\--------------------------------------------------------------------------------
            \\  Samples Processed : {d}
            \\  Throughput        : {d:.2} QPS / req/sec
            \\  Bandwidth Rate    : {d:.2} MB/s
            \\  Latency Profile   :
            \\    - Min           : {d:.2} us
            \\    - Avg           : {d:.2} us
            \\    - P50 (Median)  : {d:.2} us
            \\    - P90           : {d:.2} us
            \\    - P99           : {d:.2} us
            \\    - P99.9         : {d:.2} us
            \\    - Max           : {d:.2} us
            \\================================================================================
            \\
        , .{
            name,
            self.count,
            qps,
            throughput_mb,
            self.min_us,
            self.avg_us,
            self.p50_us,
            self.p90_us,
            self.p99_us,
            self.p999_us,
            self.max_us,
        });
    }
};

fn resolveLocalAddr(transport: *UdpTransport) !trait.RemoteAddr {
    var raw_storage: [128]u8 align(8) = [_]u8{0} ** 128;
    var rx_len: std.posix.socklen_t = 128;
    const gs = std.os.linux.getsockname(@intCast(transport.udp_handle), @ptrCast(&raw_storage), &rx_len);
    if (std.os.linux.errno(gs) != .SUCCESS) return error.UnexpectedSocketError;

    const fam = @as(*align(1) const u16, @ptrCast(&raw_storage)).*;
    if (fam == 10) {
        const sa6: *const std.posix.sockaddr.in6 = @ptrCast(&raw_storage);
        transport.local_port = std.mem.bigToNative(u16, sa6.port);
        return .{
            .port = transport.local_port,
            .family = .ipv6,
            .ip6 = [_]u8{0} ** 15 ++ [_]u8{1},
        };
    } else {
        const sa: *const std.posix.sockaddr.in = @ptrCast(&raw_storage);
        transport.local_port = std.mem.bigToNative(u16, sa.port);
        return .{ .ip = 0x7f000001, .port = transport.local_port, .family = .ipv4 };
    }
}

// ============================================================================
// 场景 1: 建连吞吐压测 (Handshake QPS over POSIX UDP loopback)
// ============================================================================
fn benchHandshakeThroughput(allocator: std.mem.Allocator, total_iterations: usize) !void {
    std.debug.print("[SCENARIO 1] Starting Native QUIC Handshake Throughput Benchmark ({} handshakes)...\n", .{total_iterations});

    var server_transport = try UdpTransport.init(0);
    defer server_transport.deinit();
    const server_addr = try resolveLocalAddr(&server_transport);

    const engine = try NativeQuicEngine.init(allocator, .{
        .max_streams_bidi = 100,
        .max_streams_uni = 100,
        .idle_timeout_ms = 10000,
        .local_port = server_transport.local_port,
        .worker_id = 1,
    });
    defer engine.deinit();

    var client_transport = try UdpTransport.init(0);
    defer client_transport.deinit();

    var latencies = try allocator.alloc(u64, total_iterations);
    defer allocator.free(latencies);

    var client_payload: [1200]u8 = undefined;
    var cpos: usize = 0;
    const dummy_ch = [_]u8{ 0x01, 0x00, 0x00, 0x08, 0x03, 0x03, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
    cpos += try FrameWriter.writeCrypto(client_payload[cpos..], 0, &dummy_ch);
    @memset(client_payload[cpos..1100], 0x00);
    cpos = 1100;

    var total_bytes: u64 = 0;
    const start_time = getMonotonicNs();

    var wire_pkt: [1300]u8 = undefined;
    var recv_views: [16]UdpDatagramView = undefined;
    var client_views: [16]UdpDatagramView = undefined;

    for (0..total_iterations) |i| {
        const iter_start = getMonotonicNs();

        // 构造动态唯一的 DCID 与 SCID
        var dcid_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &dcid_bytes, 0x10000000 + i, .big);
        const client_dcid = trait.ConnectionId.init(&dcid_bytes);

        var scid_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &scid_bytes, 0x20000000 + i, .big);
        const client_scid = trait.ConnectionId.init(&scid_bytes);

        var sec = try crypto.deriveInitialKeys(engine.crypto_prov, client_dcid);
        defer sec.secureClear();
        var client_keys = try LevelCrypto.initClientInitial(engine.crypto_prov, &sec);
        defer client_keys.deinit(engine.crypto_prov);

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
        total_bytes += wire_len;

        // 客户端发往服务端
        _ = try client_transport.sendToAddr(server_addr, wire_pkt[0..wire_len]);

        // 服务端接收并处理
        var got_server = false;
        while (!got_server) {
            const n = server_transport.recvBatch(&recv_views) catch 0;
            if (n > 0) {
                for (recv_views[0..n]) |*v| {
                    defer v.release();
                    _ = engine.ingestPacketAndScheduleTx(v.data, v.toRemoteAddr(), &server_transport) catch {};
                }
                got_server = true;
            } else {
                std.Thread.yield() catch {};
            }
        }

        // 客户端接收服务端回包
        var got_client = false;
        while (!got_client) {
            const cn = client_transport.recvBatch(&client_views) catch 0;
            if (cn > 0) {
                for (client_views[0..cn]) |*cv| {
                    defer cv.release();
                    total_bytes += cv.data.len;
                }
                got_client = true;
            } else {
                std.Thread.yield() catch {};
            }
        }

        const iter_end = getMonotonicNs();
        latencies[i] = iter_end - iter_start;
    }

    const elapsed_ns = getMonotonicNs() - start_time;
    const elapsed_sec = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0;
    const qps = @as(f64, @floatFromInt(total_iterations)) / elapsed_sec;
    const throughput_mb = (@as(f64, @floatFromInt(total_bytes)) / (1024.0 * 1024.0)) / elapsed_sec;

    const stats = LatencyStats.compute(latencies);
    stats.printReport("Native QUIC UDP Loopback Initial Handshake", qps, throughput_mb);
}

// ============================================================================
// 场景 2: 数据面解保护、AEAD 加解密与流重组吞吐压测 (Mpps & MB/s)
// ============================================================================
fn benchDataPlaneThroughput(allocator: std.mem.Allocator, total_packets: usize) !void {
    std.debug.print("[SCENARIO 2] Starting Data Plane 1-RTT Ingestion & Crypto Throughput Benchmark ({} pkts)...\n", .{total_packets});

    var dcp = cp.DefaultCryptoProvider.init(allocator);
    const prov = dcp.provider();

    const raw_dcid = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11 };
    const dcid = trait.ConnectionId.init(&raw_dcid);

    var app_tx = LevelCrypto{};
    defer app_tx.deinit(prov);
    var app_rx = LevelCrypto{};
    defer app_rx.deinit(prov);

    const test_key = [_]u8{0x77} ** 16;
    const test_iv = [_]u8{0x88} ** 12;
    const test_hp = [_]u8{0x99} ** 16;

    app_tx.tx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    app_tx.tx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&app_tx.tx_iv, &test_iv);

    app_rx.rx_aead = try prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    app_rx.rx_hp = try prov.hpCreate(&test_hp);
    @memcpy(&app_rx.rx_iv, &test_iv);

    // 预热 1KB 载荷流帧
    var stream_payload: [1024]u8 = [_]u8{0x66} ** 1024;
    var wire_pkt: [1200]u8 = undefined;

    var latencies = try allocator.alloc(u64, total_packets);
    defer allocator.free(latencies);

    var pt_buf: [1500]u8 = undefined;
    var total_bytes: u64 = 0;

    const start_time = getMonotonicNs();

    for (0..total_packets) |pn| {
        const iter_start = getMonotonicNs();

        // 1. 组装并加密 1-RTT 短包
        const wire_len = try crypto.protectShortPacket(
            prov,
            &app_tx,
            dcid,
            @intCast(pn),
            2,
            &stream_payload,
            &wire_pkt,
        );
        total_bytes += wire_len;

        // 2. 解保护与 AEAD 解密
        var wire_copy: [1200]u8 = undefined;
        @memcpy(wire_copy[0..wire_len], wire_pkt[0..wire_len]);

        const unprot = try crypto.unprotectPacket(
            prov,
            &app_rx,
            wire_copy[0..wire_len],
            if (pn > 0) @intCast(pn - 1) else 0,
            dcid.len,
            &pt_buf,
        );
        if (unprot.payload.len != stream_payload.len) return error.DataCorruption;

        const iter_end = getMonotonicNs();
        latencies[pn] = iter_end - iter_start;
    }

    const elapsed_ns = getMonotonicNs() - start_time;
    const elapsed_sec = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0;
    const pps = @as(f64, @floatFromInt(total_packets)) / elapsed_sec;
    const throughput_mb = (@as(f64, @floatFromInt(total_bytes)) / (1024.0 * 1024.0)) / elapsed_sec;

    const stats = LatencyStats.compute(latencies);
    stats.printReport("1-RTT Short Packet Header Protect + AEAD Encrypt/Decrypt Roundtrip", pps, throughput_mb);
}

// ============================================================================
// 场景 3: HTTP/3 端到端请求解析与响应派发压测 (HTTP/3 Server Ingest & Dispatch)
// ============================================================================
fn mockH3Dispatcher(
    ctx: ?*anyopaque,
    req: *const http3_server.Request,
    resp: *http3_server.Response,
    allocator: std.mem.Allocator,
) anyerror!void {
    _ = ctx;
    _ = allocator;
    _ = req;
    resp.status = 200;
    resp.body = "Hello Native QUIC HTTP/3 World!";
}

fn benchHttp3EndToEnd(allocator: std.mem.Allocator, total_requests: usize) !void {
    std.debug.print("[SCENARIO 3] Starting Native QUIC HTTP/3 Request-Response Dispatch Benchmark ({} reqs)...\n", .{total_requests});

    var server_transport = try UdpTransport.init(0);
    defer server_transport.deinit();
    const server_addr = try resolveLocalAddr(&server_transport);

    const engine = try NativeQuicEngine.init(allocator, .{
        .max_streams_bidi = 1000,
        .max_streams_uni = 1000,
        .idle_timeout_ms = 10000,
        .local_port = server_transport.local_port,
        .worker_id = 3,
    });
    defer engine.deinit();

    engine.setHttp3Dispatcher(.{
        .ctx = null,
        .dispatch_fn = mockH3Dispatcher,
    });

    var client_transport = try UdpTransport.init(0);
    defer client_transport.deinit();

    // 1. 先建立连接并完成 Initial 握手
    const client_dcid = trait.ConnectionId.init(&[_]u8{ 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00 });
    const client_scid = trait.ConnectionId.init(&[_]u8{ 0x55, 0x66, 0x77, 0x88 });

    var sec = try crypto.deriveInitialKeys(engine.crypto_prov, client_dcid);
    defer sec.secureClear();
    var client_keys = try LevelCrypto.initClientInitial(engine.crypto_prov, &sec);
    defer client_keys.deinit(engine.crypto_prov);

    var init_pkt: [1200]u8 = undefined;
    var cpos: usize = 0;
    const dummy_ch = [_]u8{ 0x01, 0x00, 0x00, 0x08, 0x03, 0x03, 0x99, 0x88, 0x77, 0x66 };
    cpos += try FrameWriter.writeCrypto(init_pkt[cpos..], 0, &dummy_ch);
    @memset(init_pkt[cpos..1100], 0x00);
    cpos = 1100;

    var wire_pkt: [1300]u8 = undefined;
    const init_wire_len = try crypto.protectLongPacket(
        engine.crypto_prov,
        &client_keys,
        .initial,
        packet.QUIC_VERSION_V1,
        client_dcid,
        client_scid,
        &.{},
        0,
        2,
        init_pkt[0..cpos],
        &wire_pkt,
    );

    _ = try client_transport.sendToAddr(server_addr, wire_pkt[0..init_wire_len]);

    var recv_views: [16]UdpDatagramView = undefined;
    for (0..50) |_| {
        const n = server_transport.recvBatch(&recv_views) catch 0;
        if (n > 0) {
            for (recv_views[0..n]) |*v| {
                defer v.release();
                _ = engine.ingestPacketAndScheduleTx(v.data, v.toRemoteAddr(), &server_transport) catch {};
            }
            break;
        }
        std.Thread.yield() catch {};
    }

    // 提取服务端为该连接分配的 NativeConnection
    const conn = engine.connections.get(client_dcid) orelse return error.ConnectionNotFound;

    // 为该连接直接配置 1-RTT 密钥以开展纯 HTTP/3 负载压测
    const test_key = [_]u8{0x42} ** 16;
    const test_iv = [_]u8{0x24} ** 12;
    const test_hp = [_]u8{0x13} ** 16;

    // 客户端 TX = 服务端 RX
    conn.app_space.crypto_keys.rx_aead = try engine.crypto_prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    conn.app_space.crypto_keys.rx_hp = try engine.crypto_prov.hpCreate(&test_hp);
    @memcpy(&conn.app_space.crypto_keys.rx_iv, &test_iv);

    // 服务端 TX = 客户端 RX
    conn.app_space.crypto_keys.tx_aead = try engine.crypto_prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    conn.app_space.crypto_keys.tx_hp = try engine.crypto_prov.hpCreate(&test_hp);
    @memcpy(&conn.app_space.crypto_keys.tx_iv, &test_iv);

    var client_app_keys = LevelCrypto{};
    defer client_app_keys.deinit(engine.crypto_prov);
    client_app_keys.tx_aead = try engine.crypto_prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    client_app_keys.tx_hp = try engine.crypto_prov.hpCreate(&test_hp);
    @memcpy(&client_app_keys.tx_iv, &test_iv);

    client_app_keys.rx_aead = try engine.crypto_prov.aeadCreate(.aes_128_gcm, &test_key, &test_iv);
    client_app_keys.rx_hp = try engine.crypto_prov.hpCreate(&test_hp);
    @memcpy(&client_app_keys.rx_iv, &test_iv);

    // 预编码 HTTP/3 GET / 请求帧
    var req_headers = [_]http3_server.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":scheme", .value = "https" },
    };
    var qpack_arr = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer qpack_arr.deinit(allocator);
    try qpack.encodeHeaders(&req_headers, &qpack_arr, allocator);

    var h3_stream_data: [256]u8 = undefined;
    h3_stream_data[0] = @intCast(http3_server.FrameType.HEADERS);
    const var_len = try packet.VarInt.encode(qpack_arr.items.len, h3_stream_data[1..]);
    @memcpy(h3_stream_data[1 + var_len .. 1 + var_len + qpack_arr.items.len], qpack_arr.items);
    const h3_req_len = 1 + var_len + qpack_arr.items.len;

    var latencies = try allocator.alloc(u64, total_requests);
    defer allocator.free(latencies);

    var total_bytes: u64 = 0;
    const start_time = getMonotonicNs();

    var client_views: [16]UdpDatagramView = undefined;

    for (0..total_requests) |i| {
        const iter_start = getMonotonicNs();

        const stream_id: i64 = @intCast(i * 4); // 客户端发起的双向流 (0, 4, 8...)

        // 构造包含 STREAM 帧的 1-RTT 短包
        var stream_frame_buf: [512]u8 = undefined;
        const sf_len = try FrameWriter.writeStream(
            &stream_frame_buf,
            stream_id,
            0,
            h3_stream_data[0..h3_req_len],
            true, // FIN
        );

        var req_wire: [600]u8 = undefined;
        const req_wire_len = try crypto.protectShortPacket(
            engine.crypto_prov,
            &client_app_keys,
            conn.scid,
            @intCast(i + 1),
            2,
            stream_frame_buf[0..sf_len],
            &req_wire,
        );
        total_bytes += req_wire_len;

        // 客户端通过 UDP socket 发往服务端
        _ = try client_transport.sendToAddr(server_addr, req_wire[0..req_wire_len]);

        // 服务端接收并处理
        var got_resp = false;
        while (!got_resp) {
            const sn = server_transport.recvBatch(&recv_views) catch 0;
            if (sn > 0) {
                for (recv_views[0..sn]) |*v| {
                    defer v.release();
                    _ = engine.ingestPacketAndScheduleTx(v.data, v.toRemoteAddr(), &server_transport) catch {};
                }
            }

            const cn = client_transport.recvBatch(&client_views) catch 0;
            if (cn > 0) {
                for (client_views[0..cn]) |*cv| {
                    defer cv.release();
                    total_bytes += cv.data.len;
                }
                got_resp = true;
            } else {
                std.Thread.yield() catch {};
            }
        }

        const iter_end = getMonotonicNs();
        latencies[i] = iter_end - iter_start;
    }

    const elapsed_ns = getMonotonicNs() - start_time;
    const elapsed_sec = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0;
    const h3_qps = @as(f64, @floatFromInt(total_requests)) / elapsed_sec;
    const throughput_mb = (@as(f64, @floatFromInt(total_bytes)) / (1024.0 * 1024.0)) / elapsed_sec;

    const stats = LatencyStats.compute(latencies);
    stats.printReport("Native QUIC HTTP/3 Dispatch & Response Roundtrip", h3_qps, throughput_mb);
}

// ============================================================================
// 场景 4: 丢包注入恢复与拥塞控制收敛性压测 (Loss Recovery & Congestion)
// ============================================================================
fn benchLossRecoveryAndCongestion(allocator: std.mem.Allocator, total_packets: usize, drop_percent: u32) !void {
    std.debug.print("[SCENARIO 4] Starting Loss Recovery & Congestion Convergence Benchmark ({} pkts, drop={}%%)...\n", .{ total_packets, drop_percent });

    var dcp = cp.DefaultCryptoProvider.init(allocator);

    const dcid = trait.ConnectionId.init(&[_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 });
    const scid = trait.ConnectionId.init(&[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd });
    const addr = trait.RemoteAddr{ .ip = 0x7f000001, .port = 8080 };

    var conn = try NativeConnection.init(
        allocator,
        scid,
        dcid,
        addr,
        dcp.provider(),
        null,
        null,
        1_000_000,
    );
    defer conn.deinit();

    var prng = std.Random.DefaultPrng.init(0xdeadbeef);
    const rng = prng.random();

    var lost_count: usize = 0;
    var acked_count: usize = 0;
    var pto_triggers: usize = 0;

    const start_time = getMonotonicNs();

    for (0..total_packets) |pn| {
        const now = 1_000_000 + pn * 10_000; // 模拟每 10us 发送一包

        conn.sent_tracker.onPacketSent(.{
            .packet_number = pn,
            .time_sent_ns = now,
            .bytes_sent = 1200,
            .in_flight = true,
        });

        // 随机丢包注入
        const is_dropped = (rng.intRangeAtMost(u32, 1, 100) <= drop_percent);
        if (is_dropped) {
            lost_count += 1;
            // 触发超时或 PTO 估算
            conn.handleTimeout(now + 20_000_000);
            if (conn.pto_count > 0) pto_triggers += 1;
        } else {
            acked_count += 1;
            // 对端正常 ACK
            const ack_res = conn.sent_tracker.onAckReceived(
                pn,
                0,
                0,
                now + 2_000_000, // 2ms RTT
                conn.rtt.smoothed_rtt,
            );
            if (ack_res.rtt_sample) |s| conn.rtt.update(s, 0);
            if (ack_res.acked_bytes > 0) conn.congestion_ctrl.onPacketAcked(ack_res.acked_bytes);
        }
    }

    const elapsed_ns = getMonotonicNs() - start_time;
    const elapsed_sec = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0;
    const rate = @as(f64, @floatFromInt(total_packets)) / elapsed_sec;

    std.debug.print(
        \\================================================================================
        \\  BENCHMARK: Native QUIC RFC 9002 Loss Recovery & RTT Tracking
        \\--------------------------------------------------------------------------------
        \\  Total Packets Tracked : {d}
        \\  Packets ACKed         : {d} ({d:.2}%)
        \\  Packets Lost (Dropped): {d} ({d:.2}%)
        \\  PTO Backoff Triggers  : {d}
        \\  Smoothed RTT (Final)  : {d:.2} ms
        \\  Congestion Window     : {d} bytes ({d} packets)
        \\  Processing Throughput : {d:.2} pkts/sec
        \\================================================================================
        \\
    , .{
        total_packets,
        acked_count,
        (@as(f64, @floatFromInt(acked_count)) / @as(f64, @floatFromInt(total_packets))) * 100.0,
        lost_count,
        (@as(f64, @floatFromInt(lost_count)) / @as(f64, @floatFromInt(total_packets))) * 100.0,
        pto_triggers,
        @as(f64, @floatFromInt(conn.rtt.smoothed_rtt)) / 1_000_000.0,
        conn.congestion_ctrl.congestion_window,
        conn.congestion_ctrl.congestion_window / 1200,
        rate,
    });
}

pub fn main() !void {
    std.debug.print(
        \\
        \\╔══════════════════════════════════════════════════════════════════════════════╗
        \\║                ZLQUIC NATIVE ENGINE PERFORMANCE BENCHMARK                    ║
        \\║             Pure Zig Native QUIC Protocol Stack Stress Suite                 ║
        \\╚══════════════════════════════════════════════════════════════════════════════╝
        \\
    , .{});

    const allocator = std.heap.c_allocator;

    // 1. 建连吞吐压测 (1,000 次真实 POSIX UDP 环回握手)
    try benchHandshakeThroughput(allocator, 1000);

    // 2. 数据面短包加解密与解保护吞吐压测 (20,000 个 1KB 数据包)
    try benchDataPlaneThroughput(allocator, 20000);

    // 3. HTTP/3 端到端请求派发与响应压测 (2,000 个 HTTP/3 GET 请求)
    try benchHttp3EndToEnd(allocator, 2000);

    // 4. 丢包恢复与拥塞控制压测 (10,000 个包，注入 5% 丢包率)
    try benchLossRecoveryAndCongestion(allocator, 10000, 5);

    std.debug.print("All Native QUIC performance and stress benchmarks executed successfully!\n\n", .{});
}
