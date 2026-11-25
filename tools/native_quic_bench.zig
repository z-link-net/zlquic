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
const swallowed = zlquic.swallowed;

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
const QuicConfig = zlquic.config.QuicConfig;

fn parseCcAlgo(s: []const u8) ?QuicConfig.CongestionControl {
    if (std.mem.eql(u8, s, "cubic")) return .cubic;
    if (std.mem.eql(u8, s, "reno")) return .reno;
    if (std.mem.eql(u8, s, "bbr")) return .bbr;
    if (std.mem.eql(u8, s, "bbr2")) return .bbr2;
    if (std.mem.eql(u8, s, "bbr3")) return .bbr3;
    return null;
}

fn ccAlgoName(algo: QuicConfig.CongestionControl) []const u8 {
    return switch (algo) {
        .cubic => "cubic",
        .reno => "reno",
        .bbr => "bbr",
        .bbr2 => "bbr2",
        .bbr3 => "bbr3",
    };
}

comptime {
    if (@hasDecl(zlquic.engine, "ngtcp2")) {
        _ = zlquic.engine.ngtcp2;
    }
}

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

/// HTTP/3 端到端压测结果（用于多拥塞控制算法横向对比）
const H3BenchResult = struct {
    algo: QuicConfig.CongestionControl,
    requests: usize,
    qps: f64,
    throughput_mb: f64,
    p50_us: f64,
    p99_us: f64,
    max_us: f64,
    final_cwnd_bytes: usize,
};

/// 丢包恢复与拥塞控制压测结果（用于多拥塞控制算法横向对比）
const LossBenchResult = struct {
    algo: QuicConfig.CongestionControl,
    total_packets: usize,
    acked_count: usize,
    lost_count: usize,
    congestion_events: usize,
    pto_triggers: usize,
    smoothed_rtt_ms: f64,
    final_cwnd_bytes: usize,
    pkts_per_sec: f64,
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
                    _ = engine.ingestPacketAndScheduleTx(v.data, v.toRemoteAddr(), &server_transport) catch {
                        swallowed.note(.bench_ingest);
                    };
                }
                got_server = true;
            } else {
                std.Thread.yield() catch {
                    swallowed.note(.thread_yield);
                };
            }
        }

        // 客户端接收服务端回包（有界等待，防止服务端拒收后无限空转）
        var got_client = false;
        var wait_spins: usize = 0;
        while (!got_client and wait_spins < 10000) : (wait_spins += 1) {
            const cn = client_transport.recvBatch(&client_views) catch 0;
            if (cn > 0) {
                for (client_views[0..cn]) |*cv| {
                    defer cv.release();
                    total_bytes += cv.data.len;
                }
                got_client = true;
            } else {
                std.Thread.yield() catch {
                    swallowed.note(.thread_yield);
                };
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

fn benchHttp3EndToEnd(allocator: std.mem.Allocator, total_requests: usize, cc_algo: QuicConfig.CongestionControl) !H3BenchResult {
    std.debug.print("[SCENARIO 3] Starting Native QUIC HTTP/3 Request-Response Dispatch Benchmark ({} reqs, cc={s})...\n", .{ total_requests, ccAlgoName(cc_algo) });

    var server_transport = try UdpTransport.init(0);
    defer server_transport.deinit();
    const server_addr = try resolveLocalAddr(&server_transport);

    const engine = try NativeQuicEngine.init(allocator, .{
        .max_streams_bidi = 1000,
        .max_streams_uni = 1000,
        .idle_timeout_ms = 10000,
        .local_port = server_transport.local_port,
        .worker_id = 3,
        .congestion_control = cc_algo,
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
                _ = engine.ingestPacketAndScheduleTx(v.data, v.toRemoteAddr(), &server_transport) catch {
                    swallowed.note(.bench_ingest);
                };
            }
            break;
        }
        std.Thread.yield() catch {
            swallowed.note(.thread_yield);
        };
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

    // 伪握手直接推进到 established，使 H3 响应出站管线 (flushResponses) 可用
    conn.gate.state = .established;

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
    var client_tx_pn: u64 = 1; // 客户端侧 1-RTT 包号（请求与 ACK 反馈共用）
    var server_largest_pn: ?u64 = null; // 客户端观测到的服务端最大包号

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
            client_tx_pn,
            2,
            stream_frame_buf[0..sf_len],
            &req_wire,
        );
        client_tx_pn += 1;
        total_bytes += req_wire_len;

        // 客户端通过 UDP socket 发往服务端
        _ = try client_transport.sendToAddr(server_addr, req_wire[0..req_wire_len]);

        // 服务端接收并处理（带超时上限，防止异常时无限忙等）
        var got_resp = false;
        var wait_iters: usize = 0;
        while (!got_resp) {
            wait_iters += 1;
            if (wait_iters > 200_000) return error.ResponseTimeout;

            const sn = server_transport.recvBatch(&recv_views) catch 0;
            if (sn > 0) {
                for (recv_views[0..sn]) |*v| {
                    defer v.release();
                    _ = engine.ingestPacketAndScheduleTx(v.data, v.toRemoteAddr(), &server_transport) catch {
                        swallowed.note(.bench_ingest);
                    };
                }
            }

            const cn = client_transport.recvBatch(&client_views) catch 0;
            if (cn > 0) {
                for (client_views[0..cn]) |*cv| {
                    defer cv.release();
                    total_bytes += cv.data.len;

                    // 解保护服务端回包提取包号，用于构造 ACK 反馈
                    var wire_copy: [1500]u8 = undefined;
                    @memcpy(wire_copy[0..cv.data.len], cv.data);
                    var ack_pt_buf: [1500]u8 = undefined;
                    const unprot = crypto.unprotectPacket(
                        engine.crypto_prov,
                        &client_app_keys,
                        wire_copy[0..cv.data.len],
                        server_largest_pn orelse 0,
                        client_scid.len,
                        &ack_pt_buf,
                    ) catch null;
                    if (unprot) |up| {
                        if (server_largest_pn == null or up.packet_number > server_largest_pn.?) {
                            server_largest_pn = up.packet_number;
                        }
                    }
                }

                // ACK 反馈：释放服务端发送跟踪器并驱动拥塞控制 onPacketAcked
                if (server_largest_pn) |largest| {
                    var ack_payload: [32]u8 = undefined;
                    const ack_len = try FrameWriter.writeAck(&ack_payload, largest, 0, largest);
                    var ack_wire: [128]u8 = undefined;
                    const ack_wire_len = try crypto.protectShortPacket(
                        engine.crypto_prov,
                        &client_app_keys,
                        conn.scid,
                        client_tx_pn,
                        2,
                        ack_payload[0..ack_len],
                        &ack_wire,
                    );
                    client_tx_pn += 1;
                    _ = try client_transport.sendToAddr(server_addr, ack_wire[0..ack_wire_len]);
                }
                got_resp = true;
            } else {
                std.Thread.yield() catch {
                    swallowed.note(.thread_yield);
                };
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

    return .{
        .algo = cc_algo,
        .requests = total_requests,
        .qps = h3_qps,
        .throughput_mb = throughput_mb,
        .p50_us = stats.p50_us,
        .p99_us = stats.p99_us,
        .max_us = stats.max_us,
        .final_cwnd_bytes = conn.congestion_ctrl.congestion_window,
    };
}

// ============================================================================
// 场景 4: 丢包注入恢复与拥塞控制收敛性压测 (Loss Recovery & Congestion)
// ============================================================================
fn benchLossRecoveryAndCongestion(allocator: std.mem.Allocator, total_packets: usize, drop_percent: u32, cc_algo: QuicConfig.CongestionControl) !LossBenchResult {
    std.debug.print("[SCENARIO 4] Starting Loss Recovery & Congestion Convergence Benchmark ({} pkts, drop={}%%, cc={s})...\n", .{ total_packets, drop_percent, ccAlgoName(cc_algo) });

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
        cc_algo,
    );
    defer conn.deinit();

    var prng = std.Random.DefaultPrng.init(0xdeadbeef);
    const rng = prng.random();

    var lost_count: usize = 0;
    var acked_count: usize = 0;
    var pto_triggers: usize = 0;
    var congestion_events: usize = 0;

    const start_time = getMonotonicNs();

    for (0..total_packets) |pn| {
        const now = 1_000_000 + pn * 10_000; // 模拟每 10us 发送一包

        try conn.app_sent.onPacketSent(.{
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
            const ack_res = conn.app_sent.onAckReceived(
                pn,
                0,
                0,
                now + 2_000_000, // 2ms RTT
                conn.rtt.smoothed_rtt,
                conn.rtt.latest_rtt,
            );
            if (ack_res.rtt_sample) |s| conn.rtt.update(s, 0, true);
            if (ack_res.acked_bytes > 0) conn.congestion_ctrl.onPacketAcked(ack_res.acked_bytes, now + 2_000_000, conn.rtt.smoothed_rtt);
            // ACK 乱序/时间阈值判定出的丢包必须触发拥塞事件，否则 cwnd 只增不减，
            // 各拥塞控制算法无法体现差异（对齐 connection.onAck 的真实处理路径）。
            if (ack_res.lost_bytes > 0) {
                congestion_events += 1;
                conn.congestion_ctrl.onCongestionEvent(
                    now + 2_000_000,
                    ack_res.largest_lost_sent_time_ns orelse now,
                    conn.app_sent.bytes_in_flight,
                    ack_res.lost_bytes,
                );
            }
        }
    }

    const elapsed_ns = getMonotonicNs() - start_time;
    const elapsed_sec = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0;
    const rate = @as(f64, @floatFromInt(total_packets)) / elapsed_sec;

    // BBR 家族 ssthresh 仅诊断用，初始为 maxInt 哨兵（无拥塞事件时不更新），
    // 打印时回退到当前 cwnd 避免输出无意义巨大值。
    const display_ssthresh = if (conn.congestion_ctrl.ssthresh == std.math.maxInt(usize))
        conn.congestion_ctrl.congestion_window
    else
        conn.congestion_ctrl.ssthresh;

    std.debug.print(
        \\================================================================================
        \\  BENCHMARK: Native QUIC RFC 9002 Loss Recovery & RTT Tracking
        \\--------------------------------------------------------------------------------
        \\  Total Packets Tracked : {d}
        \\  Packets ACKed         : {d} ({d:.2}%)
        \\  Packets Lost (Dropped): {d} ({d:.2}%)
        \\  Congestion Events     : {d} (cwnd reductions)
        \\  PTO Backoff Triggers  : {d}
        \\  Smoothed RTT (Final)  : {d:.2} ms
        \\  CC State (Final)      : {s}
        \\  ssthresh              : {d} bytes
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
        congestion_events,
        pto_triggers,
        @as(f64, @floatFromInt(conn.rtt.smoothed_rtt)) / 1_000_000.0,
        @tagName(conn.congestion_ctrl.state),
        display_ssthresh,
        conn.congestion_ctrl.congestion_window,
        conn.congestion_ctrl.congestion_window / 1200,
        rate,
    });

    return .{
        .algo = cc_algo,
        .total_packets = total_packets,
        .acked_count = acked_count,
        .lost_count = lost_count,
        .congestion_events = congestion_events,
        .pto_triggers = pto_triggers,
        .smoothed_rtt_ms = @as(f64, @floatFromInt(conn.rtt.smoothed_rtt)) / 1_000_000.0,
        .final_cwnd_bytes = conn.congestion_ctrl.congestion_window,
        .pkts_per_sec = rate,
    };
}

// ============================================================================
// 场景 5: 多拥塞控制算法横向对比 (CUBIC vs NewReno vs BBR)
// ============================================================================
fn benchCcAlgorithmComparison(allocator: std.mem.Allocator, loss_packets: usize, h3_requests: usize, drop_percent: u32) !void {
    std.debug.print("[SCENARIO 5] Starting Congestion Control Algorithm Comparison (cubic vs reno vs bbr vs bbr2 vs bbr3)...\n\n", .{});

    const algos = [_]QuicConfig.CongestionControl{ .cubic, .reno, .bbr, .bbr2, .bbr3 };
    var loss_results: [algos.len]LossBenchResult = undefined;
    var h3_results: [algos.len]H3BenchResult = undefined;

    for (algos, 0..) |algo, idx| {
        loss_results[idx] = try benchLossRecoveryAndCongestion(allocator, loss_packets, drop_percent, algo);
        std.debug.print("\n", .{});
    }

    // H3 多轮压测取中位数轮，抑制单次系统噪声；顺序请求模式下在途仅约 1 包，
    // 拥塞窗口不构成瓶颈，故各算法 QPS 差异主要反映引擎处理开销而非 CC 行为。
    const h3_rounds = 3;
    for (algos, 0..) |algo, idx| {
        var rounds: [h3_rounds]H3BenchResult = undefined;
        for (0..h3_rounds) |round| {
            rounds[round] = try benchHttp3EndToEnd(allocator, h3_requests, algo);
            std.debug.print("  [round {d}] cc={s} qps={d:.0}\n", .{ round + 1, ccAlgoName(algo), rounds[round].qps });
        }
        std.sort.insertion(H3BenchResult, &rounds, {}, struct {
            fn lessThan(_: void, a: H3BenchResult, b: H3BenchResult) bool {
                return a.qps < b.qps;
            }
        }.lessThan);
        h3_results[idx] = rounds[h3_rounds / 2]; // 中位数轮（QPS/延迟同源）
        std.debug.print("\n", .{});
    }

    std.debug.print(
        \\╔══════════════════════════════════════════════════════════════════════════════╗
        \\║              CONGESTION CONTROL ALGORITHM COMPARISON SUMMARY                 ║
        \\╚══════════════════════════════════════════════════════════════════════════════╝
        \\
    , .{});

    std.debug.print("\n--- Loss Recovery & Congestion Convergence (drop={d}%, {} pkts) ---\n", .{ drop_percent, loss_packets });
    std.debug.print("  {s:<7} | {s:>10} | {s:>10} | {s:>8} | {s:>8} | {s:>12} | {s:>14} | {s:>14}\n", .{
        "ALGO",
        "ACKed",
        "Lost",
        "CngEvt",
        "PTO",
        "SRTT(ms)",
        "FinalCwnd(B)",
        "Proc(pkts/s)",
    });
    std.debug.print("  {s:-<7}-+-{s:-<10}-+-{s:-<10}-+-{s:-<8}-+-{s:-<8}-+-{s:-<12}-+-{s:-<14}-+-{s:-<14}\n", .{
        "", "", "", "", "", "", "", "",
    });
    for (loss_results) |r| {
        std.debug.print("  {s:<7} | {d:>10} | {d:>10} | {d:>8} | {d:>8} | {d:>12.2} | {d:>14} | {d:>14.0}\n", .{
            ccAlgoName(r.algo),
            r.acked_count,
            r.lost_count,
            r.congestion_events,
            r.pto_triggers,
            r.smoothed_rtt_ms,
            r.final_cwnd_bytes,
            r.pkts_per_sec,
        });
    }

    std.debug.print("\n--- HTTP/3 End-to-End Request-Response ({} reqs) ---\n", .{h3_requests});
    std.debug.print("  {s:<7} | {s:>12} | {s:>10} | {s:>12} | {s:>12} | {s:>12} | {s:>14}\n", .{
        "ALGO",
        "QPS",
        "MB/s",
        "P50(us)",
        "P99(us)",
        "Max(us)",
        "FinalCwnd(B)",
    });
    std.debug.print("  {s:-<7}-+-{s:-<12}-+-{s:-<10}-+-{s:-<12}-+-{s:-<12}-+-{s:-<12}-+-{s:-<14}\n", .{
        "", "", "", "", "", "", "",
    });
    for (h3_results) |r| {
        std.debug.print("  {s:<7} | {d:>12.0} | {d:>10.2} | {d:>12.2} | {d:>12.2} | {d:>12.2} | {d:>14}\n", .{
            ccAlgoName(r.algo),
            r.qps,
            r.throughput_mb,
            r.p50_us,
            r.p99_us,
            r.max_us,
            r.final_cwnd_bytes,
        });
    }
    std.debug.print("\n", .{});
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
    const scenario_env = if (std.c.getenv("SCENARIO")) |s| std.mem.span(s) else "all";
    const count_env = if (std.c.getenv("COUNT")) |c| std.fmt.parseUnsigned(usize, std.mem.span(c), 10) catch null else null;
    const cc_algo: QuicConfig.CongestionControl = if (std.c.getenv("CC_ALGO")) |s|
        parseCcAlgo(std.mem.span(s)) orelse {
            std.debug.print("ERROR: CC_ALGO must be one of cubic|reno|bbr, got: {s}\n", .{std.mem.span(s)});
            return error.InvalidCcAlgo;
        }
    else
        .cubic;
    const drop_env: u32 = if (std.c.getenv("DROP_PCT")) |d| std.fmt.parseUnsigned(u32, std.mem.span(d), 10) catch 5 else 5;

    std.debug.print("Executing Benchmark Configuration: SCENARIO={s}, COUNT={?d}, CC_ALGO={s}, DROP_PCT={d}%\n\n", .{ scenario_env, count_env, ccAlgoName(cc_algo), drop_env });

    // 1. 建连吞吐压测 (POSIX UDP 环回握手)
    if (std.mem.eql(u8, scenario_env, "all") or std.mem.eql(u8, scenario_env, "handshake")) {
        try benchHandshakeThroughput(allocator, count_env orelse 3000);
    }

    // 2. 数据面短包加解密与解保护吞吐压测 (1KB 数据包)
    if (std.mem.eql(u8, scenario_env, "all") or std.mem.eql(u8, scenario_env, "data")) {
        try benchDataPlaneThroughput(allocator, count_env orelse 100000);
    }

    // 3. HTTP/3 端到端请求派发与响应压测 (HTTP/3 GET 请求, 可选拥塞控制算法)
    if (std.mem.eql(u8, scenario_env, "all") or std.mem.eql(u8, scenario_env, "h3")) {
        _ = try benchHttp3EndToEnd(allocator, count_env orelse 10000, cc_algo);
    }

    // 4. 丢包恢复与拥塞控制压测 (可配置丢包率与拥塞控制算法)
    if (std.mem.eql(u8, scenario_env, "all") or std.mem.eql(u8, scenario_env, "loss")) {
        _ = try benchLossRecoveryAndCongestion(allocator, count_env orelse 50000, drop_env, cc_algo);
    }

    // 5. 多拥塞控制算法横向对比 (cubic vs reno vs bbr: 丢包恢复 + H3 端到端)
    if (std.mem.eql(u8, scenario_env, "all") or std.mem.eql(u8, scenario_env, "cc")) {
        try benchCcAlgorithmComparison(allocator, count_env orelse 50000, 5000, drop_env);
    }

    std.debug.print("All Native QUIC performance and stress benchmarks executed successfully!\n\n", .{});
}
