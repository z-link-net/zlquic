//! ngtcp2 引擎单元测试。
// engine.zig 的单元测试聚合；从 engine.zig 逐字迁出。
const std = @import("std");
const binding = @import("binding.zig");
const c = binding.c;
const trait = @import("../trait.zig");
const Config = @import("../../config.zig").QuicConfig;
const http3_server = @import("../../http3/server.zig");
const trans_p = @import("../../transport_provider.zig");
const engine = @import("engine.zig");
const cb = @import("callbacks.zig");

const Ngtcp2Engine = engine.Ngtcp2Engine;
const ConnectionContext = engine.ConnectionContext;
const KeyMaterial = engine.KeyMaterial;
const applyConfig = cb.applyConfig;
const goawayAdvertisedId = cb.goawayAdvertisedId;
const flushTxPackets = cb.flushTxPackets;
const parseErrorIsIncomplete = cb.parseErrorIsIncomplete;
const PMTUD_PROBE_SIZES = cb.PMTUD_PROBE_SIZES;
const TX_PKT_BATCH = cb.TX_PKT_BATCH;
const TX_PKT_SIZE = cb.TX_PKT_SIZE;

test "engine: applyConfig 把 QuicConfig 逐项接线到 ngtcp2 settings 与 transport parameters" {
    var settings: c.ngtcp2_settings = undefined;
    var params: c.ngtcp2_transport_params = undefined;
    c.ngtcp2_settings_default_versioned(c.NGTCP2_SETTINGS_VERSION, &settings);
    c.ngtcp2_transport_params_default_versioned(c.NGTCP2_TRANSPORT_PARAMS_VERSION, &params);

    var cfg = Config{};
    cfg.enable_pmtud = true;
    cfg.enable_connection_migration = false; // → disable_active_migration = 1
    cfg.congestion_control = .bbr;
    const token = [_]u8{0xAB} ** c.NGTCP2_STATELESS_RESET_TOKENLEN;
    applyConfig(cfg, &settings, &params, token);

    // ============================================================================
    // 设置
    // ============================================================================
    try std.testing.expectEqual(cfg.handshake_timeout_ms * std.time.ns_per_ms, settings.handshake_timeout);
    try std.testing.expectEqual(cfg.initial_rtt_ms * std.time.ns_per_ms, settings.initial_rtt);
    try std.testing.expectEqual(cfg.ack_frequency, settings.ack_thresh);
    try std.testing.expectEqual(cfg.initial_max_data, settings.max_window);
    try std.testing.expectEqual(cfg.initial_max_stream_data_bidi_remote, settings.max_stream_window);
    try std.testing.expectEqual(@as(usize, cfg.initial_ptu), settings.max_tx_udp_payload_size);
    try std.testing.expectEqual(@as(@TypeOf(settings.cc_algo), c.NGTCP2_CC_ALGO_BBR), settings.cc_algo);
    try std.testing.expectEqual(@as(u8, 0), settings.no_pmtud);
    try std.testing.expectEqual(@as(usize, PMTUD_PROBE_SIZES.len), settings.pmtud_probeslen);

    // ============================================================================
    // 传输参数
    // ============================================================================
    try std.testing.expectEqual(cfg.max_streams_bidi, params.initial_max_streams_bidi);
    try std.testing.expectEqual(cfg.max_streams_uni, params.initial_max_streams_uni);
    try std.testing.expectEqual(cfg.initial_max_stream_data_bidi_local, params.initial_max_stream_data_bidi_local);
    try std.testing.expectEqual(cfg.initial_max_stream_data_bidi_remote, params.initial_max_stream_data_bidi_remote);
    try std.testing.expectEqual(cfg.initial_max_stream_data_uni, params.initial_max_stream_data_uni);
    try std.testing.expectEqual(cfg.initial_max_data, params.initial_max_data);
    try std.testing.expectEqual(cfg.idle_timeout_ms * std.time.ns_per_ms, params.max_idle_timeout);
    try std.testing.expectEqual(@as(u64, cfg.active_connection_id_limit), params.active_connection_id_limit);
    try std.testing.expectEqual(cfg.max_ack_delay_ms * std.time.ns_per_ms, params.max_ack_delay);
    try std.testing.expectEqual(cfg.ack_delay_exponent, params.ack_delay_exponent);
    // 接收上限用 max_ptu，而不是被错填成 initial_ptu
    try std.testing.expectEqual(@as(u64, cfg.max_ptu), params.max_udp_payload_size);
    try std.testing.expectEqual(@as(u8, 1), params.disable_active_migration);
    try std.testing.expectEqual(@as(u8, 1), params.stateless_reset_token_present);
    try std.testing.expectEqualSlices(u8, &token, &params.stateless_reset_token);
    // DATAGRAM（RFC 9221）未实现，绝不宣告能力
    try std.testing.expectEqual(@as(u64, 0), params.max_datagram_frame_size);
}

test "engine: applyConfig 默认配置：关闭 PMTUD 与 stateless reset 时的置位" {
    var settings: c.ngtcp2_settings = undefined;
    var params: c.ngtcp2_transport_params = undefined;
    c.ngtcp2_settings_default_versioned(c.NGTCP2_SETTINGS_VERSION, &settings);
    c.ngtcp2_transport_params_default_versioned(c.NGTCP2_TRANSPORT_PARAMS_VERSION, &params);
    const cfg = Config{}; // enable_pmtud=false, enable_connection_migration=true
    applyConfig(cfg, &settings, &params, null);

    try std.testing.expectEqual(@as(u8, 1), settings.no_pmtud);
    try std.testing.expectEqual(@as(usize, 0), settings.pmtud_probeslen);
    try std.testing.expectEqual(@as(@TypeOf(settings.cc_algo), c.NGTCP2_CC_ALGO_CUBIC), settings.cc_algo);
    try std.testing.expectEqual(@as(u8, 0), params.disable_active_migration);
    try std.testing.expectEqual(@as(u8, 0), params.stateless_reset_token_present);
}

test "engine: Stateless Reset：仅对已登记地址的足长报文回注，尾部 16 字节即发放的 token" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const eng = try Ngtcp2Engine.init(arena.allocator(), Config{});
    defer eng.deinit();

    const addr = trait.RemoteAddr{ .ip = 0x0a00_0001, .port = 4433 };
    const tklen = c.NGTCP2_STATELESS_RESET_TOKENLEN;
    var token: [tklen]u8 = undefined;
    for (&token, 0..) |*b, i| b.* = @intCast(i + 1);
    try eng.reset_registry.put(.{ .addr = addr }, token);

    var in_buf: [1200]u8 = undefined;
    @memset(&in_buf, 0x11);
    var out: [1200 + tklen]u8 = undefined;

    // 1) 未登记源地址 → 不应答（不得对任意地址滥发复位）
    try std.testing.expectEqual(@as(?usize, null), eng.buildStatelessReset(&in_buf, trait.RemoteAddr{ .ip = 0x0a00_0002, .port = 4433 }, &out));
    // 2) 触发报文不足 1200 字节 → 不应答（RFC 9000 §10.3 禁止应答截断小包）
    try std.testing.expectEqual(@as(?usize, null), eng.buildStatelessReset(in_buf[0..1199], addr, &out));

    // 3) 正常应答：长度 1200，末 16 字节为发放的 token
    const n = eng.buildStatelessReset(&in_buf, addr, &out);
    try std.testing.expect(n != null);
    try std.testing.expectEqual(@as(usize, 1200), n.?);
    try std.testing.expectEqualSlices(u8, &token, out[n.? - tklen .. n.?]);
    // 前缀必须非全等（随机填充），否则复位报文可被预测
    try std.testing.expect(!std.mem.allEqual(u8, out[0 .. n.? - tklen], 0x11));

    // 4) 回射自检：尾部就是本端 token 的报文不再应答，避免复位环路
    @memset(&in_buf, 0x22);
    @memcpy(in_buf[in_buf.len - tklen ..], &token);
    try std.testing.expectEqual(@as(?usize, null), eng.buildStatelessReset(&in_buf, addr, &out));

    // 5) 计数器：应答 1 次、跳过（1/2/4 三种闸门）至少 3 次
    try std.testing.expectEqual(@as(u64, 1), eng.counters.stateless_reset_sent);
    try std.testing.expect(eng.counters.stateless_reset_skipped >= 3);
}

test "Stateless Reset: closed connection token retained in tombstone cache" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const eng = try Ngtcp2Engine.init(arena.allocator(), Config{});
    defer eng.deinit();

    const cid = trait.ConnectionId.init(&[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const addr = trait.RemoteAddr{ .ip = 0x0a00_0005, .port = 4433 };
    const tklen = c.NGTCP2_STATELESS_RESET_TOKENLEN;

    // 建立并关闭连接模拟
    const ctx = try eng.createConnectionCtx(cid, null, addr, null);
    const issued_token = ctx.reset_token;

    // 验证连接活跃时 token 已登记
    try std.testing.expect(eng.reset_registry.get(.{ .addr = addr }) != null);

    // 关闭连接：触发 tombstone 缓存转移，不直接丢失
    eng.closeConnection(cid);
    try std.testing.expectEqual(@as(usize, 0), eng.connections.count());

    // 验证关闭后 token 仍在 tombstone 覆盖期内，收到无法关联的重传包时依然能生成 Stateless Reset
    var in_buf: [1200]u8 = undefined;
    @memset(&in_buf, 0x55);
    var out: [1200]u8 = undefined;
    try std.testing.expectEqual(@as(?usize, null), eng.buildStatelessReset(&in_buf, addr, out[0..1199]));
    const n = eng.buildStatelessReset(&in_buf, addr, &out);
    try std.testing.expect(n != null);
    try std.testing.expectEqual(@as(usize, 1200), n.?);
    try std.testing.expectEqualSlices(u8, &issued_token, out[n.? - tklen .. n.?]);
}

/// 只记账的 mock sender：driveConnectionTx 会调 flushTx，因此两个方法都必须存在，
/// 否则本用例无法把 onPacketIngest 这个 anytype 入口在本仓库内实例化出来。
const MockTxSender = struct {
    sends: usize = 0,
    pub fn sendToAddr(self: *MockTxSender, addr: trait.RemoteAddr, data: []const u8) !void {
        _ = addr;
        _ = data;
        self.sends += 1;
    }
    pub fn flushTx(self: *MockTxSender) void {
        _ = self;
    }
};

test "engine: onPacketIngest：未知 CID 报文静默丢弃且不回注复位（本仓库内实例化该泛型入口）" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const eng = try Ngtcp2Engine.init(arena.allocator(), Config{});
    defer eng.deinit();

    var sender = MockTxSender{};
    const addr = trait.RemoteAddr{ .ip = 0x0a00_0009, .port = 4433 };

    // 短报文：合法 Short Header 但 CID 无主 → 不建连接、不应答（§14.1 防放大）
    var junk: [64]u8 = undefined;
    @memset(&junk, 0x7f);
    try eng.onPacketIngest(&junk, addr, &sender);

    // 足长报文：仍未登记 token → 走到复位闸门就被拦下，不得对陌生地址发复位
    var big: [1200]u8 = undefined;
    @memset(&big, 0x7f);
    try eng.onPacketIngest(&big, addr, &sender);

    try std.testing.expectEqual(@as(usize, 0), sender.sends);
    try std.testing.expectEqual(@as(u64, 0), eng.counters.stateless_reset_sent);
    try std.testing.expectEqual(@as(usize, 0), eng.connections.count());
}

fn h3DispatchOk(ctx: ?*anyopaque, req: *const http3_server.Request, resp: *http3_server.Response, allocator: std.mem.Allocator) anyerror!void {
    _ = ctx;
    _ = req;
    _ = allocator;
    resp.* = .{ .status = 201, .body = "created", .headers = &.{} };
}

fn h3DispatchBoom(ctx: ?*anyopaque, req: *const http3_server.Request, resp: *http3_server.Response, allocator: std.mem.Allocator) anyerror!void {
    _ = ctx;
    _ = req;
    _ = resp;
    _ = allocator;
    return error.InternalError;
}

fn h3DispatchTunnel(ctx: ?*anyopaque, req: *const http3_server.Request, resp: *http3_server.Response, allocator: std.mem.Allocator) anyerror!void {
    _ = ctx;
    _ = req;
    _ = allocator;
    resp.* = .{ .status = 200, .body = "", .headers = &.{}, .deferred = true, .tunnel = true, .body_stable = true };
}

test "engine: 路由决策：无 dispatcher 一律 501 并计数，业务方结果原样透传、抛错给 500" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const eng = try Ngtcp2Engine.init(arena.allocator(), Config{});
    defer eng.deinit();
    const alloc = arena.allocator();
    const req = http3_server.Request{};

    // 未接线：不得伪造 200
    const d0 = eng.decideH3Response(&req, alloc);
    try std.testing.expectEqual(@as(u16, 501), d0.status);
    try std.testing.expectEqualStrings("Not Implemented", d0.body);
    try std.testing.expectEqual(@as(u64, 1), eng.counters.h3_no_dispatcher);

    // 业务方接管：状态与正文原样透传，且不再累计"无人处理"
    eng.setHttp3Dispatcher(.{ .ctx = null, .dispatch_fn = h3DispatchOk });
    const d1 = eng.decideH3Response(&req, alloc);
    try std.testing.expectEqual(@as(u16, 201), d1.status);
    try std.testing.expectEqualStrings("created", d1.body);
    try std.testing.expectEqual(@as(u64, 1), eng.counters.h3_no_dispatcher);

    // 业务方抛错：明确 500，不沿用任何旧默认值
    eng.setHttp3Dispatcher(.{ .ctx = null, .dispatch_fn = h3DispatchBoom });
    const d2 = eng.decideH3Response(&req, alloc);
    try std.testing.expectEqual(@as(u16, 500), d2.status);
    try std.testing.expectEqualStrings("Internal Server Error", d2.body);
    try std.testing.expectEqual(@as(?anyerror, error.InternalError), d2.dispatch_err);

    // 扩展 CONNECT 隧道与静态正文标记必须透传给流状态机
    eng.setHttp3Dispatcher(.{ .ctx = null, .dispatch_fn = h3DispatchTunnel });
    const d3 = eng.decideH3Response(&req, alloc);
    try std.testing.expectEqual(@as(u16, 200), d3.status);
    try std.testing.expect(d3.deferred);
    try std.testing.expect(d3.tunnel);
    try std.testing.expect(d3.body_stable);
}

test "engine: V2 offer-then-consume：未 commit 前禁止再入站，commit 后恢复（与 native 对称）" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const eng = try Ngtcp2Engine.init(arena.allocator(), Config{});
    defer eng.deinit();
    const v2 = eng.quicEngineV2();
    const empty: []const trans_p.UdpDatagram = &.{};

    // 无在途 offer：空批入站正常返回 0，不触发护栏。
    try std.testing.expectEqual(@as(u32, 0), try v2.ingestBatch(empty, 1000));

    // 模拟 pollTransmit 已派发但 worker 尚未 commit 的在途状态。
    eng.tx_offered_count = 3;

    // 护栏：offer 未解析前，ingestBatch 必须拒绝再入站，poll 必须拒绝重复派发——
    // 这是 worker "先提交再入站" 循环时序不变式，与 native 引擎契约等价。
    try std.testing.expectError(error.PendingTransmitCommit, v2.ingestBatch(empty, 1001));
    var slot_buf: [1200]u8 = undefined;
    var out = [_]trait.TransmitDatagram{.{ .data = &slot_buf, .dst_addr = .{} }};
    try std.testing.expectEqual(@as(u32, 0), v2.pollTransmit(&out, 1001));

    // commit（含 accepted<produced 的部分提交）清除 offer，下一轮恢复入站/派发。
    v2.onTxCommitted(1);
    try std.testing.expectEqual(@as(usize, 0), eng.tx_offered_count);
    try std.testing.expectEqual(@as(u32, 0), try v2.ingestBatch(empty, 1002));
}

test "engine: GOAWAY 宣告 ID：已受理最大流 ID + 4，一个都没受理则宣告 0" {
    try std.testing.expectEqual(@as(i64, 0), goawayAdvertisedId(-1));
    try std.testing.expectEqual(@as(i64, 4), goawayAdvertisedId(0));
    try std.testing.expectEqual(@as(i64, 1020), goawayAdvertisedId(1016));
}

test "engine: TX 队列保留判据：WouldBlock 不等于『没有数据要发』" {
    // P0-5 回归锁定：只有 sent==0 且既没被阻塞也没被 burst 截断才允许出队
    try std.testing.expect(!Ngtcp2Engine.keepInTxQueue(.{}));
    try std.testing.expect(Ngtcp2Engine.keepInTxQueue(.{ .sent = 1 }));
    try std.testing.expect(Ngtcp2Engine.keepInTxQueue(.{ .blocked = true }));
    try std.testing.expect(Ngtcp2Engine.keepInTxQueue(.{ .truncated = true }));
}

/// flushTxPackets 用例的批量 sender 替身：记录调用次数、每批报文数与首个报文内容。
const BatchMockSender = struct {
    pub const BatchMsg = struct { data: []const u8, dst: trait.RemoteAddr };

    calls: usize = 0,
    total: usize = 0,
    budget: usize = std.math.maxInt(usize),
    first_len: usize = 0,
    first_data: [16]u8 = undefined,
    last_port: u16 = 0,

    pub fn sendmmsgBatch(self: *BatchMockSender, msgs: []const BatchMsg) usize {
        self.calls += 1;
        if (msgs.len > 0) {
            self.first_len = @min(msgs[0].data.len, 16);
            @memcpy(self.first_data[0..self.first_len], msgs[0].data[0..self.first_len]);
            self.last_port = msgs[0].dst.port;
        }
        var sent: usize = 0;
        while (sent < msgs.len and self.total + sent < self.budget) : (sent += 1) {}
        self.total += sent;
        return sent;
    }
};

/// 只有逐个发送接口的老 sender 替身（用于验证 flushTxPackets 的兼容分支）
const LegacyMockSender = struct {
    sends: usize = 0,
    fail_with: ?anyerror = null,

    pub fn sendToAddr(self: *LegacyMockSender, dst: trait.RemoteAddr, data: []const u8) !usize {
        _ = dst;
        if (self.fail_with) |e| return e;
        self.sends += 1;
        return data.len;
    }
};

test "engine: flushTxPackets：批量 sender 一次调用带走整批报文并透传目的地址" {
    var pool: [TX_PKT_BATCH][TX_PKT_SIZE]u8 = undefined;
    @memset(&pool[0], 'A');
    @memset(&pool[1], 'B');
    @memset(&pool[2], 'C');
    const bufs = [_][]const u8{ pool[0][0..3], pool[1][0..5], pool[2][0..7] };
    const dst = trait.RemoteAddr{ .ip = 0x0a00_0001, .port = 8443 };

    var mock = BatchMockSender{};
    try std.testing.expectEqual(@as(usize, 3), try flushTxPackets(&mock, dst, &bufs));
    try std.testing.expectEqual(@as(usize, 1), mock.calls); // 3 个报文 = 1 次 syscall
    try std.testing.expectEqualStrings("AAA", mock.first_data[0..mock.first_len]);
    try std.testing.expectEqual(@as(u16, 8443), mock.last_port);

    // 预算耗尽 → 短返回。调用方据此判 blocked（连接留在 TX 队列），
    // 而不是误读成"这条连接没东西可发"。
    var starved = BatchMockSender{ .budget = 1 };
    try std.testing.expectEqual(@as(usize, 1), try flushTxPackets(&starved, dst, &bufs));
}

test "engine: flushTxPackets：老 sender 下 WouldBlock 收敛为短返回、硬错误原样上抛" {
    var pool: [TX_PKT_BATCH][TX_PKT_SIZE]u8 = undefined;
    @memset(&pool[0], 'a');
    const bufs = [_][]const u8{ pool[0][0..8], pool[1][0..8], pool[2][0..8] };
    const dst = trait.RemoteAddr{ .ip = 0x0a00_0001, .port = 8443 };

    var blocky = LegacyMockSender{ .fail_with = error.WouldBlock };
    try std.testing.expectEqual(@as(usize, 0), try flushTxPackets(&blocky, dst, &bufs));

    var boom = LegacyMockSender{ .fail_with = error.NetworkUnreachable };
    try std.testing.expectError(error.NetworkUnreachable, flushTxPackets(&boom, dst, &bufs));
}

test "engine: 解析错误分类：未 FIN 的残缺可等待，已 FIN 或其他违例必须给终态" {
    // 帧被分包切断 / body 未收全：FIN 之前都是"等一下"，不是畸形
    try std.testing.expect(parseErrorIsIncomplete(error.IncompleteFrame, false));
    try std.testing.expect(parseErrorIsIncomplete(error.UnexpectedEof, false));
    try std.testing.expect(parseErrorIsIncomplete(error.ContentLengthMismatch, false));
    // 流已终结仍解析失败 = 对端确实发了个残缺/矛盾请求，必须立刻收口
    try std.testing.expect(!parseErrorIsIncomplete(error.IncompleteFrame, true));
    try std.testing.expect(!parseErrorIsIncomplete(error.ContentLengthMismatch, true));
    // 结构性违例无论是否 FIN 都是畸形
    try std.testing.expect(!parseErrorIsIncomplete(error.BodyBeforeHeaders, false));
    try std.testing.expect(!parseErrorIsIncomplete(error.HeaderListTooLarge, false));
    try std.testing.expect(!parseErrorIsIncomplete(error.MissingPseudoHeaderMethod, false));
}

test "engine: Stateless Reset：enable_stateless_reset=false 时完全不应答" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var cfg = Config{};
    cfg.enable_stateless_reset = false;
    const eng = try Ngtcp2Engine.init(arena.allocator(), cfg);
    defer eng.deinit();

    const addr = trait.RemoteAddr{ .ip = 0x7f00_0001, .port = 4433 };
    // 直接手工登记绕过建连路径，证明"不应答"来自开关而非未登记
    try eng.reset_registry.put(.{ .addr = addr }, [_]u8{0x5A} ** c.NGTCP2_STATELESS_RESET_TOKENLEN);
    var in_buf: [1200]u8 = undefined;
    @memset(&in_buf, 0x33);
    var out: [1200 + c.NGTCP2_STATELESS_RESET_TOKENLEN]u8 = undefined;
    try std.testing.expectEqual(@as(?usize, null), eng.buildStatelessReset(&in_buf, addr, &out));
    try std.testing.expectEqual(@as(u64, 0), eng.counters.stateless_reset_sent);
}

test "engine: Ngtcp2Engine structure compilation" {
    // 注意：此测试需要注入 CryptoProvider，在 zlcore 集成测试中验证
    // 此处仅验证引擎结构的编译正确性
    _ = Ngtcp2Engine;
    _ = ConnectionContext;
    _ = KeyMaterial;
}
