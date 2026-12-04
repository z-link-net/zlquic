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
const swallowed = @import("../../swallowed.zig");

pub const NativeConnection = connection.NativeConnection;
pub const ConnectionState = connection.ConnectionState;
pub const Http3Dispatcher = connection.Http3Dispatcher;

/// B5 pacing/cwnd 门控与 offer/commit 观测计数（进程级聚合，跨 worker 原子累加）。
/// 仅观测，不改变门控/派发行为；worker 经 zlcore.quic.zlquic.engine.native 读取并
/// 周期导出 QUIC_TX_DIAG，用于证实限速/饱和负载下 pacing/cwnd 是否真正门控 TX。
/// offered=引擎 pollTransmit 产出报文数；committed=onTxCommitted 接受前缀数；
/// pacing_gated/cwnd_gated=起搏/拥塞窗口门控命中次数（快速门控+整批内门控）。
pub var g_tx_offered: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var g_tx_committed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var g_tx_pacing_gated: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var g_tx_cwnd_gated: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

var g_tx_poll_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
var g_tx_poll_empty: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
var g_tx_polled_connections: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
var g_tx_expiry_connections: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

/// B5 TX 观测计数快照。offered>=committed 恒成立（每次 commit 接受数<=该次 offer），
/// short_writes=offered-committed 即 socket 短写残留待复投报文数。
pub const TxCounters = struct {
    offered: u64,
    committed: u64,
    pacing_gated: u64,
    cwnd_gated: u64,
    poll_calls: u64 = 0,
    poll_empty: u64 = 0,
    polled_connections: u64 = 0,
    expiry_connections: u64 = 0,
    app_limited_signals: u64 = 0,
};

/// 读取进程级 TX 观测计数快照（monotonic 无锁读，供 worker 周期导出）。
pub fn txCountersSnapshot() TxCounters {
    return .{
        .offered = g_tx_offered.load(.monotonic),
        .committed = g_tx_committed.load(.monotonic),
        .pacing_gated = g_tx_pacing_gated.load(.monotonic),
        .cwnd_gated = g_tx_cwnd_gated.load(.monotonic),
        .poll_calls = g_tx_poll_calls.load(.monotonic),
        .poll_empty = g_tx_poll_empty.load(.monotonic),
        .polled_connections = g_tx_polled_connections.load(.monotonic),
        .expiry_connections = g_tx_expiry_connections.load(.monotonic),
        .app_limited_signals = connection.congestion.app_limited_signals.load(.monotonic),
    };
}

/// 测试隔离：重置进程级 TX 计数（单测前重置、后恢复，避免跨用例共享可变全局）。
fn txCountersReset() void {
    g_tx_offered.store(0, .monotonic);
    g_tx_committed.store(0, .monotonic);
    g_tx_pacing_gated.store(0, .monotonic);
    g_tx_cwnd_gated.store(0, .monotonic);
    g_tx_poll_calls.store(0, .monotonic);
    g_tx_poll_empty.store(0, .monotonic);
    g_tx_polled_connections.store(0, .monotonic);
    g_tx_expiry_connections.store(0, .monotonic);
    connection.congestion.app_limited_signals.store(0, .monotonic);
}

/// 测试隔离：恢复保存的进程级 TX 计数快照。
fn txCountersRestore(s: TxCounters) void {
    g_tx_offered.store(s.offered, .monotonic);
    g_tx_committed.store(s.committed, .monotonic);
    g_tx_pacing_gated.store(s.pacing_gated, .monotonic);
    g_tx_cwnd_gated.store(s.cwnd_gated, .monotonic);
    g_tx_poll_calls.store(s.poll_calls, .monotonic);
    g_tx_poll_empty.store(s.poll_empty, .monotonic);
    g_tx_polled_connections.store(s.polled_connections, .monotonic);
    g_tx_expiry_connections.store(s.expiry_connections, .monotonic);
    connection.congestion.app_limited_signals.store(s.app_limited_signals, .monotonic);
}

pub const NativeQuicEngine = struct {
    allocator: std.mem.Allocator,
    config: QuicConfig,
    default_crypto: ?cp.DefaultCryptoProvider = null,
    crypto_prov: cp.CryptoProvider,
    tls_prov: ?tp.TlsHandshakeProvider = null,
    http3_dispatcher: ?Http3Dispatcher = null,
    raw_stream_sink: ?connection.RawStreamSink = null,
    h3_tpl: http3_server.PortTemplates,

    // 连接表（支持 ConnectionIdWyhash）
    connections: std.HashMap(trait.ConnectionId, *NativeConnection, trait.ConnectionIdContext, std.hash_map.default_max_load_percentage),
    active_conns: std.ArrayListUnmanaged(*NativeConnection) = .{ .items = &.{}, .capacity = 0 },
    tx_pending_conns: std.ArrayListUnmanaged(*NativeConnection) = .{ .items = &.{}, .capacity = 0 },
    // pollTransmit borrows queued packets until onTxCommitted reports the
    // accepted prefix. Keep the connection for each offered datagram.
    tx_offered: [256]*NativeConnection = undefined,
    tx_offered_pkts: [256]u8 = undefined,
    tx_offered_count: usize = 0,
    rotate_idx: usize = 0,

    cached_ts: u64 = 0,
    earliest_expiry: u64 = std.math.maxInt(u64),
    draining: bool = false,
    packets_ingested: u64 = 0,
    packets_sent: u64 = 0,
    /// SCID 签发熵源：构造时按进程播种一次，签发路径零 syscall（见 generateServerScid）。
    scid_rng: std.Random.ChaCha,
    /// 短头查表 miss（本引擎不持有该 DCID 的连接）的累计丢弃数。此前这条路径
    /// 零信号，导致「daemon 已投递 + App worker 已对齐但客户端仍无响应」无法定责。
    rx_unknown_dcid: u64 = 0,
    /// 上一次报出 unknown DCID 的时刻（ns，取自 ingest 入参，不额外读时钟）。
    rx_unknown_dcid_at: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, cfg: QuicConfig) !*NativeQuicEngine {
        return initWithProviders(allocator, cfg, null, null);
    }

    pub fn initWithProviders(
        allocator: std.mem.Allocator,
        cfg: QuicConfig,
        custom_crypto: ?cp.CryptoProvider,
        tls_prov: ?tp.TlsHandshakeProvider,
    ) !*NativeQuicEngine {
        if (cfg.handshake_timeout_ms == 0) return error.InvalidHandshakeTimeout;
        if (cfg.max_connection_id_length < 8 or cfg.max_connection_id_length > 20) return error.InvalidConnectionIdLength;
        const self = try allocator.create(NativeQuicEngine);
        // SCID 熵源播种：内核熵源可用时取 32 字节随机，再叠加 pid + 单调时钟。
        // 叠加身份位是必须的——多台 App 由同一脚本同一刻拉起，若熵源降级
        // （fillRandomBestEffort 内部退化为时钟种子）就会播种出同一条 CID 序列。
        var seed: [32]u8 = undefined;
        _ = cp.fillRandomBestEffort(&seed);
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
        const identity_mix: u64 = @as(u64, @intCast(std.c.getpid())) ^
            (@as(u64, @intCast(ts.sec)) *% 1_000_000_000 +% @as(u64, @intCast(ts.nsec)));
        std.mem.writeInt(u64, seed[24..32], std.mem.readInt(u64, seed[24..32], .little) ^ identity_mix, .little);
        self.* = .{
            .allocator = allocator,
            .config = cfg,
            .connections = std.HashMap(trait.ConnectionId, *NativeConnection, trait.ConnectionIdContext, std.hash_map.default_max_load_percentage).init(allocator),
            .active_conns = .{ .items = &.{}, .capacity = 0 },
            .tx_pending_conns = .{ .items = &.{}, .capacity = 0 },
            .tls_prov = tls_prov,
            .crypto_prov = undefined,
            .scid_rng = std.Random.ChaCha.init(seed),
            .h3_tpl = http3_server.PortTemplates.init(cfg.local_port),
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
                deinit_set.put(conn, {}) catch {
                    swallowed.note(.deinit_put);
                };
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

    /// 签发服务端 SCID：首字节 = worker_id（不变），尾 7 字节 = 全局唯一随机值。
    ///
    /// 旧实现尾部是「每引擎从 1 起的自增计数」，而 worker_id 由 zlwebserver 按
    /// **App 进程内的局部序号**填入（main.zig `for (0..worker_count) |i|`），于是多个
    /// App 进程的同号 worker 会签出完全相同的 CID 流。zlstack 的 CID 路由表以完整 CID
    /// 为 key，后发者覆盖前者（真机 registered=146455 / overwritten=146450、存活仅 5 条），
    /// 1-RTT 报文被投进另一个 App 进程——那里根本没有这条连接，表现为「握手完成后服务端
    /// 静默、客户端按 PTO 重传至超时」。改为随机后：跨进程唯一、满足 RFC 9000 §5.1.1 对
    /// CID 不可预测的要求，并与 hybrid(ngtcp2) 引擎 get_new_connection_id 的口径统一。
    /// 首字节语义不动：worker.zig 的 P3-ROUTING 仍按短头 DCID 第 0 字节做 App 内跨核转发。
    fn generateServerScid(self: *NativeQuicEngine, initial_dcid: trait.ConnectionId) ?trait.ConnectionId {
        var cid_bytes: [20]u8 = undefined;
        const cid_len = self.config.max_connection_id_length;
        cid_bytes[0] = self.config.worker_id;
        var rnd = self.scid_rng.random();
        // 有界重试：连接表同时索引服务端 SCID 与客户端 Initial DCID，撞号会让
        // put 覆盖旧连接、使其永久收不到包（静默孤儿）。2^56 空间下正常一次即过，
        // 8 次只是熵源异常时的最后防线。
        var probes: usize = 0;
        while (probes < SCID_ISSUE_PROBES) : (probes += 1) {
            rnd.bytes(cid_bytes[1..cid_len]);
            const candidate = trait.ConnectionId.init(cid_bytes[0..cid_len]);
            if (!candidate.eql(initial_dcid) and !self.connections.contains(candidate)) return candidate;
        }
        std.log.warn("[QUIC_SCID] {d} 次签发均与现有连接撞号，熵源可能已退化", .{SCID_ISSUE_PROBES});
        return null;
    }

    const SCID_ISSUE_PROBES: usize = 8;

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
                if (lh.packet_type == .initial and dgram.data.len < 1200) continue;

                var conn_opt = self.connections.get(lh.dcid);
                if (conn_opt == null and lh.packet_type == .initial) {
                    if (self.draining or self.active_conns.items.len >= self.config.max_connections) continue;
                    // 首包 Client Initial：创建新 NativeConnection
                    const server_scid = self.generateServerScid(lh.dcid) orelse continue;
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
                    new_conn.h3_tpl = &self.h3_tpl;
                    new_conn.raw_stream_sink = self.raw_stream_sink;
                    // Seed RFC 9000 §4.6 runtime stream credit from the advertised
                    // transport params so completed streams can re-open the window.
                    const h3_limits = transport_params.nativeStreamLimits(self.config);
                    new_conn.max_streams_sent_bidi = h3_limits.bidi;
                    new_conn.max_streams_sent_uni = h3_limits.uni;

                    // Reserve all registry capacity before publishing ownership.
                    errdefer new_conn.deinit();
                    try self.connections.ensureUnusedCapacity(2);
                    try self.active_conns.ensureUnusedCapacity(self.allocator, 1);
                    self.connections.putAssumeCapacity(server_scid, new_conn);
                    self.connections.putAssumeCapacity(lh.dcid, new_conn);
                    self.active_conns.appendAssumeCapacity(new_conn);
                    self.earliest_expiry = @min(self.earliest_expiry, self.connectionDeadline(new_conn));

                    conn_opt = new_conn;
                }

                if (conn_opt) |conn| {
                    if (!conn.matchesDatagram(dgram)) continue;
                    conn.ingestDatagram(dgram.data, now_ts) catch |err| {
                        std.log.warn("ingestDatagram failed: {}", .{err});
                        closeForIngestError(conn, err);
                    };
                    if (conn.recoveryDeadline()) |dl| {
                        self.earliest_expiry = @min(self.earliest_expiry, dl);
                    } else if (self.earliest_expiry > now_ts + 5 * std.time.ns_per_s) {
                        self.earliest_expiry = @min(self.earliest_expiry, self.connectionDeadline(conn));
                    }
                    if (conn.draining_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                    if (conn.old_key_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                    if (conn.gate.tx_count > 0) {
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
                    if (!conn.matchesDatagram(dgram)) continue;
                    if (!conn.appKeysReady()) {
                        conn.bufferEarlyPacket(dgram.data) catch {
                            swallowed.note(.early_pkt);
                        };
                        continue;
                    }
                    conn.ingestDatagram(dgram.data, now_ts) catch |err| {
                        std.log.warn("ingestDatagram short packet failed: {}", .{err});
                        closeForIngestError(conn, err);
                    };
                    if (conn.recoveryDeadline()) |dl| {
                        self.earliest_expiry = @min(self.earliest_expiry, dl);
                    } else if (self.earliest_expiry > now_ts + 5 * std.time.ns_per_s) {
                        self.earliest_expiry = @min(self.earliest_expiry, self.connectionDeadline(conn));
                    }
                    if (conn.draining_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                    if (conn.old_key_deadline) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                    if (conn.gate.tx_count > 0) {
                        self.markTxPending(conn);
                    }
                    self.packets_ingested += 1;
                    processed += 1;
                } else {
                    // 查表 miss：本引擎没有这条连接。不能继续静默吞掉——它是
                    // 「握手中途换主 / 投错进程」的唯一现场证据。限频 1s，避免
                    // 错路由风暴把日志带宽打满（计数仍逐包累计，不丢信息）。
                    self.rx_unknown_dcid += 1;
                    if (now_ts -% self.rx_unknown_dcid_at >= 1_000_000_000) {
                        self.rx_unknown_dcid_at = now_ts;
                        std.log.warn("[QUIC_RX_DROP] worker={d} 短头 DCID 查表 miss：累计={d} " ++
                            "连接表={d} len={d} dcid={x}", .{
                            self.config.worker_id,
                            self.rx_unknown_dcid,
                            self.connections.count(),
                            dgram.data.len,
                            dcid_slice,
                        });
                    }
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
        var write_idx: usize = 0;
        var read_idx: usize = 0;
        const total_conns = self.tx_pending_conns.items.len;

        while (read_idx < total_conns) : (read_idx += 1) {
            // 快速终止：若出向批量已满，无需继续解引用后续连接，将剩余待发连接整块前移后跳出循环
            if (out_count == out_dgrams.len or out_count == self.tx_offered.len) {
                const remaining = total_conns - read_idx;
                std.mem.copyForwards(*NativeConnection, self.tx_pending_conns.items[write_idx .. write_idx + remaining], self.tx_pending_conns.items[read_idx..total_conns]);
                write_idx += remaining;
                break;
            }

            const conn = self.tx_pending_conns.items[read_idx];
            if (conn.gate.tx_count == 0) {
                conn.gate.in_tx_pending = false;
                continue;
            }

            // 保留具有待发报文的连接到紧凑队列
            self.tx_pending_conns.items[write_idx] = conn;
            write_idx += 1;

            var offered_inflight = conn.app_sent.bytes_in_flight;
            const head_pkt = &conn.pending_tx[conn.gate.tx_head];

            // 快速门控 1：未完成地址验证且首包超出放大倍数直接跳过该连接
            if (!conn.gate.address_validated and conn.gate.bytes_sent +| head_pkt.len > conn.gate.bytes_received *| 3) continue;

            // 快速门控 2：若首包为已建立应用数据，预判 cwnd 与起搏；受限则登记超时后直接跳过连接，消除空转计算
            if (head_pkt.space == .app and head_pkt.tracked and conn.gate.state == .established) {
                if (offered_inflight +| head_pkt.len > conn.congestion_ctrl.congestion_window) {
                    _ = g_tx_cwnd_gated.fetchAdd(1, .monotonic);
                    continue;
                }
                if (offered_inflight > 0 and now_ts < conn.gate.next_pacing_ts) {
                    _ = g_tx_pacing_gated.fetchAdd(1, .monotonic);
                    if (conn.gate.next_pacing_ts > now_ts) self.earliest_expiry = @min(self.earliest_expiry, conn.gate.next_pacing_ts);
                    continue;
                }
            }

            // 本轮已预派发（尚未 commit）的在途字节，批量派发需按 RFC 9002 §7
            // 拥塞窗口做整批预算，避免单批突破 cwnd。
            var offered_bytes: u64 = 0;
            // 起搏自时钟（RFC 9002 §7.3）：仅约束 established 连接 app 空间的已跟踪
            // 数据包。握手报文、非 in-flight 控制报文（tracked=false），以及从空闲
            // 重启（bytes_in_flight==0，application-limited）的首突发一律豁免——与 cwnd
            // 同口径，避免冷启动与长尾被人为拖慢。起搏时钟落后于当前时刻时重新对齐，
            // 消除停滞后的历史欠账（否则会一次性放行整个窗口）。
            const pacing_interval = conn.congestion_ctrl.computePacingInterval(conn.rtt.smoothed_rtt);
            const pacing_active = conn.gate.state == .established and offered_inflight > 0 and pacing_interval > 0;
            var offered_pacing_ts = @max(conn.gate.next_pacing_ts, now_ts);
            var initial_pf: ?connection.recovery.SentNumberHistory.Preflight = null;
            var handshake_pf: ?connection.recovery.SentNumberHistory.Preflight = null;
            var app_pf = connection.recovery.SentNumberHistory.Preflight.init(&conn.app_space.sent_numbers);
            var packet_idx: usize = 0;
            while (packet_idx < conn.gate.tx_count and out_count < out_dgrams.len and out_count < self.tx_offered.len) : (packet_idx += 1) {
                const pkt = &conn.pending_tx[(conn.gate.tx_head + packet_idx) % connection.MAX_PENDING_TX];
                if (!conn.gate.address_validated and conn.gate.bytes_sent +| offered_bytes +| pkt.len > conn.gate.bytes_received *| 3) break;
                // 拥塞控制门控：仅 1-RTT in-flight 应用数据受 cwnd 限制；
                // 握手空间报文与非 in-flight 控制报文（tracked=false，如纯 ACK）
                // 按 RFC 9002 不占窗口直接放行；closing/draining 的控制包（如
                // CONNECTION_CLOSE）同样放行避免延迟连接拆除。窗口不足时该连接
                // 剩余报文留在 pending_tx，ACK 释放窗口后经 ingest 重新触发派发。
                if (pkt.space == .app and pkt.tracked and conn.gate.state == .established) {
                    if (offered_inflight +| pkt.len > conn.congestion_ctrl.congestion_window) {
                        _ = g_tx_cwnd_gated.fetchAdd(1, .monotonic);
                        break;
                    }
                    // 起搏门控：稳态下未到 next_pacing_ts 则本连接本轮停发，剩余
                    // app 报文留在 pending_tx，并把唤醒点并入 earliest_expiry 使调度
                    // 器（worker 的 nextDeadline/onTimeout）按起搏间隔准点复投。
                    if (pacing_active and now_ts < offered_pacing_ts) {
                        _ = g_tx_pacing_gated.fetchAdd(1, .monotonic);
                        if (conn.gate.next_pacing_ts > now_ts) self.earliest_expiry = @min(self.earliest_expiry, conn.gate.next_pacing_ts);
                        break;
                    }
                    if (pacing_active) offered_pacing_ts +|= pacing_interval;
                    offered_inflight += pkt.len;
                }
                const pf = switch (pkt.space) {
                    .initial => blk: {
                        if (initial_pf == null) initial_pf = connection.recovery.SentNumberHistory.Preflight.init(&conn.initial_space.sent_numbers);
                        break :blk &initial_pf.?;
                    },
                    .handshake => blk: {
                        if (handshake_pf == null) handshake_pf = connection.recovery.SentNumberHistory.Preflight.init(&conn.handshake_space.sent_numbers);
                        break :blk &handshake_pf.?;
                    },
                    .app => &app_pf,
                };
                if (pf.record(pkt.pn)) |_| {} else |_| {
                    conn.close(0x01, "packet number history exhausted");
                    break;
                }
                const slot = &out_dgrams[out_count];
                // UDP datagrams must never be silently truncated.
                if (pkt.len == 0 or pkt.len > slot.data.len) break;
                @memcpy(slot.data[0..pkt.len], pkt.data[0..pkt.len]);
                slot.len = pkt.len;
                slot.dst_addr = conn.remote_addr;
                offered_bytes +|= pkt.len;
                self.tx_offered[out_count] = conn;
                var pkts_in_dgram: u8 = 1;

                // P2-opt: QUIC Packet Coalescing (RFC 9000 §12.2 / §14.1)
                // 若当前报文带有 Long Header（含 Length 字段），且同一个连接后续还有待发报文，
                // 在不超过 MTU (1472 / slot.data.len) 的前提下拼接输出为同一个 UDP 数据报。
                var has_initial = (pkt.space == .initial);
                var last_space = pkt.space;
                while (last_space != .app and packet_idx + 1 < conn.gate.tx_count) {
                    const next_pkt = &conn.pending_tx[(conn.gate.tx_head + packet_idx + 1) % connection.MAX_PENDING_TX];
                    if (slot.len + next_pkt.len > slot.data.len or slot.len + next_pkt.len > 1472) break;
                    if (!conn.gate.address_validated and conn.gate.bytes_sent +| offered_bytes +| next_pkt.len > conn.gate.bytes_received *| 3) break;
                    if (next_pkt.space == .app and next_pkt.tracked and conn.gate.state == .established) {
                        if (offered_inflight +| next_pkt.len > conn.congestion_ctrl.congestion_window) break;
                        if (pacing_active and now_ts < offered_pacing_ts) break;
                    }
                    const next_pf = switch (next_pkt.space) {
                        .initial => blk: {
                            if (initial_pf == null) initial_pf = connection.recovery.SentNumberHistory.Preflight.init(&conn.initial_space.sent_numbers);
                            break :blk &initial_pf.?;
                        },
                        .handshake => blk: {
                            if (handshake_pf == null) handshake_pf = connection.recovery.SentNumberHistory.Preflight.init(&conn.handshake_space.sent_numbers);
                            break :blk &handshake_pf.?;
                        },
                        .app => &app_pf,
                    };
                    if (next_pf.record(next_pkt.pn)) |_| {} else |_| break;
                    @memcpy(slot.data[slot.len .. slot.len + next_pkt.len], next_pkt.data[0..next_pkt.len]);
                    slot.len += next_pkt.len;
                    offered_bytes +|= next_pkt.len;
                    if (next_pkt.space == .app and next_pkt.tracked and conn.gate.state == .established) {
                        if (pacing_active) offered_pacing_ts +|= pacing_interval;
                        offered_inflight += next_pkt.len;
                    }
                    if (next_pkt.space == .initial) has_initial = true;
                    last_space = next_pkt.space;
                    packet_idx += 1;
                    pkts_in_dgram += 1;
                }
                // RFC 9000 §14.1: 若合并后的 UDP 报文包含 Initial 报文且不足 1200 字节，补充 0x00 PADDING
                if (has_initial and slot.len < 1200 and slot.data.len >= 1200) {
                    @memset(slot.data[slot.len..1200], 0);
                    slot.len = 1200;
                }

                self.tx_offered_pkts[out_count] = pkts_in_dgram;
                out_count += 1;
            }
        }
        self.tx_pending_conns.items.len = write_idx;
        self.tx_offered_count = out_count;
        // Count only eligible polls. read_idx excludes the unvisited suffix
        // preserved after filling the caller's output batch.
        _ = g_tx_poll_calls.fetchAdd(1, .monotonic);
        _ = g_tx_polled_connections.fetchAdd(read_idx, .monotonic);
        if (out_count == 0) _ = g_tx_poll_empty.fetchAdd(1, .monotonic);
        _ = g_tx_offered.fetchAdd(out_count, .monotonic);
        return out_count;
    }

    fn v2OnTxCommitted(ctx: *anyopaque, committed_count: u32) void {
        const self: *NativeQuicEngine = @ptrCast(@alignCast(ctx));
        const accepted = @min(@as(usize, committed_count), self.tx_offered_count);
        var last_conn: ?*NativeConnection = null;
        var total_pkts_sent: usize = 0;
        for (self.tx_offered[0..accepted], self.tx_offered_pkts[0..accepted]) |conn, pkts_in_dgram| {
            for (0..pkts_in_dgram) |_| {
                const pkt = conn.peekPendingTx().?;
                if (pkt.space == .app and pkt.tracked and conn.gate.state == .established and conn.app_sent.bytes_in_flight > 0) {
                    const interval = conn.congestion_ctrl.computePacingInterval(conn.rtt.smoothed_rtt);
                    if (interval > 0) {
                        conn.gate.next_pacing_ts = @max(conn.gate.next_pacing_ts, self.cached_ts) +| interval;
                        self.earliest_expiry = @min(self.earliest_expiry, conn.gate.next_pacing_ts);
                    }
                }
                conn.consumePendingTxPacket(self.cached_ts);
                total_pkts_sent += 1;
            }
            if (conn != last_conn) {
                if (last_conn) |c| {
                    c.postTxFlush();
                    if (c.recoveryDeadline()) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
                }
                last_conn = conn;
            }
        }
        if (last_conn) |c| {
            c.postTxFlush();
            if (c.recoveryDeadline()) |dl| self.earliest_expiry = @min(self.earliest_expiry, dl);
        }
        self.tx_offered_count = 0;
        self.packets_sent += total_pkts_sent;
        _ = g_tx_committed.fetchAdd(accepted, .monotonic);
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
        if (conn.gate.tx_count > 0) {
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
        if (conn.gate.in_tx_pending) return;
        self.tx_pending_conns.append(self.allocator, conn) catch return;
        conn.gate.in_tx_pending = true;
    }

    pub fn setTlsHandshakeProvider(self: *NativeQuicEngine, provider: tp.TlsHandshakeProvider) void {
        self.tls_prov = provider;
    }

    pub fn setHttp3Dispatcher(self: *NativeQuicEngine, dispatcher: Http3Dispatcher) void {
        self.http3_dispatcher = dispatcher;
    }

    pub fn setRawStreamSink(self: *NativeQuicEngine, sink: connection.RawStreamSink) void {
        self.raw_stream_sink = sink;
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

    // The configured handshake lifetime bounds unauthenticated allocation even when
    // idle timeout is disabled or a peer keeps sending handshake packets.
    fn connectionDeadline(self: *const NativeQuicEngine, conn: *const NativeConnection) u64 {
        var deadline: u64 = std.math.maxInt(u64);
        if (conn.gate.state == .initial or conn.gate.state == .handshaking) {
            deadline = conn.created_at_ts +| (self.config.handshake_timeout_ms *| std.time.ns_per_ms);
        }
        const local_idle = self.config.idle_timeout_ms;
        const peer_idle = conn.peer_idle_timeout_ms;
        const negotiated_idle = if (local_idle == 0) peer_idle else if (peer_idle == 0) local_idle else @min(local_idle, peer_idle);
        if (negotiated_idle != 0) {
            const idle_ns = negotiated_idle *| std.time.ns_per_ms;
            const eff_idle = if (idle_ns < 3 * std.time.ns_per_s)
                @max(idle_ns, 3 *| conn.rtt.computePto(0, true))
            else
                idle_ns;
            deadline = @min(deadline, conn.last_activity_ts +| eff_idle);
        }
        return deadline;
    }

    pub fn checkAndHandleAllExpiries(self: *NativeQuicEngine, now_ts: u64, sender: anytype) usize {
        _ = sender;
        if (self.earliest_expiry > now_ts) return 0;

        _ = g_tx_expiry_connections.fetchAdd(self.active_conns.items.len, .monotonic);
        var expired_count: usize = 0;
        var next_earliest: u64 = std.math.maxInt(u64);
        var i: usize = 0;
        while (i < self.active_conns.items.len) {
            const conn = self.active_conns.items[i];
            const life_deadline = self.connectionDeadline(conn);
            if (now_ts >= life_deadline) {
                if (std.mem.indexOfScalar(*NativeConnection, self.tx_offered[0..self.tx_offered_count], conn) != null) {
                    next_earliest = @min(next_earliest, life_deadline);
                    i += 1;
                    continue;
                }
                self.removeConnection(conn);
                expired_count += 1;
                continue;
            }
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
            next_earliest = @min(next_earliest, life_deadline);
            if (conn.old_key_deadline) |dl| {
                if (now_ts >= dl) {
                    if (conn.app_key_update) |*key_state| key_state.retireOld();
                    conn.old_key_deadline = null;
                    expired_count += 1;
                } else next_earliest = @min(next_earliest, dl);
            }
            if (conn.recoveryDeadline()) |dl| {
                if (now_ts >= dl) {
                    conn.handleTimeout(now_ts);
                    expired_count += 1;
                    if (conn.gate.tx_count > 0) {
                        self.markTxPending(conn);
                    }
                }
                if (conn.recoveryDeadline()) |new_dl| {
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
            _ = self.driveAllTx(transport) catch {
                swallowed.note(.tx_drive);
            };
        }
        return ingested;
    }

    pub fn driveAllTx(self: *NativeQuicEngine, transport: anytype) !usize {
        if (self.tx_offered_count != 0) return error.WouldBlock;
        var sent: usize = 0;
        const TX_BATCH = 32;
        var bufs: [TX_BATCH][1500]u8 = undefined;
        var slots: [TX_BATCH]trait.TransmitDatagram = undefined;
        for (&slots, 0..) |*s, i| {
            s.* = .{ .data = &bufs[i], .dst_addr = .{} };
        }
        const TransportT = @TypeOf(transport);
        const TransportStruct = if (@typeInfo(TransportT) == .pointer) @typeInfo(TransportT).pointer.child else TransportT;
        const has_transmit_batch = comptime @hasDecl(TransportStruct, "sendTransmitBatch");
        const has_batch = comptime @hasDecl(TransportStruct, "sendmmsgBatch");

        while (sent < 256) {
            const batch_limit = @min(TX_BATCH, 256 - sent);
            const polled = v2PollTransmit(self, slots[0..batch_limit], self.cached_ts);
            if (polled == 0) break;

            if (has_transmit_batch) {
                const committed = transport.sendTransmitBatch(slots[0..polled]);
                v2OnTxCommitted(self, @intCast(committed));
                sent += committed;
                if (committed < polled) break;
            } else if (has_batch) {
                var msgs: [TX_BATCH]trans_p.BatchMsg = undefined;
                for (slots[0..polled], 0..) |s, i| {
                    msgs[i] = .{ .data = s.data[0..s.len], .dst = s.dst_addr };
                }
                const committed = transport.sendmmsgBatch(msgs[0..polled]);
                v2OnTxCommitted(self, @intCast(committed));
                sent += committed;
                if (committed < polled) break;
            } else {
                var committed: u32 = 0;
                for (slots[0..polled]) |s| {
                    const written = transport.sendToAddr(s.dst_addr, s.data[0..s.len]) catch |err| {
                        v2OnTxCommitted(self, committed);
                        if (committed > 0) return sent + committed;
                        return err;
                    };
                    if (written != s.len) {
                        v2OnTxCommitted(self, committed);
                        if (committed > 0) return sent + committed;
                        return error.PartialDatagram;
                    }
                    committed += 1;
                }
                v2OnTxCommitted(self, committed);
                sent += committed;
                if (committed < polled) break;
            }
        }
        return sent;
    }

    fn removeConnection(self: *NativeQuicEngine, conn: *NativeConnection) void {
        if (self.connections.get(conn.scid)) |entry| {
            if (entry == conn) _ = self.connections.remove(conn.scid);
        }
        if (self.connections.get(conn.original_dcid)) |entry| {
            if (entry == conn) _ = self.connections.remove(conn.original_dcid);
        }
        if (conn.gate.in_tx_pending) {
            for (self.tx_pending_conns.items, 0..) |entry, idx| {
                if (entry == conn) {
                    _ = self.tx_pending_conns.swapRemove(idx);
                    break;
                }
            }
            conn.gate.in_tx_pending = false;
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
            if (conn.gate.tx_count > 0) self.markTxPending(conn);
        }
    }
};

// ============================================================================
// 单元测试：NativeQuicEngine 全链路端到端握手批处理与出站拉取
// ============================================================================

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
    try testing.expectEqual(@as(u32, 1), v2.pollTransmit(&out, T + interval));
    v2.onTxCommitted(1);
    try testing.expectEqual(@as(u64, T + 2 * interval), conn.gate.next_pacing_ts);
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

    // 1200 + 1200 fits, a second packet would exceed the window.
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
        fn sendToAddr(self: *@This(), _: trait.RemoteAddr, _: []const u8) !usize {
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
