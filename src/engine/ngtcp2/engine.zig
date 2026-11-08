// engine/ngtcp2/engine.zig
// ngtcp2 QUIC 引擎实现
//
// 依赖边界：
//   - 不依赖 zlcore（zlcore 反向引用 zlquic）
//   - 不依赖 OpenSSL（加密通过 CryptoProvider 接口由 zlcore 注入）
//   - 仅依赖 ngtcp2 C 库（QUIC 协议状态机）

const std = @import("std");
const trait = @import("../trait.zig");
const binding = @import("binding.zig");
const c = binding.c;

/// Linux sockaddr_storage 等价物：128 字节 / align(usize)；容纳 sockaddr_in + sockaddr_in6。
/// Zig 0.16 std 未直接暴露 sockaddr_storage，此处手写以保持 ngtcp2_addr.addr 的可寻址与 ABI 尺寸。
pub const SockRaw = extern struct {
    storage: [128]u8 align(@alignOf(usize)) = [_]u8{0} ** 128,
};
const crypto = @import("crypto.zig");
const cp = @import("../../crypto_provider.zig");
const tp = @import("../../tls_provider.zig");
const trans_p = @import("../../transport_provider.zig");
const conn_mod = @import("../../quic/connection.zig");
const Connection = conn_mod.Connection;
const stream_mod = @import("../../quic/stream.zig");
const Stream = stream_mod.Stream;
const http3_server = @import("../../http3/server.zig");
const logging = @import("../../logging.zig");
const Config = @import("../../config.zig").QuicConfig;
const swallowed = @import("../../swallowed.zig");

/// PMTUD 探测载荷尺寸表（ngtcp2_settings.pmtud_probes）。必须是文件级常量：
/// ngtcp2 只在 settings 里保存指针，生命周期短于 conn 的栈数组会悬垂。
/// 实际探测上限另由本端/对端的 max_udp_payload_size 约束。
const PMTUD_PROBE_SIZES = [_]u16{ 1252, 1452, 1972, 4096, 8192 };

pub var global_initial_crypto_ctx: c.ngtcp2_crypto_ctx = blk: {
    var ctx = std.mem.zeroes(c.ngtcp2_crypto_ctx);
    ctx.aead.max_overhead = 16;
    ctx.max_encryption = (1 << 23);
    ctx.max_decryption_failure = (1 << 52);
    break :blk ctx;
};

pub const KeyMaterial = struct {
    key: [32]u8,
    iv: [12]u8,
    key_len: usize,

    pub fn init() KeyMaterial {
        return .{
            .key = undefined,
            .iv = undefined,
            .key_len = 32,
        };
    }

    /// 安全清零密钥材料，防止内存残留泄露
    pub fn secureClear(self: *KeyMaterial) void {
        @memset(&self.key, 0);
        @memset(&self.iv, 0);
        self.key_len = 0;
    }
};

pub const ConnectionContext = struct {
    conn: *c.ngtcp2_conn,
    engine: *Ngtcp2Engine,
    cid: trait.ConnectionId,
    server_scid: trait.ConnectionId = trait.ConnectionId.init(&.{}),
    remote_addr: trait.RemoteAddr,
    rx_key: ?KeyMaterial = null,
    tx_key: ?KeyMaterial = null,
    rx_iv_len: usize = 12,
    tx_iv_len: usize = 12,
    rx_pn: u64 = 0,
    tx_pn: u64 = 0,

    // 关联的 QUIC 流与连接管理器
    quic_conn: ?*Connection = null,
    owned_quic_conn: bool = false,

    // QUIC TLS 握手缓冲与状态
    ch_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    ch_received: bool = false,
    client_finished_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 },
    handshake_state: ?*anyopaque = null,
    handshake_keys_installed: bool = false,
    handshake_complete: bool = false,
    secondary_cids: std.ArrayListUnmanaged(trait.ConnectionId) = .{ .items = &.{}, .capacity = 0 },

    /// 协商得到的 TLS 套件（决定 AEAD 算法 / HKDF 哈希 / 密钥长度）。
    /// 由 installHandshakeKey / installAppKey 安装密钥时回填，供 updateKeyCallback 使用。
    /// 默认 AES-128-GCM 保证与 Initial 密钥（RFC 9001 §5.2）以及未握手连接的旧行为一致。
    cipher_suite: tp.CipherSuite = .aes_128_gcm,

    // 活跃队列去重标志位（O(1) 判定，消除集合分配与哈希开销）
    is_tx_pending: bool = false,
    is_expiry_pending: bool = false,

    // 网络路径地址结构体缓存（避免悬空指针）：
    // SockRaw (128B) 容纳 sockaddr_in / sockaddr_in6，实际写入长度记录在 *_sa_len，
    // 交给 ngtcp2_addr.addrlen。默认 IPv4 sockaddr_in 长度，initPath 按 remote_addr.family 分派重写。
    local_sa: SockRaw = .{},
    remote_sa: SockRaw = .{},
    local_sa_len: usize = @sizeOf(std.posix.sockaddr.in),
    remote_sa_len: usize = @sizeOf(std.posix.sockaddr.in),

    // 缓存下次超时时间戳，消除高频毫秒级全量 C FFI 调用开销
    cached_expiry: c.ngtcp2_tstamp = 0,

    last_ts: c.ngtcp2_tstamp = 0,

    // P3-14: keepalive 最后发送时间戳
    last_keepalive_ts: c.ngtcp2_tstamp = 0,

    /// 对端 HTTP/3 控制流 SETTINGS 解析结果（RFC 9114 §7.2.4.1）。
    /// 解析完成后即停止缓存该控制流数据，后续帧本端不消费。
    peer_h3_settings: http3_server.PeerSettings = .{},
    /// 本端 QPACK 编码器/解码器流是否已发起（RFC 9204 §4.2/§4.3：两端各自发起）。
    /// 分开记录：一条成功另一条失败时，下一轮只补失败的那条，避免重复开流。
    qpack_encoder_stream_opened: bool = false,
    qpack_decoder_stream_opened: bool = false,

    /// 本端已受理过的最大客户端请求流 ID（RFC 9114 §5.2 的 GOAWAY 标识符来源）。
    /// -1 = 一个请求都没受理过，此时 GOAWAY 宣告 0。
    max_client_request_id: i64 = -1,
    /// 是否已就该连接发过 GOAWAY（beginDrain 幂等）。
    goaway_sent: bool = false,
    /// 发 GOAWAY 时冻结的受理下界：此后 stream.id >= 该值的新请求一律不再受理。
    drain_floor_id: i64 = std.math.maxInt(i64),

    /// 本端为该连接发放的 Stateless Reset token（RFC 9000 §10.3 / §18.2）：
    /// 写入 transport parameters 宣告给对端，同时登记到 engine.reset_registry，
    /// 使"收到无法关联的报文"时能用它回注 Stateless Reset。
    /// enable_stateless_reset=false 时保持全 0 且不登记。
    reset_token: [c.NGTCP2_STATELESS_RESET_TOKENLEN]u8 = [_]u8{0} ** c.NGTCP2_STATELESS_RESET_TOKENLEN,
    /// token 是否已登记（决定关连接/路径迁移时是否需要撤销登记）。
    reset_token_registered: bool = false,

    pub fn getMonotonicTs(self: *ConnectionContext) c.ngtcp2_tstamp {
        const now = self.engine.getTimestamp();
        const ts = @max(now, self.last_ts);
        self.last_ts = ts;
        return ts;
    }

    pub fn initPath(self: *ConnectionContext, path: *c.ngtcp2_path) void {
        initNgtcp2Path(
            path,
            &self.local_sa,
            &self.remote_sa,
            &self.local_sa_len,
            &self.remote_sa_len,
            self.engine.config.local_port,
            self.remote_addr,
        );
    }
};

/// 依据 RemoteAddr.family 填充 sockaddr_storage（v4/v6），并写出实际长度供 ngtcp2 使用。
/// 双栈监听场景下 local 用 sockaddr_in6 ::0；单栈 v4 场景仍填 sockaddr_in（保持既有观测）。
pub fn initNgtcp2Path(
    path: *c.ngtcp2_path,
    local_sa: *SockRaw,
    remote_sa: *SockRaw,
    local_sa_len: *usize,
    remote_sa_len: *usize,
    local_port: u16,
    remote: trait.RemoteAddr,
) void {
    // local：跟随 remote family，避免 v6 remote + v4 local 混配；
    // 单栈 v4 socket 场景下 remote 只会是 v4，仍然安全。
    @memset(&local_sa.storage, 0);
    @memset(&remote_sa.storage, 0);
    switch (remote.family) {
        .ipv4 => {
            const l4: *std.posix.sockaddr.in = @ptrCast(local_sa);
            l4.family = std.posix.AF.INET;
            l4.port = std.mem.nativeToBig(u16, local_port);
            l4.addr = 0; // INADDR_ANY
            local_sa_len.* = @sizeOf(std.posix.sockaddr.in);

            const r4: *std.posix.sockaddr.in = @ptrCast(remote_sa);
            r4.family = std.posix.AF.INET;
            r4.port = std.mem.nativeToBig(u16, remote.port);
            r4.addr = std.mem.nativeToBig(u32, remote.ip);
            remote_sa_len.* = @sizeOf(std.posix.sockaddr.in);
        },
        .ipv6 => {
            const l6: *std.posix.sockaddr.in6 = @ptrCast(local_sa);
            l6.family = std.posix.AF.INET6;
            l6.port = std.mem.nativeToBig(u16, local_port);
            l6.addr = [_]u8{0} ** 16;
            l6.flowinfo = 0;
            l6.scope_id = 0;
            local_sa_len.* = @sizeOf(std.posix.sockaddr.in6);

            const r6: *std.posix.sockaddr.in6 = @ptrCast(remote_sa);
            r6.family = std.posix.AF.INET6;
            r6.port = std.mem.nativeToBig(u16, remote.port);
            r6.addr = remote.ip6;
            r6.flowinfo = 0;
            r6.scope_id = 0;
            remote_sa_len.* = @sizeOf(std.posix.sockaddr.in6);
        },
    }

    // ngtcp2_addr.addrlen 为 c_uint，usize→c_uint 需显式 @intCast
    path.* = .{
        .local = .{
            .addr = @ptrCast(local_sa),
            .addrlen = @intCast(local_sa_len.*),
        },
        .remote = .{
            .addr = @ptrCast(remote_sa),
            .addrlen = @intCast(remote_sa_len.*),
        },
        .user_data = null,
    };
}

/// 单轮 TX 打包上界：一次 sendmmsg 最多带走的报文数（与底层 SHM 批量契约 64 对齐）。
const TX_PKT_BATCH = 64;
/// 单个 QUIC 数据报缓冲上限（沿用既有实现：每槽 1500 字节）。
const TX_PKT_SIZE = 1500;

/// 把攒好的一批报文一次性发出，返回实际发出数。
///
/// - sender 有批量接口（生产路径的 UdpTransport）→ 一次 sendmmsg；批量接口的契约是
///   "返回值即已投递数量"，未投递的部分由调用方当作 socket 不可写处理；
/// - 老 sender 只有 sendToAddr/sendTo → 逐个发送并保留错误语义：WouldBlock 收敛为
///   "短返回"（调用方判 blocked），其余错误原样上抛（调用方记账并把连接留在队列里）。
fn flushTxPackets(sender: anytype, dst: trait.RemoteAddr, bufs: []const []const u8) !usize {
    const SenderT = @TypeOf(sender);
    const SenderStruct = if (@typeInfo(SenderT) == .pointer) @typeInfo(SenderT).pointer.child else SenderT;
    if (comptime @hasDecl(SenderStruct, "sendmmsgBatch")) {
        var msgs: [TX_PKT_BATCH]SenderStruct.BatchMsg = undefined;
        for (bufs, 0..) |b, i| msgs[i] = .{ .data = b, .dst = dst };
        return sender.sendmmsgBatch(msgs[0..bufs.len]);
    }
    var sent: usize = 0;
    for (bufs) |b| {
        const res = if (@hasDecl(SenderStruct, "sendToAddr"))
            sender.sendToAddr(dst, b)
        else
            sender.sendTo(dst.ip, dst.port, b);
        _ = res catch |err| {
            if (err == error.WouldBlock) return sent;
            return err;
        };
        sent += 1;
    }
    return sent;
}

/// V2 onTimeout schedule-mode sentinel: 作为 `sender` 传入 checkAndHandleAllExpiries，
/// 令其只处理超时/keepalive 并把需重传/PTO/PING 的连接经 markTxBusy 排入 TX 队列，
/// 交由 worker 的 pollTransmit 产出报文——而非像便利路径那样用 transport 即时发送。
const ScheduleTx = enum { schedule };

pub const Ngtcp2Engine = struct {
    /// HTTP/3 应用层请求调度器函数类型（统一定义在 trait.zig，两引擎共用）
    pub const Http3Dispatcher = trait.Http3Dispatcher;
    pub const ConnectionMap = std.HashMap(trait.ConnectionId, *ConnectionContext, trait.ConnectionIdContext, std.hash_map.default_max_load_percentage);

    /// Stateless Reset 登记表键：RemoteAddr 含枚举/数组与潜在填充字节，
    /// 故显式逐字段哈希、按 trait 的语义比较，不做整字节 memcmp。
    pub const AddrKey = struct {
        addr: trait.RemoteAddr,

        pub fn hash(self: AddrKey) u64 {
            var h = std.hash.Wyhash.init(0);
            h.update(std.mem.asBytes(&self.addr.ip));
            h.update(std.mem.asBytes(&self.addr.port));
            h.update(&self.addr.ip6);
            h.update(&[_]u8{@intFromEnum(self.addr.family)});
            return h.final();
        }

        pub fn eql(a: AddrKey, b: AddrKey) bool {
            return a.addr.eql(b.addr);
        }
    };

    pub const AddrKeyContext = struct {
        pub fn hash(self: @This(), k: AddrKey) u64 {
            _ = self;
            return k.hash();
        }
        pub fn eql(self: @This(), a: AddrKey, b: AddrKey) bool {
            _ = self;
            return a.eql(b);
        }
    };

    pub const ResetRegistry = std.HashMap(AddrKey, [c.NGTCP2_STATELESS_RESET_TOKENLEN]u8, AddrKeyContext, std.hash_map.default_max_load_percentage);

    /// 已关闭连接的 Stateless Reset 墓碑保留容量上限
    pub const MAX_RESET_TOMBSTONES = 1024;

    /// 引擎级计数器（只增不清，供 zlstat / 日志 / 稳定性回归读取）。
    pub const EngineCounters = struct {
        /// 回注的 Stateless Reset 报文数
        stateless_reset_sent: u64 = 0,
        /// 因功能关闭/报文过短/地址未登记/回射自检而放弃应答的无法关联报文数
        stateless_reset_skipped: u64 = 0,
        /// 收到对端发来的 Stateless Reset（本端连接被对端复位）次数
        stateless_reset_recv: u64 = 0,
        /// 路径迁移时 reset token 重绑定失败（该连接此后对新旧地址都无法应答无法关联报文）
        stateless_reset_rebind_failed: u64 = 0,
        /// markTxBusy 队列 append 失败（该连接本轮不会被驱动发送）
        tx_mark_dropped: u64 = 0,
        /// 单连接 TX 驱动返回错误（已逐连接隔离，本轮其余连接照常发送）
        tx_send_failed: u64 = 0,
        /// socket 暂不可写（EAGAIN）但该连接仍有待发数据的轮次
        tx_send_blocked: u64 = 0,
        /// markExpiryPending 队列 append 失败
        expiry_mark_dropped: u64 = 0,
        /// 单轮超时扫描里因关闭批次已满而顺延到下一轮的连接数
        expiry_close_deferred: u64 = 0,
        /// 请求解析失败（帧序违例 / 超限 / content-length 矛盾），已回 400
        h3_malformed_request: u64 = 0,
        /// 未注册 dispatcher 而被直接判定 501 的请求数（引擎不代替业务方作答）
        h3_no_dispatcher: u64 = 0,
        /// 连 400 都无法编码（缓冲不足/OOM），只能提交 FIN 让对端立即失败
        h3_response_unavailable: u64 = 0,
        /// 响应写入流缓冲失败（该流已重新标记，下轮重试；不中断本轮其余流）
        h3_response_write_failed: u64 = 0,
        /// 响应头部超出对端 SETTINGS 宣告额度，已降级为不带业务头部的 500
        h3_header_limit_exceeded: u64 = 0,
        /// 优雅停机期间落在 GOAWAY 标识符及以上、被拒答的新请求数
        h3_rejected_draining: u64 = 0,
        /// 已向对端发出的 GOAWAY 帧数（按连接计）
        goaway_sent: u64 = 0,

        /// 累加并限流告警：首次与此后每 1024 次打一条，既不刷屏也不静默。
        fn noteDrop(self: *@This(), counter: *u64, comptime tag: []const u8) void {
            _ = self;
            counter.* +|= 1;
            if (counter.* == 1 or counter.* % 1024 == 0) {
                std.log.warn("[{s}] dropped, accumulated: {d}", .{ tag, counter.* });
            }
        }
    };

    /// 对端可触发的日志站点限流状态，一站点一计数器（见 logging.LogThrottle）。
    /// 逐站点独立：A 站点的洪水不能把 B 站点的首条告警一起吞掉。
    pub const PeerLogThrottles = struct {
        sres_entropy: logging.LogThrottle = .{},
        sres_write: logging.LogThrottle = .{},
        conn_fatal: logging.LogThrottle = .{},
        drive_tx_err: logging.LogThrottle = .{},
        h3_dispatch_err: logging.LogThrottle = .{},
        h3_no_tls_provider: logging.LogThrottle = .{},
        h3_tp_decode: logging.LogThrottle = .{},
        h3_set_local_tp: logging.LogThrottle = .{},
        h3_encode_tp: logging.LogThrottle = .{},
        h3_client_hello: logging.LogThrottle = .{},
        h3_peer_ctrl_malformed: logging.LogThrottle = .{},
        version_unsupported: logging.LogThrottle = .{},
        stateless_reset_recv: logging.LogThrottle = .{},
    };

    peer_log: PeerLogThrottles = .{},

    allocator: std.mem.Allocator,
    connections: ConnectionMap,
    callbacks: c.ngtcp2_callbacks,
    config: @import("../../config.zig").QuicConfig,

    /// ConnectionContext 专用 Slab/MemoryPool 池化分配器
    ctx_pool: std.heap.MemoryPool(ConnectionContext) = .empty,

    // 活跃 TX 连接队列：仅包含有待发送数据的连接，避免全量扫描
    tx_pending_conns: std.ArrayListUnmanaged(*ConnectionContext) = .{ .items = &.{}, .capacity = 0 },

    // V2 offer-then-consume 契约：pollTransmit 已派发但 worker 尚未 onTxCommitted 的
    // 报文数。>0 时禁止再次 poll，且 ingestBatch 返回 PendingTransmitCommit——与 native
    // 引擎对称，强制 worker "先提交再入站" 的循环时序不变式。注意 ngtcp2 的 write_pkt
    // 在产包时即入 sent-list，无法像 native 那样把消费延迟到 commit；未发出的尾包由
    // PTO 重传兜底（见阶段二计划风险段）。
    tx_offered_count: usize = 0,

    // 待超时检查连接队列：仅包含需要 checkAndHandleAllExpiries 处理的连接
    // 由 ingestPacket 在报文处理后将连接入队，避免全量遍历 connections HashMap
    expiry_pending_conns: std.ArrayListUnmanaged(*ConnectionContext) = .{ .items = &.{}, .capacity = 0 },
    earliest_expiry: u64 = std.math.maxInt(u64),

    // 加密提供者（由 zlcore 注入或内部默认提供）
    crypto_provider: cp.CryptoProvider,
    owned_crypto_provider: ?*cp.DefaultCryptoProvider = null,

    // TLS 握手提供者（由 zlcore 注入；为 null 时握手不会完成）
    tls_handshake_provider: ?tp.TlsHandshakeProvider = null,

    // HTTP/3 应用层请求调度器（由业务层注入，解耦协议帧与业务路由）
    http3_dispatcher: ?Http3Dispatcher = null,

    /// 端口感知的预编码 H3 响应模板集，按 config.local_port 在 initWithCrypto 生成。
    /// 替代编译期硬编码 :8443 常量，避免把错误端口通告给客户端。
    h3_tpl: http3_server.PortTemplates = .{},

    /// Stateless Reset 登记表：对端地址 → 本端发放给它的 token（RFC 9000 §10.3）。
    /// 只有登记过的地址才会被回注复位报文，避免对任意源地址滥发。
    reset_registry: ResetRegistry,

    /// 已关闭连接的 Stateless Reset 墓碑环形缓存（保留最近 MAX_RESET_TOMBSTONES 条死连接 token 供重传复位）
    reset_tombstones: [MAX_RESET_TOMBSTONES]?AddrKey = [_]?AddrKey{null} ** MAX_RESET_TOMBSTONES,
    reset_tombstone_idx: usize = 0,

    /// 引擎级降级/丢弃计数：静默丢弃必须可观测，否则内存压力下的丢队列会永久隐身。
    counters: EngineCounters = .{},

    /// 单连接 TX 驱动复用发送缓冲池（堆上 engine 持有，消除 96KB 栈分配溢出风险）
    tx_pkt_pool: [TX_PKT_BATCH][TX_PKT_SIZE]u8 = undefined,
    /// 单连接 H3 请求解析复用缓冲（堆上 engine 持有，消除每流 4KB 栈分配与抖动）
    h3_parse_scratch: [4096]u8 = undefined,
    /// 单连接 H3 响应编码复用缓冲（堆上 engine 持有，消除每流 4KB 栈分配与抖动）
    h3_resp_scratch: [4096]u8 = undefined,
    // P1-4: QPACK 动态表按连接存储（惰性创建）
    // P2-12: RetryTracker 按连接存储（惰性创建）

    /// 批次单调时间戳缓存（纳秒）：单批报文处理共享时间戳，避免逐包调用 clock_gettime
    cached_ts: c.ngtcp2_tstamp = 0,

    pub fn updateTimestamp(self: *Ngtcp2Engine) c.ngtcp2_tstamp {
        const ts = nanoTimestamp();
        self.cached_ts = ts;
        return ts;
    }

    pub fn getTimestamp(self: *Ngtcp2Engine) c.ngtcp2_tstamp {
        if (self.cached_ts != 0) return self.cached_ts;
        return self.updateTimestamp();
    }

    pub fn clearCachedTimestamp(self: *Ngtcp2Engine) void {
        self.cached_ts = 0;
    }

    pub fn setTlsHandshakeProvider(self: *Ngtcp2Engine, provider: tp.TlsHandshakeProvider) void {
        self.tls_handshake_provider = provider;
    }

    pub fn setHttp3Dispatcher(self: *Ngtcp2Engine, dispatcher: Http3Dispatcher) void {
        self.http3_dispatcher = dispatcher;
    }

    pub fn initWithCrypto(
        allocator: std.mem.Allocator,
        config: @import("../../config.zig").QuicConfig,
        crypto_provider: cp.CryptoProvider,
    ) !*Ngtcp2Engine {
        const self = try allocator.create(Ngtcp2Engine);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .connections = ConnectionMap.init(allocator),
            .callbacks = undefined,
            .config = config,
            .ctx_pool = .empty,
            .crypto_provider = crypto_provider,
            .owned_crypto_provider = null,
            .reset_registry = ResetRegistry.init(allocator),
        };
        self.h3_tpl = http3_server.PortTemplates.init(config.local_port);

        // L-1: 不再设置全局 CryptoProvider；encrypt/decrypt/hp_mask 回调
        // 通过 native_handle 中的 AeadCtxWrapper/HpCtxWrapper 获取 provider

        // Initialize ALL callbacks to avoid undefined behavior
        @memset(std.mem.asBytes(&self.callbacks), 0);

        // Core crypto callbacks — 通过 CryptoProvider 接口委托 zlcore
        self.callbacks.recv_crypto_data = recvCryptoDataCallback;
        self.callbacks.encrypt = crypto.encryptCallback;
        self.callbacks.decrypt = crypto.decryptCallback;
        self.callbacks.hp_mask = crypto.hpMaskCallback;

        // Stream callbacks
        self.callbacks.recv_stream_data = recvStreamDataCallback;
        self.callbacks.stream_open = streamOpenCallback;
        self.callbacks.stream_close = streamCloseCallback;

        // Connection ID management
        self.callbacks.rand = randCallback;
        self.callbacks.get_new_connection_id = getNewConnectionIdCallback;
        self.callbacks.remove_connection_id = removeConnectionIdCallback;

        // Key update
        self.callbacks.update_key = updateKeyCallback;

        // Handshake
        self.callbacks.recv_client_initial = recvClientInitialCallback;

        // Version negotiation
        self.callbacks.version_negotiation = versionNegotiationCallback;

        // 握手完成 / 对端 Stateless Reset（此前无回调，事件被静默吞掉）
        self.callbacks.handshake_completed = handshakeCompletedCallback;
        self.callbacks.recv_stateless_reset = recvStatelessResetCallback;

        // Required by ngtcp2 for ownership cleanup / path challenge.
        self.callbacks.delete_crypto_aead_ctx = crypto.deleteCryptoAeadCtxCallback;
        self.callbacks.delete_crypto_cipher_ctx = crypto.deleteCryptoCipherCtxCallback;
        self.callbacks.get_path_challenge_data = getPathChallengeDataCallback;

        return self;
    }

    /// 默认构造器（使用内部 DefaultCryptoProvider，无须外部注入）
    pub fn init(
        allocator: std.mem.Allocator,
        config: @import("../../config.zig").QuicConfig,
    ) !*Ngtcp2Engine {
        const def_prov = try cp.DefaultCryptoProvider.create(allocator);
        errdefer def_prov.destroy();
        const self = try initWithCrypto(allocator, config, def_prov.provider());
        self.owned_crypto_provider = def_prov;
        return self;
    }

    pub fn quicEngine(self: *Ngtcp2Engine) trait.QuicEngine {
        return .{
            .ptr = self,
            .vtable = &.{
                .deinit = deinitTrait,
                .createConnection = createConnection,
                .closeConnection = closeConnectionTrait,
                .onUdpPacket = onUdpPacket,
                .getConnectionStats = getConnectionStats,
            },
        };
    }

    pub fn quicEngineV2(self: *Ngtcp2Engine) trait.QuicEngineV2 {
        return .{
            .ptr = self,
            .vtable = &.{
                .deinit = deinitTrait,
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

    fn v2IngestBatch(ptr: *anyopaque, dgrams: []const trans_p.UdpDatagram, now_ts: u64) anyerror!u32 {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        // 上一批 poll 派发尚未 commit 前禁止再入站：避免 RX 回调 close/drain 掉正被
        // 借用的在途报文所属连接。与 native v2IngestBatch 对称。
        if (self.tx_offered_count != 0) return error.PendingTransmitCommit;
        self.cached_ts = @intCast(now_ts);
        var count: u32 = 0;
        for (dgrams) |dgram| {
            if (dgram.data.len == 0) continue;
            const ctx = self.ingestPacket(dgram.data, dgram.toRemoteAddr()) catch continue;
            const cctx = ctx orelse continue;
            // 与便利入口 ingestPacketAndScheduleTx 等价的 V2 处理：驱动 H3 请求→响应，
            // 再把连接排入 TX/expiry 队列，交给随后的 pollTransmit 产出出站报文。
            _ = self.processConnectionHttp3Streams(cctx) catch continue;
            self.markTxBusy(cctx);
            self.markExpiryPending(cctx);
            count += 1;
        }
        return count;
    }

    fn v2PollTransmit(ptr: *anyopaque, out_dgrams: []trait.TransmitDatagram, now_ts: u64) u32 {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        self.cached_ts = @intCast(now_ts);
        if (out_dgrams.len == 0) return 0;
        // offer-then-consume：本批尚未被 worker commit 前不得重复派发。
        if (self.tx_offered_count != 0) return 0;
        var produced: u32 = 0;
        var i: usize = 0;
        while (i < self.tx_pending_conns.items.len and produced < out_dgrams.len) {
            const ctx = self.tx_pending_conns.items[i];
            const target_slot = &out_dgrams[produced];
            if (self.writePacket(ctx, target_slot.data) catch null) |written| {
                target_slot.len = written;
                target_slot.dst_addr = ctx.remote_addr;
                produced += 1;
            } else {
                // 该连接本轮无可写报文：摘出 TX 队列并复位标志，否则 markTxBusy 的
                // is_tx_pending 去重会把它永久挡在队列外（静默停滞）。
                _ = self.tx_pending_conns.swapRemove(i);
                ctx.is_tx_pending = false;
                continue;
            }
            i += 1;
        }
        self.tx_offered_count = produced;
        return produced;
    }

    fn v2OnTxCommitted(ptr: *anyopaque, committed_count: u32) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        // ngtcp2 的 write_pkt 在 poll 产包时即把报文记入 sent-list，无法像 native 那样
        // 把逐包消费延迟到此处；因此这里只解析 offer 状态、恢复 poll/ingest 循环。
        // committed_count < produced 的短提交尾包已由 C 侧记账，靠 PTO 重传兜底。
        _ = committed_count;
        self.tx_offered_count = 0;
    }

    fn v2NextDeadline(ptr: *anyopaque) ?u64 {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        return self.getEarliestExpiry();
    }

    fn v2OnTimeout(ptr: *anyopaque, now_ts: u64) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        const ts: c.ngtcp2_tstamp = @intCast(now_ts);
        self.cached_ts = ts;
        // schedule 模式：处理超时/keepalive、关闭到期连接，并把有重传/PTO/PING 待发
        // 的连接经 markTxBusy 排入 TX 队列——报文由 worker 随后的 pollTransmit 产出
        // （与 native v2OnTimeout "只入队不即发" 语义一致）。
        _ = self.checkAndHandleAllExpiries(ts, ScheduleTx.schedule);
    }

    fn v2StreamWrite(ptr: *anyopaque, conn_id: trait.ConnectionId, stream_id: i64, data: []const u8, fin: bool) anyerror!usize {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        const ctx = self.connections.get(conn_id) orelse return error.ConnectionNotFound;
        if (ctx.quic_conn) |qc| {
            if (qc.getStream(stream_id)) |stream| {
                // Stream.write 只暂存数据；FIN 由 close() 置 fin_sent，随后 writePacket
                // 据 need_fin 提交（与便利入口 sendStreamData(...,fin) 语义等价）。
                const written = try stream.write(data);
                if (fin) stream.close();
                self.markTxBusy(ctx);
                return written;
            }
        }
        return error.StreamNotFound;
    }

    fn v2BeginDrain(ptr: *anyopaque) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        _ = self.beginDrain();
    }

    pub fn deinit(self: *Ngtcp2Engine) void {
        var iter = self.connections.iterator();
        while (iter.next()) |entry| {
            const ctx = entry.value_ptr.*;
            // 安全清零密钥材料，防止内存残留泄露
            if (ctx.rx_key) |*km| km.secureClear();
            if (ctx.tx_key) |*km| km.secureClear();
            ctx.ch_buf.deinit(self.allocator);
            ctx.client_finished_buf.deinit(self.allocator);
            if (ctx.owned_quic_conn and ctx.quic_conn != null) {
                ctx.quic_conn.?.deinit();
            }
            c.ngtcp2_conn_del(ctx.conn);
            self.ctx_pool.destroy(ctx);
        }
        self.connections.deinit();
        self.ctx_pool.deinit(self.allocator);
        self.reset_registry.deinit();
        self.tx_pending_conns.deinit(self.allocator);
        self.expiry_pending_conns.deinit(self.allocator);
        if (self.owned_crypto_provider) |dp| {
            dp.destroy();
            self.owned_crypto_provider = null;
        }
        self.allocator.destroy(self);
    }

    fn deinitTrait(ptr: *anyopaque) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    pub fn createConnectionCtx(
        self: *Ngtcp2Engine,
        conn_id: trait.ConnectionId,
        client_scid: ?trait.ConnectionId,
        remote_addr: trait.RemoteAddr,
        existing_quic_conn: ?*Connection,
    ) !*ConnectionContext {
        if (self.connections.get(conn_id)) |existing| {
            return existing;
        }

        if (self.connections.count() >= self.config.max_connections) {
            return error.ConnectionTableFull;
        }

        const ctx = try self.ctx_pool.create(self.allocator);
        errdefer self.ctx_pool.destroy(ctx);

        var quic_conn = existing_quic_conn;
        var owned = false;
        if (quic_conn == null) {
            const now_ns = @as(i128, @intCast(self.getTimestamp()));
            quic_conn = try Connection.init(self.allocator, conn_id, conn_id, remote_addr, now_ns);
            owned = true;
        }

        ctx.* = .{
            .conn = undefined,
            .engine = self,
            .cid = conn_id,
            .remote_addr = remote_addr,
            .rx_key = KeyMaterial.init(),
            .tx_key = KeyMaterial.init(),
            .quic_conn = quic_conn,
            .owned_quic_conn = owned,
            .local_sa = undefined,
            .remote_sa = undefined,
        };
        try self.issueStatelessResetToken(ctx, remote_addr);

        // Create ngtcp2 settings and transport parameters
        var settings: c.ngtcp2_settings = undefined;
        var params: c.ngtcp2_transport_params = undefined;
        c.ngtcp2_settings_default_versioned(c.NGTCP2_SETTINGS_VERSION, &settings);
        c.ngtcp2_transport_params_default_versioned(c.NGTCP2_TRANSPORT_PARAMS_VERSION, &params);
        const init_ts = self.getTimestamp();
        ctx.last_ts = init_ts;
        settings.initial_ts = init_ts;
        // QuicConfig → ngtcp2 settings/params 的唯一映射入口（与客户端共用）
        applyConfig(self.config, &settings, &params, ctx.reset_token);

        var dcid: c.ngtcp2_cid = undefined;
        if (client_scid) |cscid| {
            dcid.datalen = cscid.len;
            @memcpy(dcid.data[0..cscid.len], cscid.data[0..cscid.len]);
        } else {
            dcid.datalen = conn_id.len;
            @memcpy(dcid.data[0..conn_id.len], conn_id.data[0..conn_id.len]);
        }

        var scid: c.ngtcp2_cid = undefined;
        const scid_len: u8 = @min(self.config.max_connection_id_length, 20);
        scid.datalen = scid_len;
        try cp.fillRandom(scid.data[0..scid_len]);
        scid.data[0] = self.config.worker_id;
        const server_scid = trait.ConnectionId.init(scid.data[0..scid_len]);
        ctx.server_scid = server_scid;

        var orig_dcid: c.ngtcp2_cid = undefined;
        orig_dcid.datalen = conn_id.len;
        @memcpy(orig_dcid.data[0..conn_id.len], conn_id.data[0..conn_id.len]);

        // RFC 9000 §18.2: 服务端运输参数必须携带 original_destination_connection_id
        // （客户端首个 Initial 的 DCID）与 initial_source_connection_id（本端 SCID）。
        // ngtcp2_conn_server_new 要求 params.initial_scid_present 传入 0（内部会根据 scid 自动填充并置 1）
        params.original_dcid = orig_dcid;
        params.original_dcid_present = 1;
        params.initial_scid = scid;
        params.initial_scid_present = 0;

        var path: c.ngtcp2_path = undefined;
        ctx.initPath(&path);

        var conn: ?*c.ngtcp2_conn = null;
        const rv = c.ngtcp2_conn_server_new(
            &conn,
            &dcid,
            &scid,
            &path,
            c.NGTCP2_PROTO_VER_V1,
            &self.callbacks,
            &settings,
            &params,
            null,
            ctx,
        );

        if (rv != 0) {
            if (owned and quic_conn != null) quic_conn.?.deinit();
            self.ctx_pool.destroy(ctx);
            return error.Ngtcp2InitFailed;
        }

        ctx.conn = conn.?;
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(conn.?);
        c.ngtcp2_conn_set_initial_crypto_ctx(conn.?, &global_initial_crypto_ctx);
        c.ngtcp2_conn_set_crypto_ctx(conn.?, &global_initial_crypto_ctx);
        if (quic_conn) |qc| {
            qc.engine_conn = @ptrCast(ctx.conn);
        }

        try self.connections.put(conn_id, ctx);
        if (!server_scid.eql(conn_id)) {
            try self.connections.put(server_scid, ctx);
            try ctx.secondary_cids.append(self.allocator, server_scid);
        }
        return ctx;
    }

    fn createConnection(ptr: *anyopaque, conn_id: trait.ConnectionId) anyerror!void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        _ = try self.createConnectionCtx(conn_id, null, .{ .ip = 0, .port = 0 }, null);
    }

    pub fn closeConnection(self: *Ngtcp2Engine, conn_id: trait.ConnectionId) void {
        if (self.connections.fetchRemove(conn_id)) |entry| {
            const ctx = entry.value;

            if (ctx.reset_token_registered) {
                const key = AddrKey{ .addr = ctx.remote_addr };
                // 放入墓碑环形缓冲，保留最近 MAX_RESET_TOMBSTONES 个已关闭连接的复位 token。
                // 淘汰最老墓碑以严格控制内存占用，同时确保死连接重传能收到 Stateless Reset 快速收敛。
                if (self.reset_tombstones[self.reset_tombstone_idx]) |old_key| {
                    if (!AddrKey.eql(old_key, key)) {
                        _ = self.reset_registry.remove(old_key);
                    }
                }
                self.reset_tombstones[self.reset_tombstone_idx] = key;
                self.reset_tombstone_idx = (self.reset_tombstone_idx + 1) % MAX_RESET_TOMBSTONES;
                ctx.reset_token_registered = false;
            }

            // 从活跃队列中脱钩并清除标志位，防止悬空指针
            if (ctx.is_tx_pending) {
                ctx.is_tx_pending = false;
                for (self.tx_pending_conns.items, 0..) |c_ptr, idx| {
                    if (c_ptr == ctx) {
                        _ = self.tx_pending_conns.swapRemove(idx);
                        break;
                    }
                }
            }
            if (ctx.is_expiry_pending) {
                ctx.is_expiry_pending = false;
                for (self.expiry_pending_conns.items, 0..) |c_ptr, idx| {
                    if (c_ptr == ctx) {
                        _ = self.expiry_pending_conns.swapRemove(idx);
                        break;
                    }
                }
                if (self.expiry_pending_conns.items.len == 0) {
                    self.earliest_expiry = std.math.maxInt(u64);
                }
            }

            // 安全清零密钥材料，防止内存残留泄露
            if (ctx.rx_key) |*km| km.secureClear();
            if (ctx.tx_key) |*km| km.secureClear();
            ctx.ch_buf.deinit(self.allocator);
            ctx.client_finished_buf.deinit(self.allocator);
            if (ctx.handshake_state) |st| {
                if (self.tls_handshake_provider) |prov| {
                    var flight = tp.ServerFlight{
                        .server_hello = &.{},
                        .handshake_flight = &.{},
                        .state = st,
                    };
                    prov.freeFlight(self.allocator, &flight);
                }
                ctx.handshake_state = null;
            }
            if (ctx.owned_quic_conn and ctx.quic_conn != null) {
                ctx.quic_conn.?.deinit();
            }
            for (ctx.secondary_cids.items) |scid| {
                _ = self.connections.remove(scid);
            }
            ctx.secondary_cids.deinit(self.allocator);
            c.ngtcp2_conn_del(ctx.conn);
            self.ctx_pool.destroy(ctx);
        }
    }

    fn closeConnectionTrait(ptr: *anyopaque, conn_id: trait.ConnectionId) void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        self.closeConnection(conn_id);
    }

    /// 为该连接发放并登记 Stateless Reset token（RFC 9000 §10.3）。
    /// 必须在填充 transport parameters 之前调用：token 要随 TP 宣告给对端。
    fn issueStatelessResetToken(self: *Ngtcp2Engine, ctx: *ConnectionContext, addr: trait.RemoteAddr) !void {
        if (!self.config.enable_stateless_reset) return;
        try cp.fillRandom(&ctx.reset_token);
        self.reset_registry.put(AddrKey{ .addr = addr }, ctx.reset_token) catch |err| {
            self.counters.noteDrop(&self.counters.stateless_reset_rebind_failed, "QUIC_SRES_REGISTER_FAIL");
            return err;
        };
        ctx.reset_token_registered = true;
    }

    /// 按报文头 DCID 查询既有连接上下文，不推进任何协议状态。
    /// 用于区分「CID 完全无法关联」与「已关联连接上的正常丢弃」，
    /// 只有前者才允许回注 Stateless Reset（后者回复位会误杀活连接）。
    pub fn lookupConnection(self: *Ngtcp2Engine, data: []const u8) ?*ConnectionContext {
        var vc: c.ngtcp2_version_cid = undefined;
        if (c.ngtcp2_pkt_decode_version_cid(&vc, data.ptr, data.len, 8) < 0) return null;
        const dcid_len = @min(vc.dcidlen, 20);
        return self.connections.get(trait.ConnectionId.init(vc.dcid[0..dcid_len]));
    }

    /// RFC 9000 §10.3：对无法关联到任何连接的报文，用本端曾发放给该源地址的
    /// token 生成 Stateless Reset 写入 out 并返回长度；返回 null 表示不应答。
    /// 不应答闸门：
    ///   1) 功能关闭；
    ///   2) 报文不足 1200 字节 —— RFC §10.3 明确禁止应答被截断的小包，同时保证
    ///      应答长度(固定 1200) 不大于触发报文，无放大风险；
    ///   3) 源地址未登记（本端从未向其宣告过 token）；
    ///   4) 报文尾部 16 字节等于本端 token —— 这是本端复位报文被中间设备回弹，
    ///      再应答会形成双向复位环路。
    pub fn buildStatelessReset(
        self: *Ngtcp2Engine,
        in: []const u8,
        addr: trait.RemoteAddr,
        out: []u8,
    ) ?usize {
        const tklen = c.NGTCP2_STATELESS_RESET_TOKENLEN;
        if (!self.config.enable_stateless_reset) return null;
        if (in.len < 1200 or out.len < 1200) {
            self.counters.stateless_reset_skipped +|= 1;
            return null;
        }
        // RFC 9000 §10.3: An endpoint MUST NOT send a Stateless Reset in response to a packet
        // that it is able to determine is a Long Header packet or is not a QUIC packet.
        if (in[0] & 0x80 != 0) {
            self.counters.stateless_reset_skipped +|= 1;
            return null;
        }
        const token = self.reset_registry.get(AddrKey{ .addr = addr }) orelse {
            self.counters.stateless_reset_skipped +|= 1;
            return null;
        };
        if (std.mem.eql(u8, in[in.len - tklen ..], &token)) {
            self.counters.stateless_reset_skipped +|= 1;
            return null;
        }

        // 复位报文 = 随机前缀 + token，长度补齐到 1200，避免长度侧信道
        var rand_buf: [1200 - tklen]u8 = undefined;
        cp.fillRandom(&rand_buf) catch |err| {
            self.peer_log.sres_entropy.log(.warn, "[QUIC_SRES_SKIP] entropy unavailable: {any}", .{err});
            self.counters.stateless_reset_skipped +|= 1;
            return null;
        };
        const nwrite = c.ngtcp2_pkt_write_stateless_reset(out.ptr, out.len, &token, &rand_buf, rand_buf.len);
        if (nwrite < 0) {
            self.peer_log.sres_write.log(.warn, "[QUIC_SRES_FAIL] ngtcp2_pkt_write_stateless_reset rv={d}", .{nwrite});
            self.counters.stateless_reset_skipped +|= 1;
            return null;
        }
        self.counters.stateless_reset_sent +|= 1;
        return @intCast(nwrite);
    }

    /// 发送 Stateless Reset。sender 复用 driveConnectionTx 的编译期能力探测：
    /// 支持 sendToAddr 走 v4/v6 通用路径，老 sender 回退 v4 sendTo。
    fn sendStatelessReset(self: *Ngtcp2Engine, in: []const u8, addr: trait.RemoteAddr, sender: anytype) void {
        var buf: [1200]u8 = undefined;
        const n = self.buildStatelessReset(in, addr, &buf) orelse return;
        _ = senderSendTo(sender, addr, buf[0..n]);
    }

    /// RFC 9000 §10.2：销毁连接前尽力写出 CONNECTION_CLOSE，让对端立即收敛。
    /// 缺这一步时，对端只能靠 PTO/idle timeout 猜测本端已消失，表现为客户端
    /// 长时间挂在死连接上（本仓库历史上多次"重连停滞"现象的成因之一）。
    /// best-effort：写不出/发送失败都不阻塞销毁流程，只记日志。
    fn writeConnectionCloseAndSend(self: *Ngtcp2Engine, ctx: *ConnectionContext, sender: anytype) void {
        _ = self;
        if (c.ngtcp2_conn_in_closing_period(ctx.conn) != 0 or
            c.ngtcp2_conn_in_draining_period(ctx.conn) != 0) return;

        var buf: [1200]u8 = undefined;
        var path: c.ngtcp2_path = undefined;
        ctx.initPath(&path);
        var pi: c.ngtcp2_pkt_info = std.mem.zeroes(c.ngtcp2_pkt_info);
        var ccerr: c.ngtcp2_ccerr = undefined;
        c.ngtcp2_ccerr_default(&ccerr);
        const n = c.ngtcp2_conn_write_connection_close_versioned(
            ctx.conn,
            &path,
            c.NGTCP2_PKT_INFO_VERSION,
            &pi,
            &buf,
            buf.len,
            &ccerr,
            ctx.getMonotonicTs(),
        );
        if (n <= 0) {
            std.log.debug("[QUIC_CONN_CLOSE_SKIP] cid={any} rv={d} ({s})", .{ ctx.cid, n, c.ngtcp2_strerror(@intCast(n)) });
            return;
        }
        _ = senderSendTo(sender, ctx.remote_addr, buf[0..@intCast(n)]);
    }

    /// 带发送能力的关闭入口：先发 CONNECTION_CLOSE 再释放资源。
    pub fn closeConnectionWithSender(self: *Ngtcp2Engine, conn_id: trait.ConnectionId, sender: anytype) void {
        if (self.connections.get(conn_id)) |ctx| {
            self.writeConnectionCloseAndSend(ctx, sender);
        }
        self.closeConnection(conn_id);
    }

    pub fn ingestPacket(self: *Ngtcp2Engine, data: []const u8, addr: trait.RemoteAddr) anyerror!?*ConnectionContext {
        // Parse long/short header to extract CID
        var dest_cid: c.ngtcp2_version_cid = undefined;
        const rv = c.ngtcp2_pkt_decode_version_cid(&dest_cid, data.ptr, data.len, 8);
        if (rv < 0) {
            std.log.warn("[INGEST_DEBUG] rv={} len={} first_bytes={x}", .{ rv, data.len, data[0..@min(data.len, 16)] });
            return error.InvalidPacket;
        }

        const dcid_len = @min(dest_cid.dcidlen, 20);
        const conn_id = trait.ConnectionId.init(dest_cid.dcid[0..dcid_len]);

        // RFC 9000 §14.1: 只有 >= 1200 字节且包含 Long Header 的 Initial 报文才允许创建新连接
        // 非 Initial 或小于 1200 字节的残缺 Initial 针对未知 CID 直接静默丢弃，彻底消除内存耗尽攻击
        const is_initial = (data.len >= 1200) and ((data[0] & 0x80) != 0) and ((data[0] & 0x30) == 0x00);

        var client_scid: ?trait.ConnectionId = null;
        if (dest_cid.scidlen > 0) {
            const scid_len = @min(dest_cid.scidlen, 20);
            client_scid = trait.ConnectionId.init(dest_cid.scid[0..scid_len]);
        }

        const ctx = self.connections.get(conn_id) orelse blk: {
            if (!is_initial) {
                return null;
            }
            if (self.connections.count() >= self.config.max_connections) {
                return error.ConnectionTableFull;
            }
            const new_ctx = try self.createConnectionCtx(conn_id, client_scid, addr, null);
            break :blk new_ctx;
        };

        if (!ctx.remote_addr.eql(addr)) {
            // RFC 9000 §9：迁移后登记跟随新路径，否则旧地址上的无法关联报文不再得到应答
            if (ctx.reset_token_registered) {
                _ = self.reset_registry.remove(AddrKey{ .addr = ctx.remote_addr });
                // token 只能随握手时的 TP 宣告，登记失败后迁移路径上没有重登记时机：
                // 本连接对新旧地址都无法应答无法关联报文。标志必须清成"未登记"并计数，
                // 不能让后续迁移对着一个不存在的登记反复 remove（closeConnection 也会白扫）。
                self.reset_registry.put(AddrKey{ .addr = addr }, ctx.reset_token) catch {
                    ctx.reset_token_registered = false;
                    self.counters.noteDrop(&self.counters.stateless_reset_rebind_failed, "QUIC_SRES_REBIND_FAIL");
                };
            }
            ctx.remote_addr = addr;
        }
        if (ctx.quic_conn) |qc| {
            qc.remote_addr = addr;
            qc.touch(@as(i128, @intCast(self.getTimestamp())));
            qc.packets_recv += 1;
            qc.bytes_recv += data.len;
        }

        var path: c.ngtcp2_path = undefined;
        ctx.initPath(&path);

        // Call ngtcp2 to ingest the packet
        const ts: c.ngtcp2_tstamp = ctx.getMonotonicTs();
        const read_rv = c.ngtcp2_conn_read_pkt(ctx.conn, &path, null, data.ptr, data.len, ts);
        if (read_rv < 0) {
            // 分类处理，而非"非白名单一律按协议违例关连接"：
            //   · 正常噪声（连接已进入 CLOSING/DRAINING，或包重复/解不开）→ 静默丢弃
            //   · 明确要求丢弃连接 → 本地清理，但不算协议违例
            //   · 其余按 ngtcp2_err_is_fatal 判定：非致命错误只丢这个报文，
            //     致命错误才销毁连接。错误码与 ngtcp2_strerror 文本一律落日志，
            //     否则线上只剩一个笼统的 ProtocolViolation，无法定位。
            switch (read_rv) {
                c.NGTCP2_ERR_DRAINING, c.NGTCP2_ERR_CLOSING, c.NGTCP2_ERR_DISCARD_PKT => return null,
                c.NGTCP2_ERR_DROP_CONN => {
                    self.closeConnection(conn_id);
                    return null;
                },
                else => {},
            }
            if (read_rv == c.NGTCP2_ERR_RECV_VERSION_NEGOTIATION) {
                // 服务端不该收到 VN 报文；只对端行为异常，丢弃即可，不因此销毁连接
                std.log.debug("[QUIC_VN_PKT] 收到 Version Negotiation 报文，丢弃 cid={any}", .{conn_id});
                return null;
            }
            if (c.ngtcp2_err_is_fatal(read_rv) == 0) {
                std.log.debug("[QUIC_PKT_REJECTED] rv={d}({s}) cid={any} len={d}", .{
                    read_rv, std.mem.span(c.ngtcp2_strerror(read_rv)), conn_id, data.len,
                });
                return null;
            }
            self.peer_log.conn_fatal.log(.warn, "[QUIC_CONN_FATAL] rv={d}({s}) cid={any} len={d} → 销毁连接", .{
                read_rv, std.mem.span(c.ngtcp2_strerror(read_rv)), conn_id, data.len,
            });
            self.closeConnection(conn_id);
            return error.ProtocolViolation;
        }

        return ctx;
    }

    fn onUdpPacket(ptr: *anyopaque, data: []const u8, addr: trait.RemoteAddr) anyerror!void {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        _ = try self.ingestPacket(data, addr);
    }

    /// O(1) 报文就地吸收与响应写出：只驱动命中此报文的具体连接，杜绝全表 O(N) 遍历
    pub fn onPacketIngest(self: *Ngtcp2Engine, data: []const u8, addr: trait.RemoteAddr, sender: anytype) !void {
        const ctx = (try self.ingestPacket(data, addr)) orelse {
            if (self.lookupConnection(data) == null) self.sendStatelessReset(data, addr, sender);
            return;
        };
        _ = try self.processConnectionHttp3Streams(ctx);
        _ = try self.driveConnectionTx(ctx, sender);
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        // 标记连接需要超时检查
        self.markExpiryPending(ctx);
    }

    /// 批量 Ingest 入口：解析报文并驱动流状态机，将命中连接排入活跃 TX 队列，但不立即逐包发送。
    /// 由外层循环在批次（如 64 包）处理完成后统一由 driveAllTx 集中刷出，显著提高 sendmmsg 聚合比。
    pub fn ingestPacketAndScheduleTx(self: *Ngtcp2Engine, data: []const u8, addr: trait.RemoteAddr, sender: anytype) !void {
        const ctx = (try self.ingestPacket(data, addr)) orelse {
            if (self.lookupConnection(data) == null) self.sendStatelessReset(data, addr, sender);
            return;
        };
        _ = try self.processConnectionHttp3Streams(ctx);
        self.markTxBusy(ctx);
        self.markExpiryPending(ctx);
    }

    /// 为指定连接写出一个完整的待发送 UDP 数据包
    pub fn writePacket(self: *Ngtcp2Engine, ctx: *ConnectionContext, out_buf: []u8) !?usize {
        _ = self;
        if (out_buf.len < 1200) return error.BufferTooSmall;
        if (c.ngtcp2_conn_in_closing_period(ctx.conn) != 0 or c.ngtcp2_conn_in_draining_period(ctx.conn) != 0) {
            return null;
        }

        const ts: c.ngtcp2_tstamp = ctx.getMonotonicTs();
        var path: c.ngtcp2_path = undefined;
        ctx.initPath(&path);

        // 1. 如果有关联的 quic_conn，通过活跃 TX 流队列轮转调度待发流数据
        //
        // 一包多流：每条流都以 NGTCP2_WRITE_STREAM_FLAG_MORE 提交，ngtcp2 会把帧
        // 暂存进当前待封装报文并返回 NGTCP2_ERR_WRITE_MORE；直到缓冲区装满（返回
        // 正数报文）或本端不再有流可加，才由下面第 2 步的 write_pkt 统一封装发出。
        // 旧实现是"取到第一条有数据的流就立刻产包返回"，N 条并发流 ⇒ N 个数据报，
        // 每包只有 1 个 STREAM 帧：包数、AEAD 开销与 completion 压力被成倍放大。
        if (ctx.quic_conn) |qc| {
            var stream_attempts = qc.tx_pending_streams.items.len;
            while (stream_attempts > 0) : (stream_attempts -= 1) {
                const stream_id = qc.getNextTxStream() orelse break;
                const stream = qc.getStream(stream_id) orelse continue;
                const pending = stream.getPendingTxData();
                const need_fin = stream.fin_sent and !stream.fin_submitted;
                if (pending.len > 0 or need_fin) {
                    var flags: u32 = c.NGTCP2_WRITE_STREAM_FLAG_MORE;
                    if (need_fin) {
                        flags |= c.NGTCP2_WRITE_STREAM_FLAG_FIN;
                    }

                    var vec: c.ngtcp2_vec = .{
                        .base = @constCast(pending.ptr),
                        .len = pending.len,
                    };
                    var pdatalen: c.ngtcp2_ssize = 0;
                    const nwrite = c.ngtcp2_conn_writev_stream_versioned(
                        ctx.conn,
                        &path,
                        c.NGTCP2_PKT_INFO_VERSION,
                        null,
                        out_buf.ptr,
                        out_buf.len,
                        &pdatalen,
                        flags,
                        stream.id,
                        if (pending.len > 0) &vec else null,
                        if (pending.len > 0) 1 else 0,
                        ts,
                    );

                    if (nwrite == c.NGTCP2_ERR_WRITE_MORE) {
                        // 帧已暂存进当前报文，继续尝试下一条流（同包内累积）
                        if (pdatalen > 0) {
                            stream.consumePendingTx(@intCast(pdatalen));
                        }
                        if (need_fin and (pdatalen == @as(c.ngtcp2_ssize, @intCast(pending.len)) or pending.len == 0)) {
                            stream.fin_submitted = true;
                        }
                        continue;
                    }
                    if (nwrite > 0) {
                        // 报文已满，ngtcp2 直接吐出这一包；本包的字节数在此结算
                        if (pdatalen > 0) {
                            stream.consumePendingTx(@intCast(pdatalen));
                        }
                        if (need_fin and pdatalen >= 0 and (pdatalen == @as(c.ngtcp2_ssize, @intCast(pending.len)) or pending.len == 0)) {
                            stream.fin_submitted = true;
                        }
                        qc.packets_sent += 1;
                        qc.bytes_sent += @intCast(nwrite);
                        return @intCast(nwrite);
                    }
                    if (nwrite == c.NGTCP2_ERR_STREAM_SHUT_WR or nwrite == c.NGTCP2_ERR_STREAM_NOT_FOUND) {
                        // 流在底层 ngtcp2 已处于不可写状态，清理并移出待发队列
                        stream.fin_submitted = true;
                        qc.removeStreamFromTxPending(stream.id);
                    } else if (nwrite == 0) {
                        // 拥塞控制、抗放大限制或发送窗口耗尽，本轮无法写出更多流数据，终止流扫描
                        break;
                    }
                }
            }
        }

        // 2. 发送握手、ACK 或控制报文（ngtcp2_conn_write_pkt_versioned）
        const nwrite = c.ngtcp2_conn_write_pkt_versioned(
            ctx.conn,
            &path,
            c.NGTCP2_PKT_INFO_VERSION,
            null,
            out_buf.ptr,
            out_buf.len,
            ts,
        );

        if (nwrite > 0) {
            if (ctx.quic_conn) |qc| {
                qc.packets_sent += 1;
                qc.bytes_sent += @intCast(nwrite);
            }
            return @intCast(nwrite);
        } else {
            return null;
        }
    }

    /// 获取连接的下一次超时纳秒时间戳
    pub fn getExpiry(self: *Ngtcp2Engine, ctx: *ConnectionContext) ?c.ngtcp2_tstamp {
        _ = self;
        const expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        if (expiry == std.math.maxInt(u64)) {
            return null;
        }
        return expiry;
    }

    /// 处理连接的超时事件
    pub fn handleExpiry(self: *Ngtcp2Engine, ctx: *ConnectionContext, now_ts: ?c.ngtcp2_tstamp) !bool {
        _ = self;
        const ts = if (now_ts) |nt| @max(nt, ctx.last_ts) else ctx.getMonotonicTs();
        ctx.last_ts = ts;
        const expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        if (expiry != std.math.maxInt(u64) and ts >= expiry) {
            const rv = c.ngtcp2_conn_handle_expiry(ctx.conn, ts);
            if (rv < 0) {
                if (rv == c.NGTCP2_ERR_IDLE_CLOSE) {
                    if (ctx.quic_conn) |qc| qc.state = .closed;
                    return error.IdleTimeout;
                }
                if (rv == c.NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
                    if (ctx.quic_conn) |qc| qc.state = .closed;
                    return error.HandshakeTimeout;
                }
                std.log.debug("[HANDLE_EXPIRY_ERR] cid={any} rv={} ({s}) ts={} expiry={}", .{ ctx.cid, rv, c.ngtcp2_strerror(rv), ts, expiry });
                return error.ExpiryHandlingFailed;
            }
            return true;
        }
        return false;
    }

    /// 扫描待超时检查的连接并处理超时，对发生超时/PTO的连接即时驱动 TX
    /// 仅扫描 expiry_pending_conns 活跃队列，避免全量遍历 connections HashMap
    pub fn checkAndHandleAllExpiries(self: *Ngtcp2Engine, now_ts: ?c.ngtcp2_tstamp, sender: anytype) usize {
        const ts = now_ts orelse self.getTimestamp();
        // sender 三态：真实 transport（即时发送）/ ScheduleTx（V2：只排 TX 队列，交 poll）/
        // null（纯定时器维护：不发不排）。用 comptime 常量分流，避免把 ScheduleTx 误当 sender。
        const SenderT = @TypeOf(sender);
        const is_sender = SenderT != @TypeOf(null) and SenderT != ScheduleTx;
        const is_schedule = SenderT == ScheduleTx;
        var expired_count: usize = 0;
        if (self.expiry_pending_conns.items.len == 0) {
            self.earliest_expiry = std.math.maxInt(u64);
            return 0;
        }

        var next_earliest: u64 = std.math.maxInt(u64);

        // 定长栈批次，而不是堆上的 ArrayList：此前 `to_remove.append(...) catch {}`
        // 一旦分配失败，这条连接会被摘出待检查队列却永不关闭 —— ngtcp2 conn、CID
        // 路由、fd 引用全部泄漏，而且没有任何计数能看出来。栈批次不会失败；装不下的
        // 连接留在 expiry 队列里下一轮再来（下面用 expiry_close_deferred 记账）。
        const CLOSE_BATCH = 256;
        var close_batch: [CLOSE_BATCH]trait.ConnectionId = undefined;
        var batch_len: usize = 0;

        var i: usize = 0;
        var write_idx: usize = 0;
        while (i < self.expiry_pending_conns.items.len) : (i += 1) {
            const ctx = self.expiry_pending_conns.items[i];
            var is_closed = false;
            if (ctx.quic_conn) |qc| {
                if (qc.state == .closed) is_closed = true;
            }

            if (is_closed) {
                if (batch_len < CLOSE_BATCH) {
                    ctx.is_expiry_pending = false;
                    close_batch[batch_len] = ctx.cid;
                    batch_len += 1;
                    expired_count += 1;
                } else {
                    self.expiry_pending_conns.items[write_idx] = ctx;
                    write_idx += 1;
                    self.counters.expiry_close_deferred +|= 1;
                }
                continue;
            }

            // 快速路径：若缓存的超时时间远在未来（ts < ctx.cached_expiry），直接跳过昂贵的 C FFI 判定与超时处理
            if (ctx.cached_expiry != 0 and ctx.cached_expiry != std.math.maxInt(u64) and ts < ctx.cached_expiry) {
                self.expiry_pending_conns.items[write_idx] = ctx;
                write_idx += 1;
                next_earliest = @min(next_earliest, ctx.cached_expiry);
                continue;
            }

            const had_expiry = self.handleExpiry(ctx, ts) catch |err| switch (err) {
                error.IdleTimeout, error.HandshakeTimeout, error.ExpiryHandlingFailed => {
                    if (batch_len < CLOSE_BATCH) {
                        ctx.is_expiry_pending = false;
                        close_batch[batch_len] = ctx.cid;
                        batch_len += 1;
                        expired_count += 1;
                    } else {
                        self.expiry_pending_conns.items[write_idx] = ctx;
                        write_idx += 1;
                        self.counters.expiry_close_deferred +|= 1;
                    }
                    continue;
                },
            };

            if (had_expiry) {
                if (is_sender) {
                    _ = self.driveConnectionTx(ctx, sender) catch {
                        swallowed.note(.tx_drive);
                    };
                } else if (is_schedule) {
                    self.markTxBusy(ctx);
                }
            }

            // P2-3: Keepalive — 使用 ngtcp2_conn_set_keep_alive_timeout API
            // ngtcp2 会在超时后自动生成 PING 帧，通过 driveConnectionTx 发送
            if (self.config.keep_alive_interval_ms) |ka_ms| {
                if (ctx.quic_conn) |qc| {
                    if (qc.state == .established) {
                        const ka_ns: i128 = @as(i128, ka_ms) * std.time.ns_per_ms;
                        const idle_ns = ts - @as(i128, @intCast(ctx.last_keepalive_ts));
                        if (idle_ns >= ka_ns) {
                            // 设置 keep-alive 超时，ngtcp2 下次 driveConnectionTx 时自动发 PING
                            c.ngtcp2_conn_set_keep_alive_timeout(ctx.conn, @intCast(ka_ms * std.time.ns_per_ms));
                            ctx.last_keepalive_ts = @intCast(ts);
                            if (is_sender) {
                                _ = self.driveConnectionTx(ctx, sender) catch {
                                    swallowed.note(.tx_drive);
                                };
                            } else if (is_schedule) {
                                // keepalive PING 由 ngtcp2 下次 write_pkt 生成，排入 TX 队列交 poll
                                self.markTxBusy(ctx);
                            }
                        }
                    }
                }
            }

            const next_expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
            ctx.cached_expiry = next_expiry;
            if (next_expiry != std.math.maxInt(u64)) {
                // 仍有待处理的超时定时器（如 PTO/ACK/Idle），保留在队列中继续监测
                self.expiry_pending_conns.items[write_idx] = ctx;
                write_idx += 1;
                if (next_expiry != 0) {
                    next_earliest = @min(next_earliest, next_expiry);
                }
            } else {
                ctx.is_expiry_pending = false;
            }
        }
        self.expiry_pending_conns.items.len = write_idx;
        self.earliest_expiry = next_earliest;

        // 关闭动作统一放在压缩之后：closeConnection 会对 expiry_pending_conns 做
        // swapRemove，边压缩边关会打乱游标并漏掉后面的连接。
        for (close_batch[0..batch_len]) |cid| {
            // RFC 9000 §10.2：有发送能力时先补一个 CONNECTION_CLOSE，再销毁连接。
            // schedule 模式无 transport：直接本地销毁（到期连接对端已失联，无需补发），
            // 与旧的 null 分支等价。
            if (is_sender) {
                self.closeConnectionWithSender(cid, sender);
            } else {
                self.closeConnection(cid);
            }
        }

        return expired_count;
    }

    /// 单轮 TX 驱动结果。必须区分两件不同的事：
    ///   - sent == 0 且 blocked == false：这条连接确实没东西可发 → 允许移出 TX 队列；
    ///   - blocked == true：socket 暂时写不进去（EAGAIN），数据还压在待发缓冲里 →
    ///     连接必须留在队列里等下一轮。
    /// 此前两者都只表现为"返回 0"，被 WouldBlock 卡住的连接会被 driveAllTx 出队；
    /// 若之后不再有新事件触发它，连接就永久停滞 —— 没有错误码、没有日志，只是响应
    /// 再也不发（与 P0-1 同一类"静默丢数据"故障）。
    pub const TxDrive = struct {
        sent: usize = 0,
        blocked: bool = false,
        /// 撞到 max_tx_burst 上限而提前收手，可能仍有数据待发
        truncated: bool = false,
    };

    /// TX 队列保留判据：发过数据、或被 socket 阻塞/被 burst 上限截断的都留下；
    /// 只有"这条连接真的没东西可发"才允许出队。
    fn keepInTxQueue(drive: TxDrive) bool {
        return drive.sent > 0 or drive.blocked or drive.truncated;
    }

    /// 驱动单个连接的 TX 发送队列
    pub fn driveConnectionTx(self: *Ngtcp2Engine, ctx: *ConnectionContext, sender: anytype) !TxDrive {
        // 清理已关闭且待发数据已清空的流（从 closed_stream_ids 队列消费，O(closed) 而非 O(all)）
        if (ctx.quic_conn) |qc| {
            qc.drainClosedStreams();
        }

        var drive = TxDrive{};
        const burst_limit = self.config.max_tx_burst;
        const pkt_pool = &self.tx_pkt_pool;
        var batch_bufs: [TX_PKT_BATCH][]const u8 = undefined;
        var leased_bufs: [TX_PKT_BATCH]?[]u8 = [_]?[]u8{null} ** TX_PKT_BATCH;
        const batch_cap = @min(TX_PKT_BATCH, burst_limit);
        var batch_len: usize = 0;

        const SenderT = @TypeOf(sender);
        const SenderStruct = if (@typeInfo(SenderT) == .pointer) @typeInfo(SenderT).pointer.child else SenderT;
        const has_zc = comptime @hasDecl(SenderStruct, "acquireTxBuffer");

        while (batch_len < batch_cap) {
            const leased: ?[]u8 = if (has_zc) sender.acquireTxBuffer() else null;
            const target_slice: []u8 = leased orelse &pkt_pool[batch_len];
            const maybe_written = self.writePacket(ctx, target_slice) catch |err| {
                if (has_zc) {
                    if (leased) |l| sender.releaseTxBuffer(l);
                    for (leased_bufs[0..batch_len]) |maybe_l| {
                        if (maybe_l) |l| sender.releaseTxBuffer(l);
                    }
                }
                return err;
            };
            const written = maybe_written orelse {
                if (leased) |l| {
                    if (has_zc) sender.releaseTxBuffer(l);
                }
                break;
            };
            batch_bufs[batch_len] = target_slice[0..written];
            leased_bufs[batch_len] = leased;
            batch_len += 1;
            if (batch_len < batch_cap) continue;

            const flushed = flushTxPackets(sender, ctx.remote_addr, batch_bufs[0..batch_len]) catch |err| {
                if (has_zc) {
                    for (leased_bufs[0..batch_len]) |maybe_l| {
                        if (maybe_l) |l| sender.releaseTxBuffer(l);
                    }
                }
                self.peer_log.drive_tx_err.log(.err, "[QUIC_DRIVE_TX_ERR] sender.flush ip=0x{x} port={} family={any} queued={} failed: {any}", .{ ctx.remote_addr.ip, ctx.remote_addr.port, ctx.remote_addr.family, batch_len, err });
                return err;
            };
            if (has_zc and flushed < batch_len) {
                for (leased_bufs[flushed..batch_len]) |maybe_l| {
                    if (maybe_l) |l| sender.releaseTxBuffer(l);
                }
            }
            drive.sent += flushed;
            batch_len = 0;
            if (flushed < batch_cap) {
                drive.blocked = true;
                break;
            }
            if (drive.sent >= burst_limit) {
                drive.truncated = true;
                break;
            }
        }

        // 收尾：不足一批的余量。
        if (batch_len > 0) {
            const flushed = flushTxPackets(sender, ctx.remote_addr, batch_bufs[0..batch_len]) catch |err| {
                if (has_zc) {
                    for (leased_bufs[0..batch_len]) |maybe_l| {
                        if (maybe_l) |l| sender.releaseTxBuffer(l);
                    }
                }
                self.peer_log.drive_tx_err.log(.err, "[QUIC_DRIVE_TX_ERR] sender.flush_tail ip=0x{x} port={} family={any} queued={}", .{ ctx.remote_addr.ip, ctx.remote_addr.port, ctx.remote_addr.family, batch_len });
                return err;
            };
            if (has_zc and flushed < batch_len) {
                for (leased_bufs[flushed..batch_len]) |maybe_l| {
                    if (maybe_l) |l| sender.releaseTxBuffer(l);
                }
            }
            drive.sent += flushed;
            if (flushed < batch_len) drive.blocked = true;
        }

        if (drive.sent > 0) {
            c.ngtcp2_conn_update_pkt_tx_time(ctx.conn, ctx.getMonotonicTs());
            if (comptime @hasDecl(SenderStruct, "flushTx")) {
                sender.flushTx();
            }
        }
        // 没发完就把它交给 driveAllTx 下一轮接手。onPacketIngest / expiry 这些非队列
        // 调用点没人负责入队，缺这一步数据就会停在待发缓冲里等一个永远不会来的事件。
        if (drive.blocked or drive.truncated) {
            if (drive.blocked) self.counters.tx_send_blocked +|= 1;
            self.markTxBusy(ctx);
        }
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        return drive;
    }

    /// 驱动引擎中所有连接的 TX 发送队列
    pub fn driveAllTx(self: *Ngtcp2Engine, sender: anytype) !usize {
        var total: usize = 0;
        // 仅扫描活跃 TX 队列，避免全量连接扫描
        if (self.tx_pending_conns.items.len == 0) return 0;
        _ = self.updateTimestamp();

        var i: usize = 0;
        var write_idx: usize = 0;
        while (i < self.tx_pending_conns.items.len) : (i += 1) {
            const ctx = self.tx_pending_conns.items[i];
            // 逐连接隔离：此前这里用 try，一条连接的 send 报错就中断整轮，队列里排在
            // 它后面的连接这一拍全部不发（跨连接队头阻塞），而且 is_tx_pending 标志与
            // 队列内容会错身（后续轮次可能重复入队同一连接）。
            const drive = self.driveConnectionTx(ctx, sender) catch {
                // 错误值本身不进日志：具体 errno 语义已由 transport 层细分，
                // 这里只负责隔离与记账，日志由 noteDrop 限流（对端可触发的路径不刷屏）。
                self.counters.noteDrop(&self.counters.tx_send_failed, "QUIC_TX_SEND_FAIL");
                self.tx_pending_conns.items[write_idx] = ctx; // 留在队列里重试
                write_idx += 1;
                continue;
            };
            total += drive.sent;
            if (keepInTxQueue(drive)) {
                // 仍有待发送数据（或 socket 暂时不可写），保留在队列中
                self.tx_pending_conns.items[write_idx] = ctx;
                write_idx += 1;
            } else {
                ctx.is_tx_pending = false;
            }
        }
        self.tx_pending_conns.items.len = write_idx;
        if (total > 0) {
            const SenderT = @TypeOf(sender);
            const SenderStruct = if (@typeInfo(SenderT) == .pointer) @typeInfo(SenderT).pointer.child else SenderT;
            if (comptime @hasDecl(SenderStruct, "flushTx")) {
                sender.flushTx();
            }
        }
        return total;
    }

    /// 标记连接有待发送数据，加入活跃 TX 队列（O(1) 标志位去重）
    pub fn markTxBusy(self: *Ngtcp2Engine, ctx: *ConnectionContext) void {
        if (ctx.is_tx_pending) return;
        // 入队失败即本轮不会被驱动发送；不能静默 return——连接会停在"有数据但不再发"
        // 的静默停滞态，必须有计数与限流日志（见 EngineCounters.noteDrop）。
        self.tx_pending_conns.append(self.allocator, ctx) catch {
            self.counters.noteDrop(&self.counters.tx_mark_dropped, "QUIC_TX_MARK_DROP");
            return;
        };
        ctx.is_tx_pending = true;
    }

    /// 标记连接需要超时检查，加入待超时队列（O(1) 标志位去重）
    pub fn markExpiryPending(self: *Ngtcp2Engine, ctx: *ConnectionContext) void {
        ctx.cached_expiry = c.ngtcp2_conn_get_expiry(ctx.conn);
        if (ctx.cached_expiry != 0 and ctx.cached_expiry != std.math.maxInt(u64)) {
            self.earliest_expiry = @min(self.earliest_expiry, ctx.cached_expiry);
        }
        if (ctx.is_expiry_pending) return;
        self.expiry_pending_conns.append(self.allocator, ctx) catch {
            self.counters.noteDrop(&self.counters.expiry_mark_dropped, "QUIC_EXPIRY_MARK_DROP");
            return;
        };
        ctx.is_expiry_pending = true;
    }

    /// 获取待超时队列中所有活跃连接的最早到期时间戳（纳秒）
    /// O(1) 维护的最早到期时间，消除每轮事件循环遍历所有连接的线性开销
    pub fn getEarliestExpiry(self: *const Ngtcp2Engine) ?u64 {
        if (self.expiry_pending_conns.items.len == 0 or self.earliest_expiry == std.math.maxInt(u64)) return null;
        return self.earliest_expiry;
    }

    /// 发起本端 QPACK 编码器流（type 0x02）与解码器流（type 0x03），各只写类型字节。
    /// 任一条失败则整体下轮重试，但已成功的不会重复打开（分开记录标记）。
    fn ensureQpackSenderStreams(self: *Ngtcp2Engine, ctx: *ConnectionContext) void {
        _ = self;
        const qc = ctx.quic_conn orelse return;
        if (qc.state != .established and qc.state != .handshaking) return;
        if (!ctx.qpack_encoder_stream_opened) {
            if (!openUniStreamWithType(qc, ctx, http3_server.QPACK_ENCODER_STREAM_INIT[0])) return;
            ctx.qpack_encoder_stream_opened = true;
        }
        if (!ctx.qpack_decoder_stream_opened) {
            if (!openUniStreamWithType(qc, ctx, http3_server.QPACK_DECODER_STREAM_INIT[0])) return;
            ctx.qpack_decoder_stream_opened = true;
        }
    }

    /// 给某个请求流一个确定的终态（400 畸形请求 / 503 停机拒答）：优先把响应写进流；
    /// 连响应都编不出来时至少提交 FIN，让客户端立刻报错。此前的 `log + continue` 会让
    /// 对端干等到空闲超时，把一次请求失败升级成"连接级停滞"。
    /// 请求 → 响应的路由决策。
    ///
    /// 注册了 dispatcher 就把请求交给业务方；未注册时不再由引擎编造业务内容 ——
    /// 旧实现在这里内置 "/"→"Hello Final"、"/api/status"→"UP-AND-OK"，把协议库当成应用：
    /// 接线缺失的部署会返回一个"看起来正常"的 200，故障被掩盖成特性。
    /// 现在一律 501 Not Implemented（RFC 9114 §5.4）并计数，让"请求到了但没人处理"可见。
    const H3RouteDecision = struct {
        status: u16,
        body: []const u8,
        headers: []const http3_server.Header,
        /// 业务方 dispatch 抛出的错误（已按 500 兜底）。日志留给调用点打：
        /// 那里有 stream/连接上下文，且决策函数保持无副作用、可被确定性用例覆盖。
        dispatch_err: ?anyerror = null,
    };

    fn decideH3Response(
        self: *Ngtcp2Engine,
        req: *const http3_server.Request,
        alloc: std.mem.Allocator,
    ) H3RouteDecision {
        if (self.http3_dispatcher) |disp| {
            var resp = http3_server.Response{};
            disp.dispatch_fn(disp.ctx, req, &resp, alloc) catch |err| {
                return .{ .status = 500, .body = "Internal Server Error", .headers = &.{}, .dispatch_err = err };
            };
            return .{ .status = resp.status, .body = resp.body, .headers = resp.headers };
        }
        self.counters.h3_no_dispatcher +|= 1;
        return .{ .status = 501, .body = "Not Implemented", .headers = &.{} };
    }

    fn respondTerminal(self: *Ngtcp2Engine, ctx: *ConnectionContext, qc: *Connection, stream: *Stream, status: u16, body: []const u8) void {
        var buf: [512]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&buf);
        var out = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
        const headers = [_]http3_server.Header{.{ .name = "content-type", .value = "text/plain" }};
        if (http3_server.encodeResponse(.{
            .status = status,
            .headers = &headers,
            .body = body,
        }, &out, fba.allocator())) {
            _ = stream.write(out.items) catch {
                self.counters.h3_response_unavailable +|= 1;
            };
        } else |_| {
            self.counters.h3_response_unavailable +|= 1;
        }
        stream.close();
        stream.response_sent = true;
        self.markTxBusy(ctx);
        qc.markStreamTxPending(stream.id);
    }

    /// 处理单个 QUIC 连接中的活跃 HTTP/3 流
    pub fn processConnectionHttp3Streams(self: *Ngtcp2Engine, ctx: *ConnectionContext) !usize {
        var handled_count: usize = 0;
        if (ctx.quic_conn) |qc| {
            // 1. 控制流握手：建立 Uni 流作为 Control Stream，首帧写入 SETTINGS
            if (!qc.control_stream_opened and (qc.state == .established or qc.state == .handshaking)) {
                var stream_id: i64 = 0;
                if (c.ngtcp2_conn_open_uni_stream(ctx.conn, &stream_id, null) == 0) {
                    if (qc.initHttp3ControlStream(stream_id)) |ctrl_stream| {
                        var ctrl_bytes = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                        defer ctrl_bytes.deinit(self.allocator);
                        if (http3_server.encodeControlStreamInit(&ctrl_bytes, self.allocator)) {
                            _ = ctrl_stream.write(ctrl_bytes.items) catch |err| {
                                std.log.debug("[H3_CTRL_STREAM] write failed: {any}", .{err});
                            };
                            qc.markStreamTxPending(stream_id);
                        } else |err| {
                            std.log.debug("[H3_CTRL_STREAM] encodeControlStreamInit failed: {any}", .{err});
                        }
                    } else |err| {
                        std.log.debug("[H3_CTRL_STREAM] initHttp3ControlStream failed: {any}", .{err});
                    }
                }
            }

            // 1b. RFC 9204 §4.2/§4.3：本端补齐 QPACK 编码器流与解码器流。
            // capacity=0 宣告下两条流只携带类型字节、不发任何指令，但严格对端会校验其存在。
            self.ensureQpackSenderStreams(ctx);

            // L-4: 仅扫描 h3_pending_streams 活跃队列，避免全量遍历 streams HashMap
            const pending_stream_ids = qc.drainH3PendingStreams();
            defer qc.finishH3PendingDrain();
            for (pending_stream_ids) |sid| {
                const stream = qc.getStream(sid) orelse continue;
                // RFC 9000 §2.1 & RFC 9114 §4.1:
                // HTTP/3 请求流必须是客户端发起的双向流 (stream.id & 0x03 == 0)
                // 单向流 (stream.id & 0x02 != 0) 为 Control/QPACK 流，不作为请求解析
                if ((stream.id & 0x03) != 0) {
                    continue;
                }
                if (qc.control_stream_id != null and stream.id == qc.control_stream_id.?) {
                    continue;
                }
                // 优雅停机已发起：落在 GOAWAY 标识符及以上的请求不再受理（RFC 9114 §5.2）。
                // 规范首选 RESET_STREAM(H3_REQUEST_REJECTED)，本仓库尚无流复位能力，
                // 这里用 503 给对端确定终态 —— 客户端据此重试到别的连接，而不是干等。
                if (ctx.goaway_sent and stream.id >= ctx.drain_floor_id) {
                    self.counters.h3_rejected_draining +|= 1;
                    self.respondTerminal(ctx, qc, stream, 503, "Service Unavailable");
                    continue;
                }

                const rx_data = stream.getRxData();
                if (!stream.response_sent and rx_data.len > 0) {
                    // FBA 快路径：小请求（<=4096B）复用 engine 级 scratch 缓冲，零栈分配、零堆分配
                    var fba_parse = std.heap.FixedBufferAllocator.init(&self.h3_parse_scratch);
                    const parse_alloc = fba_parse.allocator();

                    var req: http3_server.Request = undefined;
                    var req_alloc: std.mem.Allocator = undefined;

                    if (http3_server.parseRequest(rx_data, parse_alloc)) |parsed| {
                        req = parsed;
                        req_alloc = parse_alloc;
                    } else |err| {
                        if (err != error.OutOfMemory) {
                            if (parseErrorIsIncomplete(err, stream.fin_received)) {
                                continue; // 等后续数据重新标记本流，不谎报 400
                            }
                            self.counters.h3_malformed_request +|= 1;
                            std.log.debug("[PROCESS_H3_PARSE_ERR] stream_id={} err={}", .{ stream.id, err });
                            self.respondTerminal(ctx, qc, stream, 400, "Bad Request");
                            continue;
                        }
                        // FBA 溢出，回退到引擎 allocator 处理大请求
                        req = http3_server.parseRequest(rx_data, self.allocator) catch |err2| {
                            if (parseErrorIsIncomplete(err2, stream.fin_received)) {
                                continue;
                            }
                            self.counters.h3_malformed_request +|= 1;
                            std.log.debug("[PROCESS_H3_PARSE_ERR_FALLBACK] stream_id={} err={}", .{ stream.id, err2 });
                            self.respondTerminal(ctx, qc, stream, 400, "Bad Request");
                            continue;
                        };
                        req_alloc = self.allocator;
                    }
                    defer req.deinit(req_alloc);

                    // WAF L3/L4：连接级回填对端 IPv4（parseRequest 不感知，仅引擎持有
                    // ctx.remote_addr）。主机序 ip 转网络序以对齐 zlwebserver firewall 黑名单，
                    // 供应用层 dispatch 做身份裁决；IPv6/ip==0 保持 peer_known=false → 放行。
                    if (ctx.remote_addr.family == .ipv4 and ctx.remote_addr.ip != 0) {
                        req.peer_ip4 = ctx.remote_addr.ipv4NetOrder();
                        req.peer_known = true;
                    }

                    const decision = self.decideH3Response(&req, req_alloc);
                    if (decision.dispatch_err) |err| {
                        self.peer_log.h3_dispatch_err.log(.err, "[PROCESS_H3_DISPATCH_ERR] stream_id={} err={}", .{ stream.id, err });
                    }
                    var resp_status: u16 = decision.status;
                    var resp_body: []const u8 = decision.body;
                    const custom_headers: []const http3_server.Header = decision.headers;

                    var resp_headers_buf: [4]http3_server.Header = undefined;
                    var resp_headers_slice: []const http3_server.Header = custom_headers;
                    if (resp_headers_slice.len == 0) {
                        // alt-svc 端口取自 h3_tpl（引擎唯一真值来源），不再逐请求 bufPrint，
                        // 也不再存在"格式化失败就回落到 :8443"的错误端口路径。
                        resp_headers_buf[0] = .{ .name = "content-type", .value = "text/plain" };
                        resp_headers_buf[1] = .{ .name = "alt-svc", .value = self.h3_tpl.altSvc() };
                        resp_headers_slice = resp_headers_buf[0..2];
                    }

                    // 对端 SETTINGS 宣告的头部额度（RFC 9114 §4.2.2）：超限硬发会被
                    // 严格对端判成 H3_EXCESSIVE_LOAD 直接断掉整条连接 —— 为一个响应
                    // 牺牲所有连接。降级成不带业务头部的 500，额度只够一个 :status。
                    if (!ctx.peer_h3_settings.acceptsFieldSection(resp_headers_slice)) {
                        self.counters.h3_header_limit_exceeded +|= 1;
                        resp_status = 500;
                        resp_body = "Headers Too Large";
                        resp_headers_buf[0] = .{ .name = "content-type", .value = "text/plain" };
                        resp_headers_slice = resp_headers_buf[0..1];
                    }

                    // 预编码模板快路径：若匹配标准模板，直接向 stream 零拷贝直通写入模板，零分配、零拷贝
                    if (self.h3_tpl.get(resp_status, resp_headers_slice, resp_body)) |tmpl| {
                        // 逐流隔离：drainH3PendingStreams 已清掉本轮快照里所有流的 flag，
                        // 这里 try 上抛会让快照里尚未处理的流永久失联（响应不再发也无人
                        // 重新标记）。写失败改为计数 + 重新标记本流，下一轮重试。
                        _ = stream.writeDirect(tmpl) catch {
                            self.counters.noteDrop(&self.counters.h3_response_write_failed, "H3_RESP_WRITE_FAIL");
                            qc.markH3StreamPending(stream.id);
                            continue;
                        };
                        stream.close();
                        stream.response_sent = true;
                        self.markTxBusy(ctx);
                        qc.markStreamTxPending(stream.id);
                        handled_count += 1;
                        continue;
                    }

                    // FBA 快路径：小响应（<=4096B）复用 engine 级 scratch 缓冲，零栈分配、零堆分配
                    var fba = std.heap.FixedBufferAllocator.init(&self.h3_resp_scratch);
                    var resp_bytes = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                    var resp_used_fba = true;
                    http3_server.encodeResponse(.{
                        .status = resp_status,
                        .headers = resp_headers_slice,
                        .body = resp_body,
                    }, &resp_bytes, fba.allocator()) catch |err| {
                        if (err == error.OutOfMemory) {
                            // FBA 溢出，回退到引擎 allocator
                            resp_used_fba = false;
                            resp_bytes = .{ .items = &.{}, .capacity = 0 };
                            http3_server.encodeResponse(.{
                                .status = resp_status,
                                .headers = resp_headers_slice,
                                .body = resp_body,
                            }, &resp_bytes, self.allocator) catch |err2| {
                                std.log.debug("[PROCESS_H3_ENCODE_ERR_FALLBACK] stream_id={} err={}", .{ stream.id, err2 });
                                continue;
                            };
                        } else {
                            std.log.debug("[PROCESS_H3_ENCODE_ERR] stream_id={} err={}", .{ stream.id, err });
                            continue;
                        }
                    };
                    defer if (!resp_used_fba) resp_bytes.deinit(self.allocator);

                    _ = stream.write(resp_bytes.items) catch {
                        self.counters.noteDrop(&self.counters.h3_response_write_failed, "H3_RESP_WRITE_FAIL");
                        qc.markH3StreamPending(stream.id);
                        continue;
                    };
                    stream.close();
                    stream.response_sent = true;
                    // 标记连接有待发送数据，加入活跃 TX 队列
                    self.markTxBusy(ctx);
                    qc.markStreamTxPending(stream.id);
                    handled_count += 1;
                }
            }
        }
        return handled_count;
    }

    /// 发起 HTTP/3 优雅停机（RFC 9114 §5.2）：给每条已建立控制流的连接在控制流末尾
    /// 追加一个 GOAWAY 帧，宣告"该标识符及以上的请求不再受理"，并让之后到达的这类请求
    /// 拿到 503。GOAWAY 本身不关闭连接 —— 已受理的请求照常完成，worker 的排空循环
    /// 负责等它们结束。幂等：同一条连接只发一次，返回本轮新发的帧数。
    pub fn beginDrain(self: *Ngtcp2Engine) usize {
        var sent: usize = 0;
        var iter = self.connections.iterator();
        while (iter.next()) |entry| {
            const ctx = entry.value_ptr.*;
            if (ctx.goaway_sent) continue;
            const qc = ctx.quic_conn orelse continue;
            const ctrl_id = qc.control_stream_id orelse continue;
            const ctrl = qc.getStream(ctrl_id) orelse continue;

            const adv_id = goawayAdvertisedId(ctx.max_client_request_id);
            // GOAWAY 最长 11 字节；FBA 头部要留给对齐填充，这里按 64 字节留出余量
            var buf: [64]u8 = undefined;
            var fba = std.heap.FixedBufferAllocator.init(&buf);
            var out = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
            http3_server.encodeGoaway(@intCast(adv_id), &out, fba.allocator()) catch {
                self.counters.h3_response_unavailable +|= 1;
                continue;
            };
            _ = ctrl.write(out.items) catch {
                self.counters.noteDrop(&self.counters.h3_response_write_failed, "H3_GOAWAY_WRITE_FAIL");
                continue;
            };
            ctx.goaway_sent = true;
            ctx.drain_floor_id = adv_id;
            self.markTxBusy(ctx);
            qc.markStreamTxPending(ctrl_id);
            self.counters.goaway_sent +|= 1;
            sent += 1;
        }
        return sent;
    }

    fn getConnectionStats(ptr: *anyopaque, conn_id: trait.ConnectionId) ?trait.Stats {
        const self: *Ngtcp2Engine = @ptrCast(@alignCast(ptr));
        const ctx = self.connections.get(conn_id) orelse return null;

        // 从 ngtcp2 拉真实拥塞/RTT 数据（v1 结构含 latest_rtt/min_rtt/smoothed_rtt/rttvar/cwnd/ssthresh/bytes_in_flight）
        var info: c.ngtcp2_conn_info = std.mem.zeroes(c.ngtcp2_conn_info);
        c.ngtcp2_conn_get_conn_info_versioned(ctx.conn, c.NGTCP2_CONN_INFO_VERSION, &info);

        const qc = ctx.quic_conn;
        const bytes_sent = if (qc) |q| q.bytes_sent else 0;
        const bytes_recv = if (qc) |q| q.bytes_recv else 0;
        const packets_sent = if (qc) |q| q.packets_sent else 0;
        const packets_recv = if (qc) |q| q.packets_recv else 0;

        return trait.Stats{
            .bytes_sent = bytes_sent,
            .bytes_recv = bytes_recv,
            .packets_sent = packets_sent,
            .packets_recv = packets_recv,
            // ngtcp2 conn_info 未暴露精确重传计数；以 bytes_in_flight 折算
            // "未确认包数" 作为近似上界（每 MTU 一片）。真正的 RFC 9002 §A.8
            // PTO 事件计数需要接入 lost/pk 事件回调，留作 native 引擎特性。
            .retransmissions = @intCast(std.math.divCeil(usize, info.bytes_in_flight, 1200) catch 0),
            .min_rtt = info.min_rtt,
            .smoothed_rtt = info.smoothed_rtt,
        };
    }
};

/// GOAWAY 里宣告的标识符（RFC 9114 §5.2）：已受理的最大客户端请求流 ID + 4，也就是
/// "下一个还没受理的客户端双向流"。一个都没受理过时宣告 0（规范明确允许），表示本连接
/// 没处理过任何请求，客户端可以放心把全部请求重试到别的连接。
fn goawayAdvertisedId(max_seen: i64) i64 {
    if (max_seen < 0) return 0;
    return max_seen + 4;
}

/// 解析失败分两类处置，混为一谈会造成误判：
///   - 数据还没收全（帧被分包切断、或 FIN 未到而 body 短于 content-length）
///     必须等下一轮 —— 新字节到达会重新标记该流，提前回 400 等于把合法请求打死；
///   - 流已 FIN 仍解析失败，或帧序/超限/伪头部缺失等结构性违例 —— 确定畸形，
///     立刻给终态，不能让对端干等到空闲超时。
/// 本函数不触碰引擎状态，故留在文件作用域（与同文件的 C 回调辅助函数一致）。
fn parseErrorIsIncomplete(err: anyerror, fin_received: bool) bool {
    if (fin_received) return false;
    return switch (err) {
        error.IncompleteFrame, error.UnexpectedEof, error.ContentLengthMismatch => true,
        else => false,
    };
}

// ============================================================================
// C callback implementations
// ============================================================================

/// 编码服务端 QUIC 传输参数（RFC 9000 §18.2）。
/// 每个参数为 ID varint + Length varint + Value bytes；参数 ID 与
/// original_dcid/initial_scid 等均由 ngtcp2 库端点编码器处理，避免手工编码错误。
fn encodeTransportParams(conn: *c.ngtcp2_conn, out: []u8) !usize {
    const n = c.ngtcp2_conn_encode_local_transport_params(conn, out.ptr, out.len);
    if (n < 0) return error.EncodeFailed;
    return @intCast(n);
}

fn extractClientTransportParams(ch_data: []const u8) ?[]const u8 {
    if (ch_data.len < 4) return null;
    if (ch_data[0] != 0x01) return null; // ClientHello
    var pos: usize = 4;
    if (ch_data.len < pos + 2 + 32 + 1) return null;
    pos += 2 + 32; // skip legacy_version + random
    const sid_len = ch_data[pos];
    pos += 1 + sid_len;
    if (ch_data.len < pos + 2) return null;
    const cs_len = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
    pos += 2 + cs_len;
    if (ch_data.len < pos + 1) return null;
    const comp_len = ch_data[pos];
    pos += 1 + comp_len;
    if (ch_data.len < pos + 2) return null;
    const ext_total_len = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
    pos += 2;
    const ext_end = @min(ch_data.len, pos + ext_total_len);
    while (pos + 4 <= ext_end) {
        const ext_type = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, ch_data[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > ext_end) break;
        if (ext_type == 0x0039 or ext_type == 0xffa5) {
            return ch_data[pos .. pos + ext_len];
        }
        pos += ext_len;
    }
    return null;
}

/// recvCryptoDataCallback: 处理 TLS 握手加密数据
///
/// QUIC TLS 1.3 握手流程（RFC 9001 §4.2 + RFC 8446）：
///   1. INITIAL 级收到 ClientHello → 调用 TlsHandshakeProvider.processClientHello
///      产出 ServerFlight；提交 ServerHello 到 INITIAL、EE+Cert+CV+Finished 到 HANDSHAKE，
///      安装握手密钥。
///   2. HANDSHAKE 级收到客户端 Finished → 调用 processClientFinished 产出 1-RTT 密钥，
///      安装应用密钥并标记握手完成。
fn recvCryptoDataCallback(
    conn: ?*c.ngtcp2_conn,
    encryption_level: c.ngtcp2_encryption_level,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (conn == null or data == null or datalen == 0) return c.NGTCP2_ERR_CRYPTO;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CRYPTO));
    const engine = ctx.engine;
    const provider = engine.tls_handshake_provider orelse {
        engine.peer_log.h3_no_tls_provider.log(.err, "[H3_HANDSHAKE] recv_crypto_data: no tls provider (level={} len={})", .{ @as(u32, encryption_level), datalen });
        return c.NGTCP2_ERR_CRYPTO;
    };
    std.log.debug("[H3_HANDSHAKE] recv_crypto_data level={} offset={} len={}", .{ @as(u32, encryption_level), offset, datalen });

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_INITIAL) {
        // 缓冲 ClientHello（按 offset 拼接）
        if (ctx.ch_received) return 0;
        const cur_len = ctx.ch_buf.items.len;
        if (offset > cur_len) return c.NGTCP2_ERR_PROTO;
        // 追加新数据
        ctx.ch_buf.appendSlice(engine.allocator, data[0..datalen]) catch return c.NGTCP2_ERR_NOMEM;
        // 数据间可能存在空洞（offset > cur_len 的情况），此处假设连续
        const ch_data = ctx.ch_buf.items;
        if (ch_data.len < 4) return 0;
        const ch_len = (@as(usize, ch_data[1]) << 16) | (@as(usize, ch_data[2]) << 8) | ch_data[3];
        if (ch_data.len < 4 + ch_len) return 0; // 等待完整 ClientHello

        ctx.ch_received = true;

        // RFC 9000: 必须在 encodeTransportParams 之前将客户端传输参数传给 ngtcp2，
        // 以便 ngtcp2 确定协商版本 (chosen_version) 并正确设置本端传输参数中的版本协商信息。
        if (extractClientTransportParams(ch_data[0 .. 4 + ch_len])) |ctp| {
            const dec_rv = c.ngtcp2_conn_decode_and_set_remote_transport_params(conn.?, ctp.ptr, ctp.len);
            if (dec_rv != 0) {
                engine.peer_log.h3_tp_decode.log(.err, "[H3_HANDSHAKE] pre-decode client_transport_params failed: {}", .{dec_rv});
            }
        }

        // 确保本端传输参数包含 initial_scid（RFC 9000 §18.2）
        const local_params_ptr = c.ngtcp2_conn_get_local_transport_params2(conn.?);
        var cur_params = local_params_ptr.*;
        cur_params.initial_scid.datalen = ctx.server_scid.len;
        @memcpy(cur_params.initial_scid.data[0..ctx.server_scid.len], ctx.server_scid.data[0..ctx.server_scid.len]);
        cur_params.initial_scid_present = 1;
        const set_tp_rv = c.ngtcp2_conn_set_local_transport_params(conn.?, &cur_params);
        if (set_tp_rv != 0) {
            engine.peer_log.h3_set_local_tp.log(.err, "[H3_HANDSHAKE] set_local_transport_params failed: {}", .{set_tp_rv});
        }

        // 编码服务端 QUIC 传输参数（RFC 9000 §18.2）
        var tp_buf: [256]u8 = undefined;
        const tp_len = encodeTransportParams(conn.?, &tp_buf) catch {
            engine.peer_log.h3_encode_tp.log(.err, "[H3_HANDSHAKE] encodeTransportParams failed", .{});
            return c.NGTCP2_ERR_CRYPTO;
        };

        // 调用提供者构建 ServerFlight
        var flight = provider.processClientHello(engine.allocator, ch_data[0 .. 4 + ch_len], tp_buf[0..tp_len]) catch {
            engine.peer_log.h3_client_hello.log(.err, "[H3_HANDSHAKE] processClientHello failed", .{});
            return c.NGTCP2_ERR_CRYPTO;
        };
        std.log.debug("[H3_HANDSHAKE] server_hello len={} hex={any}", .{ flight.server_hello.len, flight.server_hello });
        std.log.debug("[H3_HANDSHAKE] flight len={} hex_head={any}", .{ flight.handshake_flight.len, flight.handshake_flight[0..@min(flight.handshake_flight.len, 40)] });
        defer provider.freeFlight(engine.allocator, &flight);
        ctx.handshake_state = flight.state;
        flight.state = null; // Transfer ownership to ctx.handshake_state so defer freeFlight does not free it early

        // 若前置未匹配到，再次尝试从 flight 解码客户端传输参数
        if (flight.client_transport_params) |ctp| {
            _ = c.ngtcp2_conn_decode_and_set_remote_transport_params(conn.?, ctp.ptr, ctp.len);
        }

        // 提交 ServerHello 到 INITIAL 级 CRYPTO 流
        if (flight.server_hello.len > 0) {
            const rv = c.ngtcp2_conn_submit_crypto_data(
                conn.?,
                c.NGTCP2_ENCRYPTION_LEVEL_INITIAL,
                flight.server_hello.ptr,
                flight.server_hello.len,
            );
            if (rv != 0) return rv;
        }

        // 安装握手密钥（rx=客户端方向 c hs traffic，tx=服务端方向 s hs traffic）
        // 按 flight.cipher_suite 分派 AEAD 算法与密钥/HP 有效长度；数组容量固定 32B，
        // 有效字节数由套件决定（AES-128 → 16B，AES-256/ChaCha20 → 32B）。
        const hs_key_len = flight.cipher_suite.keyLen();
        const hs_hp_len = flight.cipher_suite.hpKeyLen();
        const hs_algo = flight.cipher_suite.aeadAlgorithm();
        const rx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, flight.hs_rx_key[0..hs_key_len], false, hs_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const rx_hp = crypto.createHpCtx(engine.crypto_provider, flight.hs_rx_hp[0..hs_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, flight.hs_tx_key[0..hs_key_len], true, hs_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_hp = crypto.createHpCtx(engine.crypto_provider, flight.hs_tx_hp[0..hs_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        ctx.cipher_suite = flight.cipher_suite;

        const rv1 = c.ngtcp2_conn_install_rx_handshake_key(conn.?, &rx_aead, &flight.hs_rx_iv, flight.hs_rx_iv.len, &rx_hp);
        if (rv1 != 0) return rv1;
        const rv2 = c.ngtcp2_conn_install_tx_handshake_key(conn.?, &tx_aead, &flight.hs_tx_iv, flight.hs_tx_iv.len, &tx_hp);
        if (rv2 != 0) return rv2;
        ctx.handshake_keys_installed = true;
        flight.secureClear(); // 密钥已安装到 ngtcp2，清零本地副本防止泄露

        // 提交 EE + Cert + CV + Finished 到 HANDSHAKE 级 CRYPTO 流
        if (flight.handshake_flight.len > 0) {
            const rv = c.ngtcp2_conn_submit_crypto_data(
                conn.?,
                c.NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE,
                flight.handshake_flight.ptr,
                flight.handshake_flight.len,
            );
            std.log.debug("[H3_HANDSHAKE] install keys rv1={} rv2={}, submit handshake flight len={} rv={}", .{ rv1, rv2, flight.handshake_flight.len, rv });
            if (rv != 0) return rv;
        }
        // ClientHello 已完全消费并派生握手密钥，释放缓冲节省内存
        ctx.ch_buf.deinit(engine.allocator);
        ctx.ch_buf = .{ .items = &.{}, .capacity = 0 };
        return 0;
    }

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE) {
        // 缓冲客户端 Finished（应包含完整 0x14 消息）
        ctx.client_finished_buf.appendSlice(engine.allocator, data[0..datalen]) catch return c.NGTCP2_ERR_NOMEM;
        const fin = ctx.client_finished_buf.items;
        if (fin.len < 4) return 0;
        const fin_len = (@as(usize, fin[1]) << 16) | (@as(usize, fin[2]) << 8) | fin[3];
        if (fin.len < 4 + fin_len) return 0; // 等待完整 Finished

        const state = ctx.handshake_state orelse return c.NGTCP2_ERR_CRYPTO;
        var secrets = provider.processClientFinished(engine.allocator, state, fin[0 .. 4 + fin_len]) catch return c.NGTCP2_ERR_CRYPTO;
        defer provider.freeSecrets(engine.allocator, &secrets);

        // 安装 1-RTT 应用密钥（按 secrets.cipher_suite 分派；数组容量 32B，有效长度按套件切）
        const ap_key_len = secrets.cipher_suite.keyLen();
        const ap_hp_len = secrets.cipher_suite.hpKeyLen();
        const ap_algo = secrets.cipher_suite.aeadAlgorithm();
        const ap_sec_len = secrets.cipher_suite.secretLen();
        const rx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, secrets.app_rx_key[0..ap_key_len], false, ap_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const rx_hp = crypto.createHpCtx(engine.crypto_provider, secrets.app_rx_hp[0..ap_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, secrets.app_tx_key[0..ap_key_len], true, ap_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_hp = crypto.createHpCtx(engine.crypto_provider, secrets.app_tx_hp[0..ap_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        ctx.cipher_suite = secrets.cipher_suite;

        const rv1 = c.ngtcp2_conn_install_rx_key(conn.?, &secrets.app_rx_secret, ap_sec_len, &rx_aead, &secrets.app_rx_iv, secrets.app_rx_iv.len, &rx_hp);
        if (rv1 != 0) return rv1;
        const rv2 = c.ngtcp2_conn_install_tx_key(conn.?, &secrets.app_tx_secret, ap_sec_len, &tx_aead, &secrets.app_tx_iv, secrets.app_tx_iv.len, &tx_hp);
        if (rv2 != 0) return rv2;

        secrets.secureClear(); // 密钥已安装到 ngtcp2，清零本地副本防止泄露

        ctx.handshake_complete = true;
        if (ctx.quic_conn) |qc| {
            qc.state = .established;
        }
        c.ngtcp2_conn_tls_handshake_completed(conn.?);
        // 客户端 Finished 已消费，握手全部完成，释放 Finished 缓冲节省内存
        ctx.client_finished_buf.deinit(engine.allocator);
        ctx.client_finished_buf = .{ .items = &.{}, .capacity = 0 };
        return 0;
    }

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_1RTT) {
        return c.NGTCP2_ERR_CRYPTO;
    }

    return 0;
}

fn streamOpenCallback(conn: ?*c.ngtcp2_conn, stream_id: i64, user_data: ?*anyopaque) callconv(.c) c_int {
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        const s = qc.getOrCreateStream(stream_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        if (conn) |c_conn| {
            _ = c.ngtcp2_conn_set_stream_user_data(c_conn, stream_id, s);
        }
    }
    return 0;
}

fn streamCloseCallback(
    conn: ?*c.ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    app_error_code: u64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = flags;
    _ = app_error_code;
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        const s: ?*Stream = if (stream_user_data) |sud|
            @ptrCast(@alignCast(sud))
        else
            qc.getStream(stream_id);
        if (s) |st| {
            st.state = .closed;
            qc.markStreamClosed(stream_id);
        }
    }
    if (conn) |c_conn| {
        if ((stream_id & 0x03) == 0) {
            c.ngtcp2_conn_extend_max_streams_bidi(c_conn, 1);
        } else if ((stream_id & 0x03) == 0x02) {
            c.ngtcp2_conn_extend_max_streams_uni(c_conn, 1);
        }
    }
    return 0;
}

/// 打开一条本端单向流并写入 H3 流类型字节；失败返回 false（调用方下轮重试）。
fn openUniStreamWithType(qc: *Connection, ctx: *ConnectionContext, type_byte: u8) bool {
    var stream_id: i64 = 0;
    if (c.ngtcp2_conn_open_uni_stream(ctx.conn, &stream_id, null) != 0) return false;
    const s = qc.getOrCreateStream(stream_id) catch return false;
    _ = c.ngtcp2_conn_set_stream_user_data(ctx.conn, stream_id, s);
    // 本端发起的流不会被本端接收，标记仅为语义一致
    s.h3_uni_type = type_byte;
    s.h3_drop_rx = true;
    _ = s.write(&[_]u8{type_byte}) catch return false;
    qc.markStreamTxPending(stream_id);
    return true;
}

/// 回补流控额度：本端已消费（含主动丢弃）datalen 字节，允许对端继续发送。
/// 丢弃协议类单向流载荷时必须调用，否则对端会被本端 MAX_STREAM_DATA/MAX_DATA 卡住。
inline fn creditRxFlowControl(conn: ?*c.ngtcp2_conn, datalen: usize, stream_id: i64) void {
    if (conn) |c_conn| {
        c.ngtcp2_conn_extend_max_offset(c_conn, datalen);
        _ = c.ngtcp2_conn_extend_max_stream_offset(c_conn, stream_id, datalen);
    }
}

fn recvStreamDataCallback(
    conn: ?*c.ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        const stream: *Stream = if (stream_user_data) |sud|
            @ptrCast(@alignCast(sud))
        else blk: {
            const s = qc.getOrCreateStream(stream_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            if (conn) |c_conn| {
                _ = c.ngtcp2_conn_set_stream_user_data(c_conn, stream_id, s);
            }
            break :blk s;
        };
        const fin = (flags & c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
        if (data != null and datalen > 0) {
            const slice = data[0..datalen];
            // RFC 9114 §7.2.7：单向流首字节是流类型，其载荷都属于协议内部而非应用层。
            // 旧实现把 0x02 判成 QPACK 编码器流后建了一张没有任何解码器引用的动态表
            // （本端已宣告 capacity=0，对端也不会发插入指令），其余单向流数据则一律
            // 进重组缓冲 —— 纯内存滞留且无人消费。现按类型裁决：
            //   0x00 对端控制流 → 只吃到 SETTINGS，解析完成即释放缓冲并停止缓存
            //   0x01/0x02/0x03 及未知类型 → 直接丢弃（仍回补流控，避免对端被卡死）
            if ((stream_id & 0x02) != 0) {
                if (stream.h3_uni_type == 0xFF) {
                    if (offset != 0) {
                        // 类型字节（offset 0）未到：不缓存后序数据，等重传补齐
                        creditRxFlowControl(conn, datalen, stream_id);
                        return 0;
                    }
                    stream.h3_uni_type = slice[0];
                    // 每端只允许一条控制流；SETTINGS 已到手则后续同类流不再解析（RFC 9114 §7.2.4.1）
                    if (slice[0] != 0x00 or ctx.peer_h3_settings.parsed) stream.h3_drop_rx = true;
                }
                if (stream.h3_drop_rx) {
                    creditRxFlowControl(conn, datalen, stream_id);
                    return 0;
                }
                stream.ingestRxDataAtOffset(offset, slice, fin) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
                creditRxFlowControl(conn, datalen, stream_id);
                switch (http3_server.parsePeerControlStream(stream.getRxData(), &ctx.peer_h3_settings)) {
                    .parsed => {
                        stream.h3_drop_rx = true;
                        stream.discardRx();
                        std.log.debug("[H3_PEER_SETTINGS] qpack_cap={} max_field_section={} max_header_list={}", .{
                            ctx.peer_h3_settings.qpack_max_table_capacity,
                            ctx.peer_h3_settings.max_field_section_size,
                            ctx.peer_h3_settings.max_header_list_size,
                        });
                    },
                    .incomplete => {},
                    .malformed, .missing_settings, .settings_error, .excessive_load => {
                        // 对端控制流违例。本端响应路径不依赖对端 SETTINGS，故降级为
                        // 丢弃 + 记日志，而不是断链（避免畸形帧成为远程 DoS 触发点）。
                        ctx.engine.peer_log.h3_peer_ctrl_malformed.log(.warn, "[H3_PEER_CTRL_MALFORMED] stream_id={} rx_len={}", .{ stream_id, stream.getRxData().len });
                        stream.h3_drop_rx = true;
                        stream.discardRx();
                    },
                }
                return 0;
            }
            stream.ingestRxDataAtOffset(offset, slice, fin) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            creditRxFlowControl(conn, datalen, stream_id);
        } else if (fin) {
            stream.ingestRxDataAtOffset(offset, &[_]u8{}, true) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
        // L-4: 标记特定流有待解析的 H3 请求数据，避免 processConnectionHttp3Streams 全量遍历
        // 仅对客户端发起的双向流 (stream_id & 0x03 == 0) 标记，过滤控制流/QPACK 流
        if ((stream_id & 0x03) == 0) {
            if (stream_id > ctx.max_client_request_id) ctx.max_client_request_id = stream_id;
            qc.markH3StreamPending(stream_id);
        }
        // 连接级不需要再排一次 H3 队列：onPacketIngest 在收下这个报文后立刻
        // processConnectionHttp3Streams(ctx)，流级 h3_pending_streams 已足够。
    }
    return 0;
}

fn randCallback(
    dest: [*c]u8,
    destlen: usize,
    rand_ctx: [*c]const c.ngtcp2_rand_ctx,
) callconv(.c) void {
    _ = rand_ctx;
    _ = cp.fillRandomBestEffort(dest[0..destlen]);
}

fn getNewConnectionIdCallback(
    conn: ?*c.ngtcp2_conn,
    cid: ?*c.ngtcp2_cid,
    token: [*c]u8,
    cidlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    if (cid) |c_cid| {
        // 发放 CID 的长度上限由 QuicConfig.max_connection_id_length 决定
        // （RFC 9000 §5.1.1 允许 1..=20；validate 已保证区间）。此前此处硬编码 8，
        // 配置字段完全无人读取。
        const cap: usize = if (user_data) |ud| blk: {
            const cctx: *ConnectionContext = @ptrCast(@alignCast(ud));
            break :blk @as(usize, cctx.engine.config.max_connection_id_length);
        } else 8;
        const actual_len = @min(@min(cidlen, cap), 20);
        c_cid.datalen = @intCast(actual_len);
        cp.fillRandom(c_cid.data[0..actual_len]) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        if (actual_len > 0 and user_data != null) {
            const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data.?));
            c_cid.data[0] = ctx.engine.config.worker_id;
        }
        if (user_data) |ud| {
            const ctx: *ConnectionContext = @ptrCast(@alignCast(ud));
            const new_conn_id = trait.ConnectionId.init(c_cid.data[0..actual_len]);
            ctx.engine.connections.put(new_conn_id, ctx) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            ctx.secondary_cids.append(ctx.engine.allocator, new_conn_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    cp.fillRandom(token[0..c.NGTCP2_STATELESS_RESET_TOKENLEN]) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

fn getPathChallengeDataCallback(
    conn: ?*c.ngtcp2_conn,
    data: [*c]u8,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = user_data;
    cp.fillRandom(data[0..c.NGTCP2_PATH_CHALLENGE_DATALEN]) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

// 熵读取统一收敛到 cp.fillRandom / cp.fillRandomBestEffort：
// 可返回错误码的回调（get_new_connection_id / get_path_challenge_data）用前者并按
// NGTCP2_ERR_CALLBACK_FAILURE 处理；rand 回调签名是 void，只能用后者（降级 + 记日志）。
// 旧实现在这里 @panic —— panic 穿过 ngtcp2 的 C 栈帧会直接 abort 整个进程。

/// ngtcp2 协议层日志开关：仅在显式设置环境变量 ZLQUIC_NGTCP2_LOG 时打开。
/// 结果只算一次（首次调用 getenv 后即缓存），热路径不重复读环境。
var ngtcp2_log_enabled_cached: ?bool = null;

fn ngtcp2LogEnabled() bool {
    if (ngtcp2_log_enabled_cached) |v| return v;
    const v = std.c.getenv("ZLQUIC_NGTCP2_LOG") != null;
    ngtcp2_log_enabled_cached = v;
    return v;
}

/// C 侧 zlquic_ngtcp2_log_printf 展开 varargs 后回调进来的整行日志。
pub export fn zlquic_ngtcp2_log_sink(line: [*c]const u8) callconv(.c) void {
    if (line == null) return;
    std.log.debug("[NGTCP2] {s}", .{std.mem.span(line)});
}

/// 通过泛型 sender 尽力发送一个数据报：优先 sendToAddr（v4/v6 通用），
/// 老 sender 回退 v4 sendTo。返回 false 表示未发出（含 WouldBlock）。
fn senderSendTo(sender: anytype, addr: trait.RemoteAddr, data: []const u8) bool {
    const SenderT = @TypeOf(sender);
    const SenderStruct = if (@typeInfo(SenderT) == .pointer) @typeInfo(SenderT).pointer.child else SenderT;
    const has_addr = @hasDecl(SenderStruct, "sendToAddr");
    const res = if (has_addr)
        sender.sendToAddr(addr, data)
    else
        sender.sendTo(addr.ip, addr.port, data);
    if (res) |_| {
        return true;
    } else |err| {
        std.log.debug("[QUIC_SEND_FAIL] ip=0x{x} port={} len={d}: {any}", .{ addr.ip, addr.port, data.len, err });
        return false;
    }
}

/// 把 QuicConfig 映射到 ngtcp2 settings / transport_params。
///
/// 服务端与客户端共用同一份映射，消除历史上"两条路径各写一遍、字段漂移"
/// （例如客户端从未设置 ack_thresh）。仅接收需要按对端/按连接覆盖的字段之外
/// 的全部配置，可被单元测试直接断言，不需要建立真实连接。
///
/// - `reset_token`：本端发放的 Stateless Reset token（RFC 9000 §10.3 / §18.2）；
///   传 null 表示不宣告（enable_stateless_reset=false）。
fn applyConfig(
    cfg: Config,
    settings: *c.ngtcp2_settings,
    params: *c.ngtcp2_transport_params,
    reset_token: ?[c.NGTCP2_STATELESS_RESET_TOKENLEN]u8,
) void {
    // ---- settings（本端协议栈行为）----
    // 协议层日志默认关闭（ngtcp2 每个事件都打一行，压测路径下会淹没日志），
    // 需要时设 ZLQUIC_NGTCP2_LOG=1 打开——联调期定位帧序/错误码的关键手段。
    settings.log_printf = if (ngtcp2LogEnabled()) c.zlquic_ngtcp2_log_printf else null;
    settings.handshake_timeout = cfg.handshake_timeout_ms * std.time.ns_per_ms;
    settings.initial_rtt = cfg.initial_rtt_ms * std.time.ns_per_ms;
    settings.ack_thresh = cfg.ack_frequency;
    // 接收侧流控窗口自动收敛上限（ngtcp2 语义：max_window 是流控窗口而非拥塞窗口）
    settings.max_window = cfg.initial_max_data;
    settings.max_stream_window = cfg.initial_max_stream_data_bidi_remote;
    settings.max_tx_udp_payload_size = cfg.initial_ptu;
    settings.cc_algo = switch (cfg.congestion_control) {
        .cubic => c.NGTCP2_CC_ALGO_CUBIC,
        .reno => c.NGTCP2_CC_ALGO_RENO,
        // ngtcp2 库仅内置 BBRv1；bbr2/bbr3 是 native 引擎独有实现，
        // hybrid 引擎下回退 BBRv1（与 TCP 侧 zlink BBR2 的独立实现相对应）。
        .bbr, .bbr2, .bbr3 => c.NGTCP2_CC_ALGO_BBR,
    };
    // PMTUD：ngtcp2 需要显式探测列表，关闭时把 no_pmtud 显式置 1，
    // 避免"默认开启但没有探测表"这一语义含糊的中间态。
    if (cfg.enable_pmtud) {
        settings.no_pmtud = 0;
        settings.pmtud_probes = &PMTUD_PROBE_SIZES;
        settings.pmtud_probeslen = PMTUD_PROBE_SIZES.len;
    } else {
        settings.no_pmtud = 1;
        settings.pmtud_probes = null;
        settings.pmtud_probeslen = 0;
    }

    // ---- transport parameters（宣告给对端）----
    params.initial_max_streams_bidi = cfg.max_streams_bidi;
    params.initial_max_streams_uni = cfg.max_streams_uni;
    params.initial_max_stream_data_bidi_local = cfg.initial_max_stream_data_bidi_local;
    params.initial_max_stream_data_bidi_remote = cfg.initial_max_stream_data_bidi_remote;
    params.initial_max_stream_data_uni = cfg.initial_max_stream_data_uni;
    params.initial_max_data = cfg.initial_max_data;
    params.max_idle_timeout = cfg.idle_timeout_ms * std.time.ns_per_ms;
    // RFC 9000 §18.2：active_connection_id_limit 最小 2（validate 已保证）
    params.active_connection_id_limit = cfg.active_connection_id_limit;
    params.max_ack_delay = cfg.max_ack_delay_ms * std.time.ns_per_ms;
    params.ack_delay_exponent = cfg.ack_delay_exponent;
    // 本端愿意接收的 UDP 载荷上限用 max_ptu（此前误用 initial_ptu，等于主动
    // 要求对端永不分片到 Jumbo）；发送上限仍由 settings.max_tx_udp_payload_size 决定。
    params.max_udp_payload_size = cfg.max_ptu;
    // RFC 9000 §9：不允许主动迁移时在 TP 中置 disable_active_migration。
    params.disable_active_migration = if (cfg.enable_connection_migration) 0 else 1;
    if (reset_token) |t| {
        params.stateless_reset_token = t;
        params.stateless_reset_token_present = 1;
    } else {
        params.stateless_reset_token_present = 0;
    }
    // 注意：不宣告 max_datagram_frame_size。RFC 9221 DATAGRAM 需要
    // recv_datagram/send_datagram 回调与写接口，本引擎全部未实现；宣告能力大于
    // 实现能力会让对端合法地发出我们无法处理的帧。
}

fn nanoTimestamp() c.ngtcp2_tstamp {
    var ts: std.c.timespec = undefined;
    if (std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts) == 0) {
        return @intCast(@as(i64, ts.sec) * 1_000_000_000 + ts.nsec);
    }
    return 0;
}

/// updateKeyCallback: 处理 1-RTT 密钥轮换（RFC 9001 §6）
fn updateKeyCallback(
    conn: ?*c.ngtcp2_conn,
    rx_secret: [*c]u8,
    tx_secret: [*c]u8,
    rx_aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    rx_iv: [*c]u8,
    tx_aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    tx_iv: [*c]u8,
    current_rx_secret: [*c]const u8,
    current_tx_secret: [*c]const u8,
    secretlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    // 通过 user_data 获取 engine 实例的 crypto_provider，避免依赖全局变量
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CALLBACK_FAILURE));
    const provider = ctx.engine.crypto_provider;
    // secretlen 允许 {32, 48}：SHA-256 套件（AES-128-GCM/ChaCha20-Poly1305）= 32，SHA-384 套件（AES-256-GCM）= 48。
    // 数组容量按最大长度 48B 预留；实际使用切片 [0..secretlen] 与 ctx.cipher_suite.secretLen() 对齐。
    if (rx_secret == null or tx_secret == null or current_rx_secret == null or current_tx_secret == null) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (secretlen != 32 and secretlen != 48) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (secretlen != ctx.cipher_suite.secretLen()) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    const suite = ctx.cipher_suite;
    const hash = suite.hashAlgorithm();
    const key_len = suite.keyLen();

    const cur_rx_sec = current_rx_secret[0..secretlen];
    const cur_tx_sec = current_tx_secret[0..secretlen];
    const new_rx_sec = rx_secret[0..secretlen];
    const new_tx_sec = tx_secret[0..secretlen];

    // RFC 9001 §6.1: Next Secrets = HKDF-Expand-Label(secret, "quic ku", "", Hash.length)
    cp.hkdfExpandLabelWithHash(provider, new_rx_sec, cur_rx_sec, "quic ku", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    cp.hkdfExpandLabelWithHash(provider, new_tx_sec, cur_tx_sec, "quic ku", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 派生新的 Key 与 IV（数组容量 32B 覆盖最长 key；实际按 key_len 切片写入）
    var new_rx_key: [32]u8 = undefined;
    var new_tx_key: [32]u8 = undefined;
    cp.hkdfExpandLabelWithHash(provider, new_rx_key[0..key_len], new_rx_sec, "quic key", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    cp.hkdfExpandLabelWithHash(provider, new_tx_key[0..key_len], new_tx_sec, "quic key", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    if (rx_iv != null) {
        cp.hkdfExpandLabelWithHash(provider, rx_iv[0..cp.IV_LEN], new_rx_sec, "quic iv", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (tx_iv != null) {
        cp.hkdfExpandLabelWithHash(provider, tx_iv[0..cp.IV_LEN], new_tx_sec, "quic iv", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    var new_rx_wrap: ?c.ngtcp2_crypto_aead_ctx = null;
    if (rx_aead_ctx != null) {
        new_rx_wrap = crypto.createAeadCtxAlgo(provider, new_rx_key[0..key_len], false, suite.aeadAlgorithm()) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    var new_tx_wrap: ?c.ngtcp2_crypto_aead_ctx = null;
    if (tx_aead_ctx != null) {
        new_tx_wrap = crypto.createAeadCtxAlgo(provider, new_tx_key[0..key_len], true, suite.aeadAlgorithm()) orelse {
            if (new_rx_wrap) |*wrap| {
                crypto.deleteCryptoAeadCtxCallback(null, wrap, null);
            }
            return c.NGTCP2_ERR_CALLBACK_FAILURE;
        };
    }

    if (rx_aead_ctx != null and new_rx_wrap != null) {
        rx_aead_ctx.* = new_rx_wrap.?;
    }
    if (tx_aead_ctx != null and new_tx_wrap != null) {
        tx_aead_ctx.* = new_tx_wrap.?;
    }

    // P2-4: 安全清零栈上的密钥材料，防止内存残留泄露
    @memset(&new_rx_key, 0);
    @memset(&new_tx_key, 0);

    return 0;
}

/// version_negotiation：ngtcp2 要求本回调为协商出的新版本安装新的 Initial 密钥
/// （ngtcp2_conn_install_vneg_initial_key）。本引擎只以 NGTCP2_PROTO_VER_V1 建连、
/// 也未宣告 available_versions，不存在合法触发路径；一旦真的触发，说明对端在要求
/// 版本协商，而我们无法提供对应密钥——继续返回 0 会带着错误密钥跑下去（连接静默损坏）。
/// 因此这里 fail-closed：把错误抛回 ngtcp2，由 read_pkt 的错误分类销毁连接。
fn versionNegotiationCallback(
    conn: ?*c.ngtcp2_conn,
    version: u32,
    client_dcid: [*c]const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = client_dcid;
    // user_data 恒为 createConnectionCtx 交给 ngtcp2_conn_server_new 的 ConnectionContext；
    // 为 null 时（本引擎不可能出现）只丢日志，返回值仍与既有一致。
    const eng: ?*Ngtcp2Engine = if (user_data) |ud| @as(*ConnectionContext, @ptrCast(@alignCast(ud))).engine else null;
    if (eng) |e| e.peer_log.version_unsupported.log(.warn, "[QUIC_VERSION_NEGOTIATION_UNSUPPORTED] 对端请求版本 0x{x}，本引擎只支持 v1，拒绝并终止该连接", .{version});
    return c.NGTCP2_ERR_CALLBACK_FAILURE;
}

/// handshake_completed：握手完成的权威时点。
/// 状态跃迁原本只写在 TLS flight 处理路径里（recv_crypto_data 内），客户端/异常路径
/// 容易漏；这里以 ngtcp2 的判定为准再兜一次，保证 quic_conn.state 一定进入 established。
fn handshakeCompletedCallback(conn: ?*c.ngtcp2_conn, user_data: ?*anyopaque) callconv(.c) c_int {
    _ = conn;
    if (user_data) |ud| {
        const ctx: *ConnectionContext = @ptrCast(@alignCast(ud));
        if (ctx.quic_conn) |qc| {
            if (qc.state != .established and qc.state != .closing and qc.state != .draining and qc.state != .closed) {
                qc.state = .established;
            }
        }
        ctx.handshake_complete = true;
    }
    return 0;
}

/// recv_stateless_reset：本端在已登记的连接上收到对端发来的 Stateless Reset
/// （token 与 ngtcp2 记录的发放值匹配）。这是一次"对端已丢弃该连接"的确定信号，
/// 必须显式失败让上层销毁连接，而不是继续 PTO 重传。
fn recvStatelessResetCallback(
    conn: ?*c.ngtcp2_conn,
    sr: [*c]const c.ngtcp2_pkt_stateless_reset,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = sr;
    if (user_data) |ud| {
        const ctx: *ConnectionContext = @ptrCast(@alignCast(ud));
        ctx.engine.counters.stateless_reset_recv +|= 1;
        ctx.engine.peer_log.stateless_reset_recv.log(.warn, "[QUIC_RECV_STATELESS_RESET] 对端已复位本连接 cid={any}", .{ctx.cid});
    }
    return c.NGTCP2_ERR_CALLBACK_FAILURE;
}

fn removeConnectionIdCallback(
    conn: ?*c.ngtcp2_conn,
    cid: [*c]const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    if (cid != null and user_data != null) {
        const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data.?));
        const rem_cid = trait.ConnectionId.init(cid.*.data[0..cid.*.datalen]);
        _ = ctx.engine.connections.remove(rem_cid);
    }
    return 0;
}

/// recvClientInitialCallback: 处理 Client Initial 报文
///
/// 通过 CryptoProvider 接口派生 Initial Secrets 并安装到 ngtcp2。
fn recvClientInitialCallback(
    conn: ?*c.ngtcp2_conn,
    dcid: ?*const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    std.log.debug("[RECV_INITIAL_CALLBACK] enter conn={any} dcid={any}", .{ conn != null, dcid != null });
    if (conn == null or dcid == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 通过 user_data 获取 engine 实例的 crypto_provider，避免依赖全局变量
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CALLBACK_FAILURE));
    const provider = ctx.engine.crypto_provider;
    const cid_ptr = dcid.?;
    const cid_slice = cid_ptr.*.data[0..cid_ptr.*.datalen];

    // 通过 CryptoProvider 派生 Initial Secrets
    var sec = cp.deriveInitialSecrets(provider, cid_slice) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    // P1-7: InitialSecrets 含敏感密钥材料，使用后安全清零防止栈残留
    defer sec.secureClear();

    // 通过 CryptoProvider 创建 AEAD 和 HP 上下文
    const rx_aead_wrap = crypto.createAeadCtx(provider, sec.client_key[0..], false) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const tx_aead_wrap = crypto.createAeadCtx(provider, sec.server_key[0..], true) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const rx_hp_wrap = crypto.createHpCtx(provider, sec.client_hp[0..]) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const tx_hp_wrap = crypto.createHpCtx(provider, sec.server_hp[0..]) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 必须设置 initial 和 handshake crypto ctx，提供 AEAD max_overhead (16 字节)，避免断言失败
    c.ngtcp2_conn_set_initial_crypto_ctx(conn.?, &global_initial_crypto_ctx);
    c.ngtcp2_conn_set_crypto_ctx(conn.?, &global_initial_crypto_ctx);

    const rv = c.ngtcp2_conn_install_initial_key(
        conn.?,
        &rx_aead_wrap,
        &sec.client_iv,
        &rx_hp_wrap,
        &tx_aead_wrap,
        &sec.server_iv,
        &tx_hp_wrap,
        cp.IV_LEN,
    );
    std.log.debug("[RECV_INITIAL] install_initial_key rv={}", .{rv});
    return rv;
}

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

    // ---- settings ----
    try std.testing.expectEqual(cfg.handshake_timeout_ms * std.time.ns_per_ms, settings.handshake_timeout);
    try std.testing.expectEqual(cfg.initial_rtt_ms * std.time.ns_per_ms, settings.initial_rtt);
    try std.testing.expectEqual(cfg.ack_frequency, settings.ack_thresh);
    try std.testing.expectEqual(cfg.initial_max_data, settings.max_window);
    try std.testing.expectEqual(cfg.initial_max_stream_data_bidi_remote, settings.max_stream_window);
    try std.testing.expectEqual(@as(usize, cfg.initial_ptu), settings.max_tx_udp_payload_size);
    try std.testing.expectEqual(@as(@TypeOf(settings.cc_algo), c.NGTCP2_CC_ALGO_BBR), settings.cc_algo);
    try std.testing.expectEqual(@as(u8, 0), settings.no_pmtud);
    try std.testing.expectEqual(@as(usize, PMTUD_PROBE_SIZES.len), settings.pmtud_probeslen);

    // ---- transport parameters ----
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
    fn sendToAddr(self: *MockTxSender, addr: trait.RemoteAddr, data: []const u8) !void {
        _ = addr;
        _ = data;
        self.sends += 1;
    }
    fn flushTx(self: *MockTxSender) void {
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
