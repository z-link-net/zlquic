//! HTTP/3 上游客户端（非阻塞 QUIC 会话 + 多流请求 + 增量响应事件）。
// ============================================================================
// Session 持有一条非阻塞 UDP socket 与 NativeConnection(initClient) + QuicClientTls，
// 完成一次 QUIC 握手后可在同一连接上并发提交多个 HTTP/3 请求（各自独立双向流）；
// 调用方每轮驱动 service(now_ns) 推进握手/发送/收包/超时。Exchange 对响应流做
// 增量 H3 帧解析，通过 nextEvent() 依次交付 headers / data（分块）/ trailers / end
// 或 failed，响应体不再整段缓存（背压时暂停收包，等待调用方消费）。
// Client 为单请求兼容包装（内部同样复用 Session，聚合成 ClientResponse）。
// 支持服务端 CertificateRequest 时出示客户端证书（回源 mTLS，凭据由调用方持有）。
// 限制：支持 IPv4/IPv6（由调用方给地址族与地址）；请求方法暂只支持 GET/HEAD/POST 等已编码 H1 请求集合。
// ============================================================================
const std = @import("std");
const linux = std.os.linux;

const h3 = @import("client.zig");
const qpack = @import("qpack.zig");
const server_mod = @import("server.zig");
const conn_mod = @import("../engine/native/connection.zig");
const transport_params = @import("../engine/native/transport_params.zig");
const trait = @import("../engine/trait.zig");
const crypto_provider = @import("../crypto_provider.zig");
const client_tls_mod = @import("../client_tls.zig");

const NativeConnection = conn_mod.NativeConnection;
const CryptoLevel = conn_mod.CryptoLevel;
const ConnectionId = trait.ConnectionId;
const RemoteAddr = trait.RemoteAddr;
pub const AddrFamily = trait.AddrFamily;

/// 单流响应暂存上限：超过后 Session 暂停 recvfrom，直到调用方消费事件。
pub const max_stream_buffered_bytes: usize = 1 << 18;
/// 单次 data 事件分块上限。
pub const stream_event_chunk_max: usize = 1 << 16;
/// 单个 HEADERS/trailers 帧载荷上限。
pub const max_header_frame_bytes: usize = 1 << 16;
/// HTTP/3 请求取消错误码（RFC 9114 §8.1）。
pub const h3_request_cancelled: u64 = 0x10c;
/// 隧道上行暂存上限（字节）：受下游 Link 256 KiB 待发上限约束，留有余量。
pub const max_tunnel_out_buffered: usize = 1 << 20;
/// 单次隧道 DATA 帧载荷上限。
const max_tunnel_data_chunk: usize = 1 << 14;

fn validH3HeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |ch| {
        if (ch >= 'A' and ch <= 'Z') return false;
        const ok = std.ascii.isAlphanumeric(ch) or switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

fn validH3HeaderValue(value: []const u8) bool {
    for (value) |ch| {
        if (ch == 0x7f) return false;
        if (ch < 0x20 and ch != '\t') return false;
    }
    return true;
}

fn validateH3ResponseHeaders(headers: []const qpack.Header, allow_pseudo: bool) !u16 {
    var status: u16 = 0;
    var seen_status = false;
    for (headers) |h| {
        if (h.name.len == 0) return error.InvalidHeaderField;
        if (h.name[0] == ':') {
            if (!allow_pseudo or !std.mem.eql(u8, h.name, ":status") or seen_status) return error.InvalidHeaderField;
            if (h.value.len != 3) return error.InvalidStatusCode;
            for (h.value) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidStatusCode;
            status = std.fmt.parseInt(u16, h.value, 10) catch return error.InvalidStatusCode;
            seen_status = true;
            continue;
        }
        if (!validH3HeaderName(h.name) or !validH3HeaderValue(h.value)) return error.InvalidHeaderField;
        if (std.mem.eql(u8, h.name, "connection") or std.mem.eql(u8, h.name, "proxy-connection") or
            std.mem.eql(u8, h.name, "keep-alive") or std.mem.eql(u8, h.name, "transfer-encoding") or
            std.mem.eql(u8, h.name, "upgrade")) return error.InvalidHeaderField;
    }
    return status;
}

pub const Request = struct {
    method: []const u8 = "GET",
    path: []const u8 = "/",
    authority: []const u8 = "",
    /// RFC 9220 扩展 CONNECT 的 `:protocol`（如 "websocket"）；空串为普通请求。
    protocol: []const u8 = "",
    headers: []const qpack.Header = &.{},
    body: []const u8 = &.{},
};

/// 增量解析出的响应事件：headers/trailers 所有权归调用方（deinit）；
/// data 为调用方分配的所有权切片（free）。
pub const ResponseEvent = union(enum) {
    headers: h3.ClientResponse,
    data: []u8,
    trailers: h3.ClientResponse,
    end,
    failed: anyerror,
};

const ParseState = enum { frame_type, frame_len, headers_payload, data_payload, ignore_payload };

/// 单次请求交换：保存请求字节、流 ID 与增量 H3 响应解析状态。
pub const Exchange = struct {
    allocator: std.mem.Allocator,
    deadline_ns: u64 = 0,
    method: []u8 = &.{},
    path: []u8 = &.{},
    authority: []u8 = &.{},
    protocol: []u8 = &.{},
    body: []u8 = &.{},
    headers: std.ArrayListUnmanaged(qpack.Header) = .empty,
    owned_strings: std.ArrayListUnmanaged([]u8) = .empty,
    sid: i64 = -1,
    started: bool = false,
    done: bool = false,
    err: ?anyerror = null,
    /// RFC 9220 双向隧道待发队列与状态（仅 protocol 非空时使用）。
    tunnel_tx: std.ArrayListUnmanaged(u8) = .empty,
    tunnel_tx_off: usize = 0,
    tunnel_end_req: bool = false,
    tunnel_end_sent: bool = false,
    tunnel_frame_buf: std.ArrayListUnmanaged(u8) = .empty,

    // 增量 H3 响应帧解析状态
    parse_state: ParseState = .frame_type,
    varint_accum: [8]u8 = undefined,
    varint_len: u8 = 0,
    frame_type: u64 = 0,
    frame_remaining: u64 = 0,
    headers_buf: std.ArrayListUnmanaged(u8) = .empty,
    headers_seen: bool = false,
    trailers_seen: bool = false,
    headers_event: ?h3.ClientResponse = null,
    trailers_event: ?h3.ClientResponse = null,
    headers_taken: bool = false,
    trailers_taken: bool = false,
    data_buf: std.ArrayListUnmanaged(u8) = .empty,
    data_off: usize = 0,
    stream_done: bool = false,
    end_reported: bool = false,
    err_reported: bool = false,

    fn create(allocator: std.mem.Allocator, req: Request, deadline_ns: u64) !*Exchange {
        const self = try allocator.create(Exchange);
        errdefer allocator.destroy(self);
        self.* = .{ .allocator = allocator, .deadline_ns = deadline_ns };
        errdefer self.cleanupRequest();
        try self.copyRequest(req);
        return self;
    }

    fn copyRequest(self: *Exchange, req: Request) !void {
        self.method = try self.allocator.dupe(u8, req.method);
        try self.owned_strings.append(self.allocator, self.method);
        self.path = try self.allocator.dupe(u8, req.path);
        try self.owned_strings.append(self.allocator, self.path);
        self.authority = try self.allocator.dupe(u8, req.authority);
        try self.owned_strings.append(self.allocator, self.authority);
        self.protocol = try self.allocator.dupe(u8, req.protocol);
        try self.owned_strings.append(self.allocator, self.protocol);
        self.body = try self.allocator.dupe(u8, req.body);
        try self.owned_strings.append(self.allocator, self.body);
        for (req.headers) |h| {
            const name = try self.allocator.alloc(u8, h.name.len);
            errdefer self.allocator.free(name);
            for (h.name, 0..) |ch, i| name[i] = std.ascii.toLower(ch);
            const value = try self.allocator.dupe(u8, h.value);
            try self.owned_strings.append(self.allocator, name);
            try self.owned_strings.append(self.allocator, value);
            try self.headers.append(self.allocator, .{ .name = name, .value = value });
        }
    }

    fn cleanupRequest(self: *Exchange) void {
        for (self.owned_strings.items) |s| self.allocator.free(s);
        self.owned_strings.deinit(self.allocator);
        self.headers.deinit(self.allocator);
    }

    fn setError(self: *Exchange, err: anyerror) void {
        if (self.err == null) self.err = err;
    }

    pub fn isDone(self: *const Exchange) bool {
        return self.done;
    }

    pub fn getError(self: *const Exchange) ?anyerror {
        return self.err;
    }

    pub fn isHead(self: *const Exchange) bool {
        return std.mem.eql(u8, self.method, "HEAD");
    }

    pub fn isTunnel(self: *const Exchange) bool {
        return self.protocol.len > 0;
    }

    /// 隧道上行待发字节（受 max_tunnel_out_buffered 约束）。
    pub fn pendingTunnelOut(self: *const Exchange) usize {
        return self.tunnel_tx.items.len - self.tunnel_tx_off;
    }

    fn queueTunnel(self: *Exchange, data: []const u8) !void {
        if (!self.isTunnel()) return error.NotTunnel;
        if (self.err != null or self.stream_done) return error.StreamClosed;
        if (self.tunnel_end_req) return error.StreamEnded;
        if (data.len == 0) return;
        if (data.len > max_tunnel_out_buffered -| self.pendingTunnelOut()) return error.BacklogFull;
        try self.tunnel_tx.appendSlice(self.allocator, data);
    }

    fn requestTunnelEnd(self: *Exchange) void {
        if (self.isTunnel()) self.tunnel_end_req = true;
    }

    pub fn pendingBuffered(self: *const Exchange) usize {
        return self.data_buf.items.len - self.data_off;
    }

    fn atBoundary(self: *const Exchange) bool {
        return self.parse_state == .frame_type and self.varint_len == 0;
    }

    fn feedStreamBytes(self: *Exchange, data: []const u8) void {
        if (self.err != null or self.stream_done) return;
        var off: usize = 0;
        while (off < data.len and self.err == null) {
            switch (self.parse_state) {
                .frame_type, .frame_len => {
                    if (self.varint_len >= self.varint_accum.len) {
                        self.setError(error.InvalidFrameHeader);
                        return;
                    }
                    self.varint_accum[self.varint_len] = data[off];
                    self.varint_len += 1;
                    off += 1;
                    const dv = server_mod.decodeVarInt(self.varint_accum[0..self.varint_len]) catch |err| switch (err) {
                        error.UnexpectedEof => continue,
                    };
                    self.varint_len = 0;
                    if (self.parse_state == .frame_type) {
                        self.frame_type = dv.val;
                        self.parse_state = .frame_len;
                    } else {
                        self.frame_remaining = dv.val;
                        if (self.frame_type == server_mod.FrameType.HEADERS) {
                            if (self.frame_remaining > max_header_frame_bytes) {
                                self.setError(error.HeaderTooLarge);
                                return;
                            }
                            if (self.headers_seen and self.trailers_seen) {
                                self.setError(error.TooManyHeadersFrames);
                                return;
                            }
                            self.headers_buf.clearRetainingCapacity();
                            self.parse_state = .headers_payload;
                        } else if (self.frame_type == server_mod.FrameType.DATA) {
                            if (!self.headers_seen) {
                                self.setError(error.BodyBeforeHeaders);
                                return;
                            }
                            if (self.trailers_seen) {
                                self.setError(error.InvalidFrameSequence);
                                return;
                            }
                            self.parse_state = .data_payload;
                        } else {
                            self.parse_state = .ignore_payload;
                        }
                    }
                },
                .headers_payload => {
                    if (self.frame_remaining == 0) {
                        self.finishHeadersFrame();
                        self.parse_state = .frame_type;
                        continue;
                    }
                    if (off >= data.len) break;
                    const avail: u64 = data.len - off;
                    const take: usize = @intCast(@min(self.frame_remaining, avail));
                    self.headers_buf.appendSlice(self.allocator, data[off .. off + take]) catch |err| {
                        self.setError(err);
                        return;
                    };
                    off += take;
                    self.frame_remaining -= take;
                    if (self.frame_remaining == 0) {
                        self.finishHeadersFrame();
                        self.parse_state = .frame_type;
                    }
                },
                .data_payload => {
                    if (self.frame_remaining == 0) {
                        self.parse_state = .frame_type;
                        continue;
                    }
                    if (off >= data.len) break;
                    const avail: u64 = data.len - off;
                    const take: usize = @intCast(@min(self.frame_remaining, avail));
                    self.data_buf.appendSlice(self.allocator, data[off .. off + take]) catch |err| {
                        self.setError(err);
                        return;
                    };
                    off += take;
                    self.frame_remaining -= take;
                    if (self.frame_remaining == 0) self.parse_state = .frame_type;
                },
                .ignore_payload => {
                    if (self.frame_remaining == 0) {
                        self.parse_state = .frame_type;
                        continue;
                    }
                    if (off >= data.len) break;
                    const avail: u64 = data.len - off;
                    const skip: usize = @intCast(@min(self.frame_remaining, avail));
                    off += skip;
                    self.frame_remaining -= skip;
                    if (self.frame_remaining == 0) self.parse_state = .frame_type;
                },
            }
        }
    }

    fn finishHeadersFrame(self: *Exchange) void {
        if (!self.headers_seen) {
            var resp: h3.ClientResponse = .{};
            qpack.decodeHeaders(self.headers_buf.items, &resp.headers, &resp.allocated_strings, self.allocator) catch |err| {
                resp.deinit(self.allocator);
                self.setError(err);
                return;
            };
            resp.status = validateH3ResponseHeaders(resp.headers.items, true) catch |err| {
                resp.deinit(self.allocator);
                self.setError(err);
                return;
            };
            // RFC 9220：2xx 响应表示隧道建立，此后按长连接处理，不再受请求超时限制。
            if (self.isTunnel() and resp.status >= 200 and resp.status < 300) self.deadline_ns = 0;
            self.headers_event = resp;
            self.headers_seen = true;
            self.headers_buf.clearRetainingCapacity();
            return;
        }
        if (!self.trailers_seen) {
            var tr: h3.ClientResponse = .{};
            qpack.decodeHeaders(self.headers_buf.items, &tr.trailers, &tr.allocated_strings, self.allocator) catch |err| {
                tr.deinit(self.allocator);
                self.setError(err);
                return;
            };
            _ = validateH3ResponseHeaders(tr.trailers.items, false) catch |err| {
                tr.deinit(self.allocator);
                self.setError(err);
                return;
            };
            self.trailers_event = tr;
            self.trailers_seen = true;
            self.headers_buf.clearRetainingCapacity();
            return;
        }
        self.setError(error.TooManyHeadersFrames);
    }

    /// 取下一个响应事件；无事件时返回 null。错误优先交付（failed），否则按
    /// headers → data → trailers → end 顺序。
    pub fn nextEvent(self: *Exchange) !?ResponseEvent {
        if (self.done) return null;
        if (self.err) |e| {
            if (!self.err_reported) {
                self.err_reported = true;
                self.done = true;
                return .{ .failed = e };
            }
            return null;
        }
        if (!self.headers_taken) {
            if (self.headers_event) |h| {
                self.headers_taken = true;
                self.headers_event = null;
                return .{ .headers = h };
            }
        }
        if (self.data_off < self.data_buf.items.len) {
            const pending = self.data_buf.items.len - self.data_off;
            const n = @min(pending, stream_event_chunk_max);
            const chunk = try self.allocator.dupe(u8, self.data_buf.items[self.data_off .. self.data_off + n]);
            self.data_off += n;
            if (self.data_off >= self.data_buf.items.len) {
                self.data_buf.clearRetainingCapacity();
                self.data_off = 0;
            }
            return .{ .data = chunk };
        }
        if (!self.trailers_taken) {
            if (self.trailers_event) |t| {
                self.trailers_taken = true;
                self.trailers_event = null;
                return .{ .trailers = t };
            }
        }
        if (self.stream_done) {
            if (!self.end_reported) {
                self.end_reported = true;
                self.done = true;
                return .end;
            }
        }
        return null;
    }

    fn destroy(self: *Exchange) void {
        self.cleanupRequest();
        self.headers_buf.deinit(self.allocator);
        if (self.headers_event) |*h| h.deinit(self.allocator);
        if (self.trailers_event) |*t| t.deinit(self.allocator);
        self.data_buf.deinit(self.allocator);
        self.tunnel_tx.deinit(self.allocator);
        self.tunnel_frame_buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }
};

/// 可复用 QUIC 会话：同一连接承载多流 HTTP/3 请求。
pub const Session = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    fd: i32 = -1,
    crypto: crypto_provider.DefaultCryptoProvider,
    tls: client_tls_mod.QuicClientTls,
    conn: ?*NativeConnection = null,
    handshake_done: bool = false,
    /// 收到过 1-RTT CRYPTO（如 NewSessionTicket），供后续会话恢复使用。
    post_handshake_crypto_seen: bool = false,
    closed: bool = false,
    ctrl_sent: bool = false,
    remote_family: trait.AddrFamily = .ipv4,
    remote_ip4: u32 = 0,
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    remote_port: u16 = 0,
    server_name: []const u8 = "",
    exchanges: std.ArrayListUnmanaged(*Exchange) = .empty,
    idle_since_ns: u64 = 0,
    ticket_synced_seq: u32 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        ip4: u32,
        port: u16,
        server_name: []const u8,
        verify_tls: bool,
        ca_file: ?[]const u8,
        client_auth: ?client_tls_mod.ClientAuth,
        now_ns: u64,
    ) !*Session {
        return initWithTicket(allocator, ip4, port, server_name, verify_tls, ca_file, client_auth, now_ns, null);
    }

    /// 使用调用方缓存的会话票据发起握手（命中则走 PSK 恢复）。
    pub fn initWithTicket(
        allocator: std.mem.Allocator,
        ip4: u32,
        port: u16,
        server_name: []const u8,
        verify_tls: bool,
        ca_file: ?[]const u8,
        client_auth: ?client_tls_mod.ClientAuth,
        now_ns: u64,
        initial_ticket: ?client_tls_mod.SessionTicket,
    ) !*Session {
        return initWithTarget(allocator, .ipv4, ip4, [_]u8{0} ** 16, port, server_name, verify_tls, ca_file, client_auth, now_ns, initial_ticket);
    }

    /// 指定 IPv4/IPv6 目标地址与可选会话票据。
    pub fn initWithTarget(
        allocator: std.mem.Allocator,
        family: trait.AddrFamily,
        ip4: u32,
        ip6: [16]u8,
        port: u16,
        server_name: []const u8,
        verify_tls: bool,
        ca_file: ?[]const u8,
        client_auth: ?client_tls_mod.ClientAuth,
        now_ns: u64,
        initial_ticket: ?client_tls_mod.SessionTicket,
    ) !*Session {
        const self = try allocator.create(Session);
        errdefer allocator.destroy(self);
        const io = std.Io.Threaded.global_single_threaded.io();
        self.* = .{
            .allocator = allocator,
            .io = io,
            .crypto = crypto_provider.DefaultCryptoProvider.init(allocator),
            .tls = try client_tls_mod.QuicClientTls.init(io, allocator, ca_file, verify_tls),
            .remote_family = family,
            .remote_ip4 = ip4,
            .remote_ip6 = ip6,
            .remote_port = port,
            .server_name = server_name,
        };
        self.tls.client_auth = client_auth;
        self.tls.session_ticket = initial_ticket;
        if (initial_ticket) |t| self.tls.enable_early_data = t.max_early_data > 0;

        const af: u16 = if (family == .ipv6) linux.AF.INET6 else linux.AF.INET;
        const rc = linux.socket(af, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SocketCreateFailed;
        self.fd = @intCast(rc);
        errdefer self.closeFd();
        if (family == .ipv6) {
            var sin6 = std.posix.sockaddr.in6{
                .family = std.posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, port),
                .flowinfo = 0,
                .addr = ip6,
                .scope_id = 0,
            };
            const cr = linux.connect(self.fd, @ptrCast(&sin6), @sizeOf(std.posix.sockaddr.in6));
            if (linux.errno(cr) != .SUCCESS) return error.SocketConnectFailed;
        } else {
            var sin: linux.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, ip4),
                .zero = [_]u8{0} ** 8,
            };
            const cr = linux.connect(self.fd, @ptrCast(&sin), @sizeOf(linux.sockaddr.in));
            if (linux.errno(cr) != .SUCCESS) return error.SocketConnectFailed;
        }

        var dcid_bytes: [8]u8 = undefined;
        var scid_bytes: [8]u8 = undefined;
        try client_tls_mod.fillRandom(&dcid_bytes);
        try client_tls_mod.fillRandom(&scid_bytes);
        const dcid = ConnectionId.init(&dcid_bytes);
        const scid = ConnectionId.init(&scid_bytes);

        self.tls.alpn = "h3";
        self.tls.peer_name = server_name;

        self.conn = try NativeConnection.initClient(
            allocator,
            scid,
            dcid,
            RemoteAddr{ .ip = ip4, .ip6 = ip6, .port = port, .family = family },
            self.crypto.provider(),
            .{
                .ctx = self,
                .on_crypto_data = onCryptoData,
                .on_stream_data = onStreamData,
                .on_handshake_done = onHandshakeDone,
                .on_close = onClose,
            },
            now_ns,
            .cubic,
        );
        errdefer {
            self.conn.?.deinit();
            self.conn = null;
        }

        var tp_buf: [256]u8 = undefined;
        const tp_bytes = try transport_params.encodeClient(&tp_buf, .{}, scid);
        var ch_buf: [4096]u8 = undefined; // allow-hardcoded: ClientHello 缓冲
        const ch_len = try self.tls.buildClientHello(&ch_buf, server_name, tp_bytes);
        if (self.tls.early_data_offered) {
            try self.conn.?.installEarlyKeys(self.tls.early_tx.key, self.tls.early_tx.iv, self.tls.early_tx.hp);
        }
        try self.conn.?.submitCryptoData(.initial, ch_buf[0..ch_len]);
        self.conn.?.postTxFlush();
        if (self.tls.early_data_offered) {
            self.startControlStreams() catch |err| {
                std.log.debug("early H3 control streams failed: {}", .{err});
            };
        }
        return self;
    }

    /// 有新票据时返回副本（每次票据更新仅返回一次），供 worker 缓存复用。
    pub fn pollTicket(self: *Session) ?client_tls_mod.SessionTicket {
        if (!self.tls.resumption_ready) return null;
        const seq = self.tls.ticket_seq;
        if (seq == self.ticket_synced_seq) return null;
        const t = self.tls.session_ticket orelse return null;
        self.ticket_synced_seq = seq;
        return t;
    }

    pub fn matches(self: *const Session, ip4: u32, port: u16, server_name: []const u8) bool {
        return self.remote_family == .ipv4 and self.remote_ip4 == ip4 and self.remote_port == port and std.mem.eql(u8, self.server_name, server_name);
    }

    /// 按地址族 + 地址 + 端口 + SNI 匹配会话。
    pub fn matchesTarget(self: *const Session, family: trait.AddrFamily, ip4: u32, ip6: [16]u8, port: u16, server_name: []const u8) bool {
        if (self.remote_family != family or self.remote_port != port or !std.mem.eql(u8, self.server_name, server_name)) return false;
        return switch (family) {
            .ipv4 => self.remote_ip4 == ip4,
            .ipv6 => std.mem.eql(u8, &self.remote_ip6, &ip6),
        };
    }

    pub fn isClosed(self: *const Session) bool {
        return self.closed;
    }

    pub fn activeCount(self: *const Session) usize {
        return self.exchanges.items.len;
    }

    pub fn idleSince(self: *const Session) ?u64 {
        if (self.exchanges.items.len != 0 or self.idle_since_ns == 0) return null;
        return self.idle_since_ns;
    }

    /// 提交一个 HTTP/3 请求；握手完成后自动开流发送。返回的 Exchange 由调用方在
    /// 取完事件后调用 releaseExchange 释放。
    pub fn submit(self: *Session, req: Request, timeout_ns: u64, now_ns: u64) !*Exchange {
        if (self.closed) return error.ConnectionClosed;
        const ex = try Exchange.create(self.allocator, req, now_ns + timeout_ns);
        errdefer ex.destroy();
        try self.exchanges.append(self.allocator, ex);
        self.idle_since_ns = 0;
        if (self.handshake_done and self.ctrl_sent) {
            self.startExchange(ex) catch |err| switch (err) {
                error.WouldBlock => {},
                else => ex.setError(err),
            };
        }
        return ex;
    }

    /// 隧道上行：追加上行字节到 Exchange 待发队列（由 service 按流控/帧上限冲刷）。
    pub fn queueTunnelData(self: *Session, ex: *Exchange, data: []const u8) !void {
        if (self.closed) return error.ConnectionClosed;
        try ex.queueTunnel(data);
        self.idle_since_ns = 0;
    }

    /// 隧道上行半关闭：待发字节冲完后在请求流发送 FIN。
    pub fn queueTunnelEnd(self: *Session, ex: *Exchange) void {
        ex.requestTunnelEnd();
        self.idle_since_ns = 0;
    }

    pub fn releaseExchange(self: *Session, ex: *Exchange) void {
        // 未正常收到响应结束（下游取消/超时/链路回收）时取消上游流：
        // STOP_SENDING 请求服务端停止响应，RESET_STREAM 按 H3_REQUEST_CANCELLED 复位发送侧。
        const should_abort = ex.started and ex.sid >= 0 and !ex.stream_done and !self.closed;
        // 隧道上游已正常结束响应：若请求侧尚未 FIN，则补发 FIN 关闭双向流。
        const need_tunnel_fin = ex.isTunnel() and ex.started and ex.sid >= 0 and ex.stream_done and
            ex.err == null and !ex.tunnel_end_sent and !self.closed;
        if (should_abort) {
            if (self.conn) |conn| {
                conn.sendStopSending(ex.sid, h3_request_cancelled) catch |err| {
                    std.log.debug("H3-up: 发送 STOP_SENDING 失败 sid={}: {s}", .{ ex.sid, @errorName(err) });
                };
                conn.resetLocalStream(ex.sid, h3_request_cancelled) catch |err| {
                    std.log.debug("H3-up: 发送 RESET_STREAM 失败 sid={}: {s}", .{ ex.sid, @errorName(err) });
                };
                conn.postTxFlush();
            }
        } else if (need_tunnel_fin) {
            if (self.conn) |conn| {
                conn.sendStreamData(ex.sid, &.{}, true) catch |err| {
                    std.log.debug("H3-up: 隧道请求侧 FIN 失败 sid={}: {s}", .{ ex.sid, @errorName(err) });
                };
                conn.postTxFlush();
            }
        }
        for (self.exchanges.items, 0..) |item, i| {
            if (item == ex) {
                self.exchanges.items[i] = self.exchanges.items[self.exchanges.items.len - 1];
                self.exchanges.items.len -= 1;
                break;
            }
        }
        ex.destroy();
    }

    fn hasBackpressure(self: *const Session) bool {
        for (self.exchanges.items) |ex| {
            if (ex.pendingBuffered() >= max_stream_buffered_bytes) return true;
        }
        return false;
    }

    fn closeFd(self: *Session) void {
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
    }

    fn failAll(self: *Session, err: anyerror) void {
        for (self.exchanges.items) |ex| ex.setError(err);
    }

    fn markClosed(self: *Session, err: anyerror) void {
        self.closed = true;
        self.closeFd();
        self.failAll(err);
    }

    pub fn destroy(self: *Session) void {
        for (self.exchanges.items) |ex| ex.destroy();
        self.exchanges.deinit(self.allocator);
        self.closeFd();
        if (self.conn) |c| {
            c.deinit();
            self.conn = null;
        }
        self.allocator.destroy(self);
    }

    fn findExchange(self: *Session, stream_id: i64) ?*Exchange {
        for (self.exchanges.items) |ex| {
            if (ex.sid == stream_id) return ex;
        }
        return null;
    }

    fn flushPendingTx(self: *Session, conn: *NativeConnection, now_ns: u64) void {
        while (conn.peekPendingTx()) |pkt| {
            const sent = linux.sendto(self.fd, pkt.data[0..pkt.len].ptr, pkt.len, 0, null, 0);
            if (linux.errno(sent) != .SUCCESS) break;
            conn.consumePendingTxAt(now_ns);
        }
        conn.postTxFlush();
    }

    /// 每轮驱动：超时检查、握手后开流、重传定时器、发送待发数据报、收包。
    pub fn service(self: *Session, now_ns: u64) void {
        if (self.closed) {
            self.failAll(error.ConnectionClosed);
            return;
        }
        const conn = self.conn orelse return;
        if (conn.recoveryDeadline()) |deadline| {
            if (now_ns >= deadline) conn.handleTimeout(now_ns);
        }
        self.flushPendingTx(conn, now_ns);

        // 响应暂存超过上限时暂停收包，等待调用方消费事件（QUIC 流控/重传兜底）。
        if (!self.hasBackpressure()) {
            var buf: [2048]u8 = undefined; // allow-hardcoded: UDP 读缓冲
            while (true) {
                const received = linux.recvfrom(self.fd, &buf, buf.len, 0, null, null);
                switch (linux.errno(received)) {
                    .SUCCESS => {
                        const n: usize = @intCast(received);
                        if (n == 0) continue;
                        conn.ingestDatagram(buf[0..n], now_ns) catch |err| switch (err) {
                            error.AuthenticationFailed, error.KeyNotAvailable => {},
                            else => {
                                self.markClosed(err);
                                return;
                            },
                        };
                    },
                    .INTR => continue,
                    .AGAIN => break,
                    else => {
                        self.markClosed(error.SocketRecvFailed);
                        return;
                    },
                }
            }
        }
        if (self.closed) {
            self.failAll(error.ConnectionClosed);
            return;
        }
        // 先排空握手/ACK 队列，避免紧接着的控制流与请求撞上 MAX_PENDING_TX 上限。
        self.flushPendingTx(conn, now_ns);
        if ((self.handshake_done or self.canSendEarly()) and !self.ctrl_sent) {
            self.startControlStreams() catch |err| {
                self.markClosed(err);
                return;
            };
        }
        var tunnel_progressed = false;
        for (self.exchanges.items) |ex| {
            if (ex.done or ex.err != null) continue;
            if (ex.deadline_ns != 0 and now_ns >= ex.deadline_ns) {
                ex.setError(error.Timeout);
                continue;
            }
            if (!ex.started and (self.handshake_done or self.canSendEarly()) and self.ctrl_sent) {
                self.startExchange(ex) catch |err| switch (err) {
                    error.WouldBlock => {}, // 队列暂满：下轮重试，不把请求判死
                    else => ex.setError(err),
                };
            }
            if (ex.started and ex.isTunnel() and
                (ex.pendingTunnelOut() > 0 or (ex.tunnel_end_req and !ex.tunnel_end_sent)))
            {
                if (self.flushTunnelTx(conn, ex)) tunnel_progressed = true;
            }
        }
        if (tunnel_progressed) {
            // 本轮流控释放/新入队的 DATA → 立即发出 UDP 数据报，避免等待下一轮节拍。
            while (conn.peekPendingTx()) |pkt| {
                const sent = linux.sendto(self.fd, pkt.data[0..pkt.len].ptr, pkt.len, 0, null, 0);
                if (linux.errno(sent) != .SUCCESS) break;
                conn.consumePendingTxAt(now_ns);
            }
            conn.postTxFlush();
        }
        if (self.exchanges.items.len > 0) {
            self.idle_since_ns = 0;
        } else if (self.idle_since_ns == 0) {
            self.idle_since_ns = now_ns;
        }
    }

    fn canSendEarly(self: *const Session) bool {
        const conn = self.conn orelse return false;
        return self.tls.early_data_offered and conn.earlyDataReady();
    }

    fn startControlStreams(self: *Session) !void {
        const conn = self.conn orelse return error.NotConnected;
        var hc = h3.HttpClient3.init(self.allocator);
        var ctrl: std.ArrayListUnmanaged(u8) = .empty;
        defer ctrl.deinit(self.allocator);
        try hc.encodeControlStreamInit(&ctrl);
        var enc: std.ArrayListUnmanaged(u8) = .empty;
        defer enc.deinit(self.allocator);
        try hc.encodeQpackStreamInit(server_mod.StreamType.QPACK_ENCODER, &enc);
        var dec: std.ArrayListUnmanaged(u8) = .empty;
        defer dec.deinit(self.allocator);
        try hc.encodeQpackStreamInit(server_mod.StreamType.QPACK_DECODER, &dec);

        const ctrl_sid = try conn.openUniStream();
        try conn.sendStreamData(ctrl_sid, ctrl.items, false);
        const enc_sid = try conn.openUniStream();
        try conn.sendStreamData(enc_sid, enc.items, false);
        const dec_sid = try conn.openUniStream();
        try conn.sendStreamData(dec_sid, dec.items, false);
        conn.postTxFlush();
        self.ctrl_sent = true;
    }

    fn startExchange(self: *Session, ex: *Exchange) !void {
        if (ex.started) return;
        const conn = self.conn orelse return error.NotConnected;
        const sid = try conn.openBidiStream();
        ex.sid = sid;
        const tunnel = ex.isTunnel();
        var hc = h3.HttpClient3.init(self.allocator);
        var wire: std.ArrayListUnmanaged(u8) = .empty;
        defer wire.deinit(self.allocator);
        try hc.encodeRequest(.{
            .method = ex.method,
            .path = ex.path,
            .scheme = "https",
            .authority = ex.authority,
            .protocol = ex.protocol,
            .headers = ex.headers.items,
            .body = if (tunnel) &.{} else ex.body,
        }, &wire);
        // RFC 9220 隧道请求流保持打开（不置 END_STREAM），后续 DATA/FIN 由隧道泵驱动。
        try conn.sendStreamData(sid, wire.items, !tunnel);
        conn.postTxFlush();
        ex.started = true;
    }

    fn flushTunnelTx(self: *Session, conn: *NativeConnection, ex: *Exchange) bool {
        var progressed = false;
        while (ex.err == null and !ex.stream_done and ex.pendingTunnelOut() > 0) {
            const pending = ex.tunnel_tx.items[ex.tunnel_tx_off..];
            const take = @min(pending.len, max_tunnel_data_chunk);
            ex.tunnel_frame_buf.clearRetainingCapacity();
            server_mod.encodeFrame(server_mod.FrameType.DATA, pending[0..take], &ex.tunnel_frame_buf, self.allocator) catch |err| {
                ex.setError(err);
                break;
            };
            conn.sendStreamData(ex.sid, ex.tunnel_frame_buf.items, false) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    ex.setError(err);
                    return progressed;
                },
            };
            ex.tunnel_tx_off += take;
            progressed = true;
        }
        if (ex.tunnel_tx_off >= ex.tunnel_tx.items.len and ex.tunnel_tx.items.len > 0) {
            ex.tunnel_tx.clearRetainingCapacity();
            ex.tunnel_tx_off = 0;
        }
        if (ex.err == null and !ex.stream_done and ex.tunnel_end_req and !ex.tunnel_end_sent and ex.pendingTunnelOut() == 0) {
            conn.sendStreamData(ex.sid, &.{}, true) catch |err| switch (err) {
                error.WouldBlock => return progressed,
                else => {
                    ex.setError(err);
                    return progressed;
                },
            };
            ex.tunnel_end_sent = true;
            progressed = true;
        }
        if (progressed) conn.postTxFlush();
        return progressed;
    }

    fn onCryptoData(ctx_ptr: ?*anyopaque, conn: *NativeConnection, level: CryptoLevel, data: []const u8) anyerror!void {
        const self: *Session = @ptrCast(@alignCast(ctx_ptr orelse return));
        switch (level) {
            .initial => {
                try self.tls.processServerHello(data);
                try conn.installHandshakeKeys(
                    self.tls.hs_rx.key,
                    self.tls.hs_rx.iv,
                    self.tls.hs_rx.hp,
                    self.tls.hs_tx.key,
                    self.tls.hs_tx.iv,
                    self.tls.hs_tx.hp,
                );
            },
            .handshake => {
                const client_finished = self.tls.processHandshakeFlight(data) catch |err| switch (err) {
                    error.ServerFinishedNotFound => return,
                    else => return err,
                };
                if (self.tls.server_transport_params) |params| {
                    conn.applyPeerTransportParams(try transport_params.decodeServer(self.allocator, params));
                }
                try conn.submitCryptoData(.handshake, client_finished);
                if (!self.tls.early_data_accepted) conn.onEarlyDataRejected();
                try conn.installAppKeys(
                    self.tls.s_ap_traffic,
                    self.tls.c_ap_traffic,
                    self.tls.app_rx.key,
                    self.tls.app_rx.iv,
                    self.tls.app_rx.hp,
                    self.tls.app_tx.key,
                    self.tls.app_tx.iv,
                    self.tls.app_tx.hp,
                );
            },
            .application => {
                // 后握手 CRYPTO（NewSessionTicket 等）：解析并缓存票据，失败不杀连接。
                self.tls.processPostHandshakeCrypto(data) catch |err| {
                    std.log.debug("post-handshake crypto ignored: {}", .{err});
                };
                self.post_handshake_crypto_seen = true;
            },
        }
    }

    fn onStreamData(ctx_ptr: ?*anyopaque, _: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) anyerror!void {
        const self: *Session = @ptrCast(@alignCast(ctx_ptr orelse return));
        const ex = self.findExchange(stream_id) orelse return;
        if (ex.stream_done or ex.err != null) return;
        ex.feedStreamBytes(data);
        if (ex.err != null) return;
        if (fin) {
            if (!ex.atBoundary()) {
                ex.setError(error.IncompleteFrame);
            } else {
                ex.stream_done = true;
            }
        }
    }

    fn onHandshakeDone(ctx_ptr: ?*anyopaque, _: *NativeConnection) void {
        const self: *Session = @ptrCast(@alignCast(ctx_ptr orelse return));
        self.handshake_done = true;
    }

    fn onClose(ctx_ptr: ?*anyopaque, _: *NativeConnection) void {
        const self: *Session = @ptrCast(@alignCast(ctx_ptr orelse return));
        self.closed = true;
    }
};

test "upstream_client: tunnel exchange clears deadline on 2xx and queues egress" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const ex = try Exchange.create(alloc, .{
        .method = "CONNECT",
        .path = "/ws",
        .authority = "up.test",
        .protocol = "websocket",
    }, 12345);
    defer ex.destroy();
    try testing.expect(ex.isTunnel());
    try testing.expectEqual(@as(u64, 12345), ex.deadline_ns);

    const fields = [_]qpack.Header{
        .{ .name = ":status", .value = "200" },
        .{ .name = "sec-websocket-protocol", .value = "chat" },
    };
    var block: std.ArrayListUnmanaged(u8) = .empty;
    defer block.deinit(alloc);
    try qpack.encodeHeaders(&fields, &block, alloc);
    var wire: std.ArrayListUnmanaged(u8) = .empty;
    defer wire.deinit(alloc);
    try server_mod.encodeFrame(server_mod.FrameType.HEADERS, block.items, &wire, alloc);
    ex.feedStreamBytes(wire.items);
    const ev = (try ex.nextEvent()).?;
    var resp = ev.headers;
    defer resp.deinit(alloc);
    try testing.expectEqual(@as(u16, 200), resp.status);
    // RFC 9220 2xx 后隧道转为长连接：清除请求超时截止时间。
    try testing.expectEqual(@as(u64, 0), ex.deadline_ns);

    try ex.queueTunnel("ping");
    try testing.expectEqual(@as(usize, 4), ex.pendingTunnelOut());
    ex.requestTunnelEnd();
    try testing.expect(ex.tunnel_end_req);
}

/// 单请求兼容包装：内部使用独立 Session 承载一个 Exchange，并把流式事件聚合成
/// ClientResponse（供健康检查等调用方使用）。
pub const Client = struct {
    allocator: std.mem.Allocator,
    session: *Session,
    exchange: *Exchange,
    response: ?h3.ClientResponse = null,
    err: ?anyerror = null,
    done: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        ip4: u32,
        port: u16,
        server_name: []const u8,
        verify_tls: bool,
        ca_file: ?[]const u8,
        client_auth: ?client_tls_mod.ClientAuth,
        timeout_ns: u64,
        now_ns: u64,
        req: Request,
    ) !*Client {
        return initTarget(allocator, .ipv4, ip4, [_]u8{0} ** 16, port, server_name, verify_tls, ca_file, client_auth, timeout_ns, now_ns, req);
    }

    pub fn initTarget(
        allocator: std.mem.Allocator,
        family: trait.AddrFamily,
        ip4: u32,
        ip6: [16]u8,
        port: u16,
        server_name: []const u8,
        verify_tls: bool,
        ca_file: ?[]const u8,
        client_auth: ?client_tls_mod.ClientAuth,
        timeout_ns: u64,
        now_ns: u64,
        req: Request,
    ) !*Client {
        const session = try Session.initWithTarget(allocator, family, ip4, ip6, port, server_name, verify_tls, ca_file, client_auth, now_ns, null);
        errdefer session.destroy();
        const exchange = try session.submit(req, timeout_ns, now_ns);
        errdefer session.releaseExchange(exchange);
        const self = try allocator.create(Client);
        self.* = .{ .allocator = allocator, .session = session, .exchange = exchange };
        return self;
    }

    pub fn service(self: *Client, now_ns: u64) void {
        self.session.service(now_ns);
        self.drainEvents();
    }

    fn drainEvents(self: *Client) void {
        while (!self.done) {
            const maybe = self.exchange.nextEvent() catch |err| {
                self.err = err;
                self.done = true;
                break;
            };
            const ev = maybe orelse break;
            switch (ev) {
                .headers => |resp| {
                    if (self.response) |*old| old.deinit(self.allocator);
                    self.response = resp;
                },
                .data => |chunk| {
                    if (self.response) |*r| {
                        r.body.appendSlice(self.allocator, chunk) catch |err| {
                            self.err = err;
                            self.done = true;
                            self.allocator.free(chunk);
                            break;
                        };
                    }
                    self.allocator.free(chunk);
                },
                .trailers => |tr_in| {
                    var tr = tr_in;
                    if (self.response) |*r| {
                        var moved = false;
                        reserve: {
                            r.trailers.ensureUnusedCapacity(self.allocator, tr.trailers.items.len) catch |err| {
                                self.err = err;
                                self.done = true;
                                break :reserve;
                            };
                            r.allocated_strings.ensureUnusedCapacity(self.allocator, tr.allocated_strings.items.len) catch |err| {
                                self.err = err;
                                self.done = true;
                                break :reserve;
                            };
                            for (tr.trailers.items) |h| {
                                r.trailers.appendAssumeCapacity(.{ .name = h.name, .value = h.value });
                            }
                            for (tr.allocated_strings.items) |s| {
                                r.allocated_strings.appendAssumeCapacity(s);
                            }
                            moved = true;
                        }
                        if (moved) {
                            // 所有权已转交 response，清空避免 tr.deinit 重复释放。
                            tr.trailers.clearRetainingCapacity();
                            tr.allocated_strings.clearRetainingCapacity();
                        }
                    }
                    tr.deinit(self.allocator);
                },
                .end => {
                    self.done = true;
                },
                .failed => |err| {
                    self.err = err;
                    self.done = true;
                },
            }
        }
    }

    pub fn isDone(self: *const Client) bool {
        return self.done;
    }

    pub fn getError(self: *const Client) ?anyerror {
        return self.err;
    }

    pub fn takeResponse(self: *Client) ?h3.ClientResponse {
        const r = self.response orelse return null;
        self.response = null;
        return r;
    }

    pub fn destroy(self: *Client) void {
        if (self.response) |*r| r.deinit(self.allocator);
        self.response = null;
        self.session.releaseExchange(self.exchange);
        self.session.destroy();
        self.allocator.destroy(self);
    }
};
