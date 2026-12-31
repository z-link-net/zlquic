//! RFC 9114 HTTP/3 服务端请求与响应编解码。
// RFC 9114 HTTP/3 基础帧解包与服务端请求/响应编解码器
const std = @import("std");
const qpack = @import("qpack.zig");
pub const Header = qpack.Header;

// 低层帧/varint/SETTINGS 编解码统一由 server_frames.zig 提供并在此重新导出。
pub const FrameType = @import("server_frames.zig").FrameType;
pub const StreamType = @import("server_frames.zig").StreamType;
pub const SettingId = @import("server_frames.zig").SettingId;
pub const Setting = @import("server_frames.zig").Setting;
pub const SETTINGS_MAX_HEADER_LIST_SIZE = @import("server_frames.zig").SETTINGS_MAX_HEADER_LIST_SIZE;
pub const MAX_FRAME_PAYLOAD = @import("server_frames.zig").MAX_FRAME_PAYLOAD;

/// RFC 9218 / 控制流映射表硬上限，防止对端无限 PRIORITY_UPDATE 造成内存耗尽。
pub const max_priority_entries: usize = 1024;
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY = @import("server_frames.zig").SETTINGS_QPACK_MAX_TABLE_CAPACITY;
pub const SETTINGS_QPACK_BLOCKED_STREAMS = @import("server_frames.zig").SETTINGS_QPACK_BLOCKED_STREAMS;
pub const encodeVarInt = @import("server_frames.zig").encodeVarInt;
pub const DecodedVarInt = @import("server_frames.zig").DecodedVarInt;
pub const decodeVarInt = @import("server_frames.zig").decodeVarInt;
pub const DecodedFrame = @import("server_frames.zig").DecodedFrame;
pub const decodeFrame = @import("server_frames.zig").decodeFrame;
pub const encodeFrame = @import("server_frames.zig").encodeFrame;
pub const encodeSettingsFrame = @import("server_frames.zig").encodeSettingsFrame;
pub const decodeSettingsFrame = @import("server_frames.zig").decodeSettingsFrame;
pub const PeerSettings = @import("server_frames.zig").PeerSettings;

// 控制流与优先级帧编解码由 server_control.zig 提供并在此重新导出。
pub const GoAwayInfo = @import("server_control.zig").GoAwayInfo;
pub const parseGoAway = @import("server_control.zig").parseGoAway;
pub const PriorityField = @import("server_control.zig").PriorityField;
pub const parsePriorityUpdate = @import("server_control.zig").parsePriorityUpdate;
pub const parsePriorityFieldValue = @import("server_control.zig").parsePriorityFieldValue;
pub const encodePriorityUpdate = @import("server_control.zig").encodePriorityUpdate;
pub const ControlParseResult = @import("server_control.zig").ControlParseResult;
pub const parsePeerControlStream = @import("server_control.zig").parsePeerControlStream;
pub const QPACK_ENCODER_STREAM_INIT = @import("server_control.zig").QPACK_ENCODER_STREAM_INIT;
pub const QPACK_DECODER_STREAM_INIT = @import("server_control.zig").QPACK_DECODER_STREAM_INIT;
pub const encodeControlStreamInit = @import("server_control.zig").encodeControlStreamInit;
pub const encodeControlStreamInitForServer = @import("server_control.zig").encodeControlStreamInitForServer;
pub const encodeControlStreamInitWithDyn = @import("server_control.zig").encodeControlStreamInitWithDyn;
pub const encodeGoaway = @import("server_control.zig").encodeGoaway;

pub const DEFAULT_ALT_SVC: []const u8 = "h3=\":8443\"; ma=86400";
/// 整请求体的显式上限：跨帧累计在此收口，不再只依赖流控兜底。超限立即判畸形
/// 回 400（属"已经太多"而非"还没收完"，绝不能再等后续帧攒得更多）。
pub const MAX_REQUEST_BODY: usize = 1 << 20;

/// 单个请求头块（含 trailers）的条目数硬上限。64KB 体积上限本身允许出现上万条
/// 2 字节头部，逐条 append 会让单个请求的解析成本与内存放大失控；真实客户端
/// （含 gRPC / mTLS 场景）远低于此值。
pub const MAX_HEADER_COUNT: usize = 256;

pub const Request = struct {
    method: []const u8 = "GET",
    path: []const u8 = "/",
    scheme: []const u8 = "https",
    authority: []const u8 = "",
    /// RFC 9220 扩展 CONNECT 的 `:protocol` 值；空串表示未携带。
    protocol: []const u8 = "",
    /// 仅 HEADERS 前缀派发（隧道握手）时记录首个 HEADERS 帧的字节长度。
    head_len: usize = 0,
    headers: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 },
    /// 尾部头部帧（DATA 之后的第二个 HEADERS）。解码出的字符串与 headers 共用
    /// allocated_strings 所有权，因此 deinit 无需额外释放路径。
    trailers: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 },
    allocated_strings: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },
    body: []const u8 = &.{},
    /// 对端 IPv4（网络序：`s_addr` 内存字节按 native u32 读，与 zlcore PeerAddr.ip4 /
    /// firewall 黑名单口径一致）。0 表示未知。由引擎在连接级回填（parseRequest 不感知），
    /// 供应用层 firewall / per-IP guard 做 L3/L4 身份裁决。默认值保证既有字面量向后兼容。
    peer_ip4: u32 = 0,
    peer_known: bool = false,
    /// 对端 IPv6（16 字节网络序，仅 peer_is_v6=true 时有效）。
    peer_ip6: [16]u8 = [_]u8{0} ** 16,
    peer_is_v6: bool = false,
    /// 下游连接服务端 CID（异步代理响应回写用；len=0 表示未知）。
    conn_cid: [20]u8 = [_]u8{0} ** 20,
    conn_cid_len: u8 = 0,
    /// 请求所在客户端双向流 ID（异步代理响应回写用）。
    stream_id: i64 = 0,

    pub fn deinit(self: *Request, allocator: std.mem.Allocator) void {
        for (self.allocated_strings.items) |s| {
            allocator.free(s);
        }
        self.allocated_strings.deinit(allocator);
        self.headers.deinit(allocator);
        self.trailers.deinit(allocator);
    }
};

pub const Response = struct {
    status: u16 = 200,
    headers: []const Header = &.{},
    body: []const u8 = &.{},
    /// body 指向稳定内存（静态 mmap）：大响应可只编码 HEADERS，body 由发送侧分片借用。
    body_stable: bool = false,
    /// 业务层将异步写回响应（如下游 H3 流级代理）：引擎本次不编码/入队响应，
    /// 由业务层随后调用 QuicEngineV2.http3Respond 分片或整段写回 H3 响应字节。
    deferred: bool = false,
    /// 本流按 RFC 9220 扩展 CONNECT 建立双向字节隧道：派发后客户端 DATA 负载
    /// 经调度器的 tunnel 回调增量交付业务层，业务层可继续分片写回响应。
    tunnel: bool = false,
};

/// 预编码标准 HTTP/3 响应模板（仿照 HTTP/1.1 / HTTP/2 静态模板机制）
/// 绕过运行时动态 QPACK 线性扫描（99 条静态表遍历）、varint 编码与堆分配
pub const ResponseTemplate = struct {
    /// 默认端口（8443）下的 alt-svc 值；其他端口见 PortTemplates。
    pub const ALT_SVC_STR = "h3=\":8443\"; ma=86400; persist=1";
    const HEADERS_200_PREFIX = [_]u8{ 0x01, 0x26, 0x00, 0x00, 0xd9, 0xf5, 0x5f, 0x44, 0x1f };
    const HEADERS_404_PREFIX = [_]u8{ 0x01, 0x26, 0x00, 0x00, 0xdb, 0xf5, 0x5f, 0x44, 0x1f };

    /// 预编码的 200 OK 默认头部 HEADERS 帧（含 :status: 200, content-type: text/plain, alt-svc）
    /// QPACK 负载 40 字节，帧头 2 字节（type=0x01, len=0x28），总计 42 字节
    pub const HEADERS_200_DEFAULT: []const u8 = (HEADERS_200_PREFIX ++ ALT_SVC_STR.*)[0..];

    /// 预编码的 404 Not Found 默认头部 HEADERS 帧
    pub const HEADERS_404_DEFAULT: []const u8 = (HEADERS_404_PREFIX ++ ALT_SVC_STR.*)[0..];

    /// 完整预生成的 "/" 路径 200 OK 响应报文（HEADERS 帧 + "Hello Final" DATA 帧）
    pub const ROOT_200_FINAL: []const u8 = (HEADERS_200_PREFIX ++ ALT_SVC_STR.* ++ [_]u8{ 0x00, 0x0b } ++ "Hello Final".*)[0..];

    /// 完整预生成的 "/api/status" 路径 200 OK 响应报文（HEADERS 帧 + "UP-AND-OK" DATA 帧）
    pub const STATUS_200_FINAL: []const u8 = (HEADERS_200_PREFIX ++ ALT_SVC_STR.* ++ [_]u8{ 0x00, 0x09 } ++ "UP-AND-OK".*)[0..];

    /// 完整预生成的 404 Not Found 响应报文（HEADERS 帧 + "Not Found" DATA 帧）
    pub const NOT_FOUND_404_FINAL: []const u8 = (HEADERS_404_PREFIX ++ ALT_SVC_STR.* ++ [_]u8{ 0x00, 0x09 } ++ "Not Found".*)[0..];
};

/// 判断响应头是否命中默认头部模板（默认端口 8443 语义，向后兼容入口）。
pub fn isDefaultHeaders(headers: []const Header) bool {
    return isDefaultHeadersForPort(headers, ResponseTemplate.ALT_SVC_STR);
}

/// 端口感知版本：alt-svc 必须 **名字与值全等** 才算命中模板。
///
/// 旧实现只比 name 不比 value，导致调用方按真实端口算好的 alt-svc 被模板里
/// 硬编码的 `:8443` 覆盖（对外通告错误端口）；同时 `headers.len == 0` 也判命中，
/// 会给"无响应头"的业务响应强加 content-type: text/plain。两者一并修正。
pub fn isDefaultHeadersForPort(headers: []const Header, alt_svc: []const u8) bool {
    if (headers.len != 2) return false;
    return std.mem.eql(u8, headers[0].name, "content-type") and
        std.mem.eql(u8, headers[0].value, "text/plain") and
        std.mem.eql(u8, headers[1].name, "alt-svc") and
        std.mem.eql(u8, headers[1].value, alt_svc);
}

/// 端口感知的预编码响应模板集。
///
/// 预编码模板是零分配快路径的基础，但 alt-svc 含端口这类运行时值，
/// 编译期常量只能覆盖单一端口。本结构在 init 时用通用编码路径（FixedBufferAllocator，
/// 零堆分配）为实际端口预生成 5 条报文，兼得正确性与快路径。
pub const PortTemplates = struct {
    pub const MAX_BYTES: usize = 128;
    pub const ALT_SVC_MAX: usize = 40;

    /// 引擎内置的三个默认响应体（与 processConnectionHttp3Streams 的分派一致）
    pub const ROOT_BODY = "Hello Final";
    pub const STATUS_BODY = "UP-AND-OK";
    pub const NOT_FOUND_BODY = "Not Found";

    const Kind = enum(usize) {
        headers_200 = 0,
        headers_404 = 1,
        root_200 = 2,
        status_200 = 3,
        notfound_404 = 4,
        headers_200_plain = 5,
        headers_404_plain = 6,
        root_200_plain = 7,
        status_200_plain = 8,
        notfound_404_plain = 9,
    };
    const KIND_COUNT: usize = 10;

    port: u16 = 0,
    alt_svc: [ALT_SVC_MAX]u8 = undefined,
    alt_svc_len: usize = 0,
    items: [KIND_COUNT][MAX_BYTES]u8 = [_][MAX_BYTES]u8{[_]u8{0} ** MAX_BYTES} ** KIND_COUNT,
    lens: [KIND_COUNT]usize = [_]usize{0} ** KIND_COUNT,

    /// 按实际监听端口预生成模板。生成失败（超长）时该条目 lens=0，
    /// `get` 自然回退到通用编码路径 —— 宁可慢，不可发错内容。
    pub fn init(port: u16) PortTemplates {
        var self: PortTemplates = .{ .port = port };
        var tmp: [ALT_SVC_MAX]u8 = undefined;
        const alt_svc = std.fmt.bufPrint(&tmp, "h3=\":{d}\"; ma=86400; persist=1", .{port}) catch return self;
        self.alt_svc_len = alt_svc.len;
        @memcpy(self.alt_svc[0..alt_svc.len], alt_svc);

        self.render(.headers_200, 200, "");
        self.render(.headers_404, 404, "");
        self.render(.root_200, 200, ROOT_BODY);
        self.render(.status_200, 200, STATUS_BODY);
        self.render(.notfound_404, 404, NOT_FOUND_BODY);
        self.renderPlain(.headers_200_plain, 200, "");
        self.renderPlain(.headers_404_plain, 404, "");
        self.renderPlain(.root_200_plain, 200, ROOT_BODY);
        self.renderPlain(.status_200_plain, 200, STATUS_BODY);
        self.renderPlain(.notfound_404_plain, 404, NOT_FOUND_BODY);
        return self;
    }

    /// 本端口应通告的 alt-svc 值（调用方据此构造响应头，与模板保持单一真值）
    pub fn altSvc(self: *const PortTemplates) []const u8 {
        return self.alt_svc[0..self.alt_svc_len];
    }

    fn render(self: *PortTemplates, comptime kind: Kind, status: u16, body: []const u8) void {
        const hdrs = [_]Header{
            .{ .name = "content-type", .value = "text/plain" },
            .{ .name = "alt-svc", .value = self.alt_svc[0..self.alt_svc_len] },
        };
        self.renderHeaders(kind, status, &hdrs, body);
    }

    /// 无 Alt-Svc 的精简默认头模板：H3 响应本身已使用 HTTP/3，无需再通告 Alt-Svc。
    fn renderPlain(self: *PortTemplates, comptime kind: Kind, status: u16, body: []const u8) void {
        const hdrs = [_]Header{
            .{ .name = "content-type", .value = "text/plain" },
        };
        self.renderHeaders(kind, status, &hdrs, body);
    }

    fn renderHeaders(self: *PortTemplates, comptime kind: Kind, status: u16, hdrs: []const Header, body: []const u8) void {
        // 缓冲区必须覆盖 encodeResponse 内部 ArrayList 的增长序列（头部列表 + QPACK
        // 负载 + 输出缓冲各自的翻倍申请），不只是最终报文长度；最终长度仍受 MAX_BYTES 校验。
        var buf: [1024]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&buf);
        var out: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        encodeResponse(.{ .status = status, .headers = hdrs, .body = body }, &out, fba.allocator()) catch {
            self.lens[@intFromEnum(kind)] = 0;
            return;
        };
        if (out.items.len == 0 or out.items.len > MAX_BYTES) {
            self.lens[@intFromEnum(kind)] = 0;
            return;
        }
        @memcpy(self.items[@intFromEnum(kind)][0..out.items.len], out.items);
        self.lens[@intFromEnum(kind)] = out.items.len;
    }

    fn isPlainDefaultHeaders(headers: []const Header) bool {
        return headers.len == 1 and
            std.mem.eql(u8, headers[0].name, "content-type") and
            std.mem.eql(u8, headers[0].value, "text/plain");
    }

    fn bytesOf(self: *const PortTemplates, kind: Kind) ?[]const u8 {
        const n = self.lens[@intFromEnum(kind)];
        if (n == 0) return null;
        return self.items[@intFromEnum(kind)][0..n];
    }

    /// 完整响应（HEADERS [+ DATA]）模板命中查询
    pub fn get(self: *const PortTemplates, status: u16, headers: []const Header, body: []const u8) ?[]const u8 {
        const plain = isPlainDefaultHeaders(headers);
        if (!plain and !isDefaultHeadersForPort(headers, self.altSvc())) return null;
        if (status == 200) {
            if (std.mem.eql(u8, body, ROOT_BODY)) return self.bytesOf(if (plain) .root_200_plain else .root_200);
            if (std.mem.eql(u8, body, STATUS_BODY)) return self.bytesOf(if (plain) .status_200_plain else .status_200);
            if (body.len == 0) return self.bytesOf(if (plain) .headers_200_plain else .headers_200);
        } else if (status == 404) {
            if (std.mem.eql(u8, body, NOT_FOUND_BODY)) return self.bytesOf(if (plain) .notfound_404_plain else .notfound_404);
            if (body.len == 0) return self.bytesOf(if (plain) .headers_404_plain else .headers_404);
        }
        return null;
    }
};

test "server: PortTemplates 按端口生成 alt-svc 且与通用编码路径字节一致" {
    const allocator = std.testing.allocator;
    const tpl = PortTemplates.init(4433);

    // 1. alt-svc 必须反映真实端口，而非硬编码 :8443
    try std.testing.expectEqualStrings("h3=\":4433\"; ma=86400; persist=1", tpl.altSvc());

    const hdrs = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
        .{ .name = "alt-svc", .value = tpl.altSvc() },
    };
    // 2. 模板命中且与动态编码结果完全一致
    const tmpl = tpl.get(200, &hdrs, PortTemplates.ROOT_BODY) orelse return error.MissingTemplate;
    var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer wire.deinit(allocator);
    try qpack.encodeHeaders(&[_]Header{
        .{ .name = ":status", .value = "200" },
        hdrs[0],
        hdrs[1],
    }, &wire, allocator);
    var expect: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer expect.deinit(allocator);
    try encodeFrame(FrameType.HEADERS, wire.items, &expect, allocator);
    try encodeFrame(FrameType.DATA, PortTemplates.ROOT_BODY, &expect, allocator);
    try std.testing.expectEqualSlices(u8, expect.items, tmpl);

    // 3. 旧缺陷回归：非 8443 端口的 alt-svc 不得命中默认端口模板
    try std.testing.expect(getResponseTemplate(200, &hdrs, PortTemplates.ROOT_BODY) == null);
    // 4. 空头部不再命中默认模板（不得被强加 content-type）
    try std.testing.expect(!isDefaultHeaders(&.{}));
    // 5. alt-svc 值不同不得命中（P0-4 根因）
    const wrong = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
        .{ .name = "alt-svc", .value = "h3=\":1\"; ma=86400; persist=1" },
    };
    try std.testing.expect(!isDefaultHeaders(&wrong));
    try std.testing.expect(tpl.get(200, &wrong, PortTemplates.ROOT_BODY) == null);
}

pub fn getResponseTemplate(status: u16, headers: []const Header, body: []const u8) ?[]const u8 {
    if (!isDefaultHeaders(headers)) return null;
    if (status == 200) {
        if (std.mem.eql(u8, body, "Hello Final")) return ResponseTemplate.ROOT_200_FINAL;
        if (std.mem.eql(u8, body, "UP-AND-OK")) return ResponseTemplate.STATUS_200_FINAL;
    } else if (status == 404) {
        if (std.mem.eql(u8, body, "Not Found")) return ResponseTemplate.NOT_FOUND_404_FINAL;
    }
    return null;
}

/// 将 HTTP/3 响应编码为完整的 Stream 字节序列（HEADERS 帧 + DATA 帧）
pub fn encodeResponse(
    resp: Response,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    // 1. 快速模板路径：若命中完整响应模板，直接追加预编码字节，零分配零计算
    if (getResponseTemplate(resp.status, resp.headers, resp.body)) |tmpl| {
        try out.appendSlice(allocator, tmpl);
        return;
    }

    // 2. 默认头部模板路径：若头部匹配默认头部，直接复用预编码 HEADERS 帧，仅动态编码 DATA 帧
    if (isDefaultHeaders(resp.headers)) {
        if (resp.status == 200) {
            try out.appendSlice(allocator, ResponseTemplate.HEADERS_200_DEFAULT);
            if (resp.body.len > 0) {
                try encodeFrame(FrameType.DATA, resp.body, out, allocator);
            }
            return;
        } else if (resp.status == 404) {
            try out.appendSlice(allocator, ResponseTemplate.HEADERS_404_DEFAULT);
            if (resp.body.len > 0) {
                try encodeFrame(FrameType.DATA, resp.body, out, allocator);
            }
            return;
        }
    }

    // 3. 动态通用路径：用于任意状态码和自定义响应头
    // 优先使用栈上固定缓冲区编码 QPACK HEADERS payload，仅超长头部回退至堆分配
    var qpack_stack: [1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&qpack_stack);
    var stack_qpack_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    if (qpack.encodeResponseHeaders(resp.status, resp.headers, &stack_qpack_buf, fba.allocator())) |_| {
        try encodeFrame(FrameType.HEADERS, stack_qpack_buf.items, out, allocator);
    } else |err| switch (err) {
        error.OutOfMemory => {
            var qpack_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
            defer qpack_buf.deinit(allocator);
            try qpack.encodeResponseHeaders(resp.status, resp.headers, &qpack_buf, allocator);
            try encodeFrame(FrameType.HEADERS, qpack_buf.items, out, allocator);
        },
        else => return err,
    }

    // 如果有响应体，写入 DATA 帧
    if (resp.body.len > 0) {
        try encodeFrame(FrameType.DATA, resp.body, out, allocator);
    }
}

/// 将响应 trailers 编码为 trailing HEADERS 帧并追加到 out（位于 DATA 之后、流结束前）。
pub fn encodeTrailers(
    trailers: []const Header,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    if (trailers.len == 0) return;
    var block: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer block.deinit(allocator);
    try qpack.encodeHeaders(trailers, &block, allocator);
    try encodeFrame(FrameType.HEADERS, block.items, out, allocator);
}

inline fn isValidHeaderValue(val: []const u8) bool {
    for (val) |ch| {
        if (ch == 0x7f) return false;
        if (ch < 0x20 and ch != '\t') return false;
    }
    return true;
}

inline fn isPseudoToken(v: []const u8) bool {
    if (v.len == 0) return false;
    for (v) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or switch (ch) {
            '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

inline fn isValidPathValue(v: []const u8) bool {
    if (v.len == 0 or v[0] != '/') return false;
    for (v) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return false;
    }
    return true;
}

inline fn isValidPseudoValue(v: []const u8) bool {
    if (v.len == 0) return false;
    for (v) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return false;
    }
    return true;
}

inline fn isLowerAsciiName(name: []const u8) bool {
    var i: usize = 0;
    while (i + 16 <= name.len) : (i += 16) {
        const chunk: @Vector(16, u8) = name[i..][0..16].*;
        const ge_a = chunk >= @as(@Vector(16, u8), @splat('A'));
        const le_z = chunk <= @as(@Vector(16, u8), @splat('Z'));
        if (@reduce(.Or, ge_a & le_z)) return false;
    }
    if (i + 8 <= name.len) {
        const chunk8: @Vector(8, u8) = name[i..][0..8].*;
        const ge_a8 = chunk8 >= @as(@Vector(8, u8), @splat('A'));
        const le_z8 = chunk8 <= @as(@Vector(8, u8), @splat('Z'));
        if (@reduce(.Or, ge_a8 & le_z8)) return false;
        i += 8;
    }
    if (i + 4 <= name.len) {
        const chunk4: @Vector(4, u8) = name[i..][0..4].*;
        const ge_a4 = chunk4 >= @as(@Vector(4, u8), @splat('A'));
        const le_z4 = chunk4 <= @as(@Vector(4, u8), @splat('Z'));
        if (@reduce(.Or, ge_a4 & le_z4)) return false;
        i += 4;
    }
    while (i < name.len) : (i += 1) {
        const ch = name[i];
        if (ch >= 'A' and ch <= 'Z') return false;
    }
    return true;
}

const HeaderScan = struct {
    has_method: bool = false,
    has_path: bool = false,
    has_scheme: bool = false,
    has_authority: bool = false,
    has_protocol: bool = false,
};

/// 扫描并校验首个 HEADERS 帧（伪头顺序/唯一性/值合法性 + 普通头约束）。
/// 复用给完整请求解析与「仅 HEADERS 前缀」的隧道握手解析。
fn scanFirstHeaders(req: *Request, scan: *HeaderScan) !void {
    var regular_header_seen = false;
    for (req.headers.items) |h| {
        if (h.name.len == 0) return error.InvalidMessage;
        if (h.name[0] == ':') {
            if (regular_header_seen) return error.InvalidMessage;
            if (std.mem.eql(u8, h.name, ":path")) {
                if (scan.has_path) return error.InvalidMessage;
                if (!isValidPathValue(h.value)) return error.InvalidMessage;
                req.path = h.value;
                scan.has_path = true;
            } else if (std.mem.eql(u8, h.name, ":method")) {
                if (scan.has_method) return error.InvalidMessage;
                if (!isPseudoToken(h.value)) return error.InvalidMessage;
                req.method = h.value;
                scan.has_method = true;
            } else if (std.mem.eql(u8, h.name, ":scheme")) {
                if (scan.has_scheme) return error.InvalidMessage;
                if (!isPseudoToken(h.value)) return error.InvalidMessage;
                req.scheme = h.value;
                scan.has_scheme = true;
            } else if (std.mem.eql(u8, h.name, ":authority")) {
                if (scan.has_authority) return error.InvalidMessage;
                if (h.value.len > 0 and !isValidPseudoValue(h.value)) return error.InvalidMessage;
                req.authority = h.value;
                scan.has_authority = true;
            } else if (std.mem.eql(u8, h.name, ":protocol")) {
                if (scan.has_protocol) return error.InvalidMessage;
                if (!isPseudoToken(h.value)) return error.InvalidMessage;
                req.protocol = h.value;
                scan.has_protocol = true;
            } else {
                return error.InvalidMessage;
            }
        } else {
            if (!isLowerAsciiName(h.name)) return error.InvalidMessage;
            if (!isValidHeaderValue(h.value)) return error.InvalidMessage;
            regular_header_seen = true;
            if (std.mem.eql(u8, h.name, "connection") or std.mem.eql(u8, h.name, "proxy-connection") or
                std.mem.eql(u8, h.name, "keep-alive") or std.mem.eql(u8, h.name, "transfer-encoding") or
                std.mem.eql(u8, h.name, "upgrade")) return error.InvalidMessage;
            if (std.mem.eql(u8, h.name, "te") and !std.ascii.eqlIgnoreCase(h.value, "trailers")) return error.InvalidMessage;
        }
    }
}

/// 伪头部完整性验证（RFC 9114 §4.3.1 + RFC 9220 §3）。
fn validatePseudoHeaders(req: *const Request, scan: HeaderScan) !void {
    if (!scan.has_method) return error.MissingPseudoHeaderMethod;
    const is_connect = std.mem.eql(u8, req.method, "CONNECT");
    if (req.protocol.len > 0) {
        // RFC 9220 §3：:protocol 只能随 CONNECT 出现，且扩展 CONNECT 必须带 :scheme 与 :path。
        if (!is_connect) return error.InvalidMessage;
        if (!scan.has_path or !scan.has_scheme) return error.InvalidMessage;
    }
    if (!scan.has_path and !is_connect) return error.MissingPseudoHeaderPath;
    if (!scan.has_scheme and !is_connect) return error.MissingPseudoHeaderScheme;
}

/// 从 Stream 字节流中解析 HTTP/3 请求。
///
/// 帧序列按 RFC 9114 §4.1 裁决：HEADERS 必须最先且只允许一次；DATA 可以有任意多帧，
/// **全部**拼进 body（旧实现是"后一帧覆盖前一帧"，请求体一旦被分帧就整段丢头）；
/// DATA 之后允许恰好一个 HEADERS 作为 trailers。
/// 体积/条数上限见 SETTINGS_MAX_HEADER_LIST_SIZE 与 MAX_HEADER_COUNT；
/// 带 content-length 时按 §4.1.1 校验与实际 DATA 字节数一致，不符即判畸形。
pub fn parseRequest(data: []const u8, allocator: std.mem.Allocator) !Request {
    var req: Request = .{};
    errdefer req.deinit(allocator);

    var offset: usize = 0;
    var total_header_size: u64 = 0;
    var headers_seen = false;
    var trailers_seen = false;
    var scan = HeaderScan{};

    // 请求体：单帧保持零拷贝（指向流重组缓冲），多帧才落到一块拼接缓冲
    var body_first: []const u8 = &.{};
    var body_acc: ?std.ArrayListUnmanaged(u8) = null;
    var body_seen: usize = 0;
    defer if (body_acc) |*acc| acc.deinit(allocator);

    while (offset < data.len) {
        const frame = decodeFrame(data[offset..]) catch |err| switch (err) {
            error.UnexpectedEof => return error.IncompleteFrame,
            else => return err,
        };
        offset += frame.read_len;

        switch (frame.frame_type) {
            FrameType.HEADERS => {
                if (trailers_seen) return error.TooManyHeadersFrames;
                total_header_size += frame.payload.len;
                if (total_header_size > SETTINGS_MAX_HEADER_LIST_SIZE) return error.HeaderListTooLarge;

                const dst = if (headers_seen) &req.trailers else &req.headers;
                qpack.decodeHeaders(frame.payload, dst, &req.allocated_strings, allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.QpackDecompressionFailed,
                };
                if (dst.items.len > MAX_HEADER_COUNT) return error.TooManyHeaders;

                if (headers_seen) {
                    // trailers 不含伪头部，且需满足普通头字段约束。
                    for (dst.items) |th| {
                        if (th.name.len == 0 or th.name[0] == ':' or !isLowerAsciiName(th.name) or !isValidHeaderValue(th.value)) return error.InvalidMessage;
                        if (std.mem.eql(u8, th.name, "connection") or std.mem.eql(u8, th.name, "proxy-connection") or
                            std.mem.eql(u8, th.name, "keep-alive") or std.mem.eql(u8, th.name, "transfer-encoding") or
                            std.mem.eql(u8, th.name, "upgrade")) return error.InvalidMessage;
                        if (std.mem.eql(u8, th.name, "te") and !std.ascii.eqlIgnoreCase(th.value, "trailers")) return error.InvalidMessage;
                    }
                    trailers_seen = true;
                } else {
                    req.head_len = frame.read_len;
                    try scanFirstHeaders(&req, &scan);
                    headers_seen = true;
                }
            },
            FrameType.DATA => {
                // HEADERS 之前出现 DATA 属于违例
                if (!headers_seen or trailers_seen) return error.BodyBeforeHeaders;
                if (frame.payload.len == 0) continue;
                // 请求体显式上限：跨帧累计在此收口（单帧不可能独自越界 ——
                // decodeFrame 的 MAX_FRAME_PAYLOAD 与本上限等值，越界先到不了这里）
                body_seen +|= frame.payload.len;
                if (body_seen > MAX_REQUEST_BODY) return error.RequestBodyTooLarge;
                if (body_first.len == 0 and body_acc == null) {
                    body_first = frame.payload;
                } else {
                    if (body_acc == null) {
                        var acc = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                        errdefer acc.deinit(allocator);
                        try acc.appendSlice(allocator, body_first);
                        body_acc = acc;
                    }
                    try body_acc.?.appendSlice(allocator, frame.payload);
                }
            },
            FrameType.SETTINGS, FrameType.GOAWAY, FrameType.CANCEL_PUSH, FrameType.MAX_PUSH_ID, FrameType.PRIORITY_UPDATE_REQUEST, FrameType.PRIORITY_UPDATE_PUSH => {
                // RFC 9114 §7.2.4.1 / §7.2.6 / RFC 9218 §7.1: 控制类帧严禁出现在双向请求流上
                return error.FrameUnexpected;
            },
            else => {
                // RFC 9114 §7.2.1: 未知扩展帧类型必须忽略
            },
        }
    }

    if (body_acc) |*acc| {
        const owned = try acc.toOwnedSlice(allocator);
        errdefer allocator.free(owned);
        // 所有权挂到 allocated_strings，由 Request.deinit 统一回收，不新增释放路径
        try req.allocated_strings.append(allocator, owned);
        req.body = owned;
        body_acc = null;
    } else {
        req.body = body_first;
    }

    try validatePseudoHeaders(&req, scan);

    // content-length 与实际 DATA 字节数一致性（框帧矛盾必须判畸形，否则留下请求走私面）
    if (req.headers.items.len > 0) {
        for (req.headers.items) |h| {
            if (!std.mem.eql(u8, h.name, "content-length")) continue;
            const declared = std.fmt.parseInt(u64, h.value, 10) catch return error.InvalidContentLength;
            if (declared != req.body.len) return error.ContentLengthMismatch;
        }
    }

    for (req.trailers.items) |h| {
        if (h.name.len == 0 or h.name[0] == ':') return error.InvalidMessage;
        for (h.name) |ch| if (ch >= 'A' and ch <= 'Z') {
            return error.InvalidMessage;
        };
    }

    return req;
}

pub const RequestHead = struct {
    req: Request,
    consumed: usize,
};

/// 仅解析流开头的 HEADERS 帧（不等 FIN/body）：用于 RFC 9220 扩展 CONNECT 隧道
/// 在握手头齐备时立即派发。首帧未完整时返回 null（等待更多字节）。
pub fn parseRequestHead(data: []const u8, allocator: std.mem.Allocator) !?RequestHead {
    const frame = decodeFrame(data) catch |err| switch (err) {
        error.IncompleteFrame, error.UnexpectedEof => return null,
        else => return err,
    };
    if (frame.frame_type != FrameType.HEADERS) return null;
    if (frame.payload.len > SETTINGS_MAX_HEADER_LIST_SIZE) return error.HeaderListTooLarge;
    var req: Request = .{};
    errdefer req.deinit(allocator);
    qpack.decodeHeaders(frame.payload, &req.headers, &req.allocated_strings, allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.QpackDecompressionFailed,
    };
    if (req.headers.items.len > MAX_HEADER_COUNT) return error.TooManyHeaders;
    var scan = HeaderScan{};
    try scanFirstHeaders(&req, &scan);
    try validatePseudoHeaders(&req, scan);
    req.head_len = frame.read_len;
    return .{ .req = req, .consumed = frame.read_len };
}

// ============================================================================
// 单元测试
// ============================================================================
test "server: parseRequest 多 DATA 帧必须全量拼接，且不丢 trailers/帧序违例" {
    const allocator = std.testing.allocator;

    // 单个 HEADERS 帧 + 两个 DATA 帧（模拟客户端按帧切分的请求体）
    var req_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer req_buf.deinit(allocator);
    var hdr: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer hdr.deinit(allocator);
    try hdr.append(allocator, .{ .name = ":method", .value = "POST" });
    try hdr.append(allocator, .{ .name = ":path", .value = "/echo" });
    try hdr.append(allocator, .{ .name = ":scheme", .value = "https" });
    try hdr.append(allocator, .{ .name = "content-length", .value = "10" });
    var blk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer blk.deinit(allocator);
    try qpack.encodeHeaders(hdr.items, &blk, allocator);
    try encodeFrame(FrameType.HEADERS, blk.items, &req_buf, allocator);
    try encodeFrame(FrameType.DATA, "abcde", &req_buf, allocator);
    try encodeFrame(FrameType.DATA, "fghij", &req_buf, allocator);

    var req = try parseRequest(req_buf.items, allocator);
    defer req.deinit(allocator);
    // 旧实现在这里只会得到 "fghij"（后帧覆盖前帧）
    try std.testing.expectEqualStrings("abcdefghij", req.body);
    try std.testing.expectEqualStrings("/echo", req.path);

    // trailers：DATA 之后的第二个 HEADERS 落到 req.trailers，不再覆盖 headers
    var tlr: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer tlr.deinit(allocator);
    try tlr.append(allocator, .{ .name = "x-checksum", .value = "ok" });
    var tblk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer tblk.deinit(allocator);
    try qpack.encodeHeaders(tlr.items, &tblk, allocator);
    try encodeFrame(FrameType.HEADERS, tblk.items, &req_buf, allocator);
    var req2 = try parseRequest(req_buf.items, allocator);
    defer req2.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), req2.trailers.items.len);
    try std.testing.expectEqualStrings("x-checksum", req2.trailers.items[0].name);

    // 违例：第三个 HEADERS 帧
    try encodeFrame(FrameType.HEADERS, tblk.items, &req_buf, allocator);
    try std.testing.expectError(error.TooManyHeadersFrames, parseRequest(req_buf.items, allocator));
}

test "server: parseRequest 拒绝帧序违例、content-length 矛盾与超量头部" {
    const allocator = std.testing.allocator;

    // DATA 先于 HEADERS
    var pre: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer pre.deinit(allocator);
    try encodeFrame(FrameType.DATA, "body", &pre, allocator);
    try std.testing.expectError(error.BodyBeforeHeaders, parseRequest(pre.items, allocator));

    // content-length 与实际字节数不符（多报/少报都必须拒绝）
    for ([_]usize{ 9, 11 }) |declared| {
        var buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer buf.deinit(allocator);
        var hdr: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
        defer hdr.deinit(allocator);
        try hdr.append(allocator, .{ .name = ":method", .value = "POST" });
        try hdr.append(allocator, .{ .name = ":path", .value = "/" });
        try hdr.append(allocator, .{ .name = ":scheme", .value = "https" });
        const cl = try std.fmt.allocPrint(allocator, "{d}", .{declared});
        defer allocator.free(cl);
        try hdr.append(allocator, .{ .name = "content-length", .value = cl });
        var blk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer blk.deinit(allocator);
        try qpack.encodeHeaders(hdr.items, &blk, allocator);
        try encodeFrame(FrameType.HEADERS, blk.items, &buf, allocator);
        try encodeFrame(FrameType.DATA, "abcdefghij", &buf, allocator);
        try std.testing.expectError(error.ContentLengthMismatch, parseRequest(buf.items, allocator));
    }

    // 非数字 content-length
    var bad: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer bad.deinit(allocator);
    var bhdr: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer bhdr.deinit(allocator);
    try bhdr.append(allocator, .{ .name = ":method", .value = "GET" });
    try bhdr.append(allocator, .{ .name = ":path", .value = "/" });
    try bhdr.append(allocator, .{ .name = ":scheme", .value = "https" });
    try bhdr.append(allocator, .{ .name = "content-length", .value = "abc" });
    var bblk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer bblk.deinit(allocator);
    try qpack.encodeHeaders(bhdr.items, &bblk, allocator);
    try encodeFrame(FrameType.HEADERS, bblk.items, &bad, allocator);
    try std.testing.expectError(error.InvalidContentLength, parseRequest(bad.items, allocator));
}

test "server: parseRequest 请求体超过显式上限立即判畸形" {
    const allocator = std.testing.allocator;

    var hdr: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer hdr.deinit(allocator);
    try hdr.append(allocator, .{ .name = ":method", .value = "POST" });
    try hdr.append(allocator, .{ .name = ":path", .value = "/echo" });
    try hdr.append(allocator, .{ .name = ":scheme", .value = "https" });
    var blk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer blk.deinit(allocator);
    try qpack.encodeHeaders(hdr.items, &blk, allocator);

    // 单帧超过请求体上限的场景不可构造：MAX_REQUEST_BODY == MAX_FRAME_PAYLOAD，
    // 更大的 payload_len 在 decodeFrame 就被 FrameTooLarge 拦住。本用例覆盖的是跨帧累计。
    const half = MAX_REQUEST_BODY / 2 + 1;
    const big = try allocator.alloc(u8, half);
    defer allocator.free(big);
    @memset(big, 'A');

    // 多帧各自不超限、累计越界
    var two: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer two.deinit(allocator);
    try encodeFrame(FrameType.HEADERS, blk.items, &two, allocator);
    try encodeFrame(FrameType.DATA, big, &two, allocator);
    try encodeFrame(FrameType.DATA, big, &two, allocator);
    if (parseRequest(two.items, allocator)) |r| {
        var req_leak = r;
        defer req_leak.deinit(allocator);
        return error.TestExpectedError;
    } else |err| try std.testing.expectEqual(error.RequestBodyTooLarge, err);

    // 恰好压线不触发误杀
    var exact: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer exact.deinit(allocator);
    try encodeFrame(FrameType.HEADERS, blk.items, &exact, allocator);
    try encodeFrame(FrameType.DATA, big, &exact, allocator);
    const pad = try allocator.alloc(u8, MAX_REQUEST_BODY / 2 - 1);
    defer allocator.free(pad);
    @memset(pad, 'B');
    try encodeFrame(FrameType.DATA, pad, &exact, allocator);
    var req = try parseRequest(exact.items, allocator);
    defer req.deinit(allocator);
    try std.testing.expectEqual(MAX_REQUEST_BODY, req.body.len);
}

test "server: request rejects malformed field sections and conflicting lengths" {
    const a = std.testing.allocator;
    const common = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
    };
    const bad = [_]Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = "X-Upper", .value = "x" },
        .{ .name = "connection", .value = "close" },
        .{ .name = "te", .value = "gzip" },
        .{ .name = "x-test", .value = "a\r\nb" },
        .{ .name = ":unknown", .value = "x" },
    };
    for (bad) |field| {
        var headers = common ++ [_]Header{field};
        var block = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
        defer block.deinit(a);
        try qpack.encodeHeaders(&headers, &block, a);
        var request = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
        defer request.deinit(a);
        try encodeFrame(FrameType.HEADERS, block.items, &request, a);
        try std.testing.expectError(error.InvalidMessage, parseRequest(request.items, a));
    }

    var headers = common ++ [_]Header{ .{ .name = "content-length", .value = "0" }, .{ .name = "content-length", .value = "1" } };
    var block = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer block.deinit(a);
    try qpack.encodeHeaders(&headers, &block, a);
    var request = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer request.deinit(a);
    try encodeFrame(FrameType.HEADERS, block.items, &request, a);
    try std.testing.expectError(error.ContentLengthMismatch, parseRequest(request.items, a));
}

test "server: HTTP/3 Response encoding and Request parsing roundtrip" {
    const allocator = std.testing.allocator;

    // 1. 模拟生成客户端请求帧序列
    var client_req_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer client_req_buf.deinit(allocator);

    const client_headers = [_]Header{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/api/v1/ping" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost:8080" },
        .{ .name = "content-type", .value = "application/octet-stream" },
    };
    var qpack_payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer qpack_payload.deinit(allocator);
    try qpack.encodeHeaders(&client_headers, &qpack_payload, allocator);

    try encodeFrame(FrameType.HEADERS, qpack_payload.items, &client_req_buf, allocator);
    try encodeFrame(FrameType.DATA, "{\"ping\":true}", &client_req_buf, allocator);

    // 2. 解析客户端请求
    var req = try parseRequest(client_req_buf.items, allocator);
    defer req.deinit(allocator);

    try std.testing.expectEqualStrings("POST", req.method);
    try std.testing.expectEqualStrings("/api/v1/ping", req.path);
    try std.testing.expectEqualStrings("https", req.scheme);
    try std.testing.expectEqualStrings("localhost:8080", req.authority);
    try std.testing.expectEqualStrings("{\"ping\":true}", req.body);

    // 3. 服务端编码 HTTP/3 响应
    var resp_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer resp_buf.deinit(allocator);

    const extra_headers = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
    };
    try encodeResponse(.{
        .status = 200,
        .headers = &extra_headers,
        .body = "pong",
    }, &resp_buf, allocator);

    try std.testing.expect(resp_buf.items.len > 0);
}

test "server: HTTP/3 ResponseTemplate matches dynamic encodeResponse exactly" {
    const allocator = std.testing.allocator;
    const default_headers = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
        .{ .name = "alt-svc", .value = "h3=\":8443\"; ma=86400; persist=1" },
    };

    // 1. 校验 ROOT_200_FINAL
    const root_tmpl = getResponseTemplate(200, &default_headers, "Hello Final");
    try std.testing.expect(root_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.ROOT_200_FINAL, root_tmpl.?);

    // 2. 校验 STATUS_200_FINAL
    const status_tmpl = getResponseTemplate(200, &default_headers, "UP-AND-OK");
    try std.testing.expect(status_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.STATUS_200_FINAL, status_tmpl.?);

    // 3. 校验 NOT_FOUND_404_FINAL
    const not_found_tmpl = getResponseTemplate(404, &default_headers, "Not Found");
    try std.testing.expect(not_found_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.NOT_FOUND_404_FINAL, not_found_tmpl.?);

    // 4. 校验 encodeResponse 使用模板
    var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer wire.deinit(allocator);
    try encodeResponse(.{
        .status = 200,
        .headers = &default_headers,
        .body = "Hello Final",
    }, &wire, allocator);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.ROOT_200_FINAL, wire.items);
}

test "server: parseRequest 拒绝在双向请求流上出现控制帧 (RFC 9114 §7.2.4.1 / H3_FRAME_UNEXPECTED)" {
    const allocator = std.testing.allocator;
    // 构造合法的 HEADERS 帧，后面非法插入 SETTINGS 帧
    var req_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer req_buf.deinit(allocator);

    var hdr: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
    defer hdr.deinit(allocator);
    try hdr.append(allocator, .{ .name = ":method", .value = "GET" });
    try hdr.append(allocator, .{ .name = ":path", .value = "/" });
    try hdr.append(allocator, .{ .name = ":scheme", .value = "https" });

    var blk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer blk.deinit(allocator);
    try qpack.encodeHeaders(hdr.items, &blk, allocator);
    try encodeFrame(FrameType.HEADERS, blk.items, &req_buf, allocator);

    // 错误插入 SETTINGS 帧
    try encodeFrame(FrameType.SETTINGS, &[_]u8{ 0x06, 0x00 }, &req_buf, allocator);

    try std.testing.expectError(error.FrameUnexpected, parseRequest(req_buf.items, allocator));
}

test "server: parseRequestHead 解析扩展 CONNECT 且不等 FIN；:protocol 规则受校验" {
    const allocator = std.testing.allocator;
    const build = struct {
        fn reqBytes(a: std.mem.Allocator, fields: []const Header) !std.ArrayListUnmanaged(u8) {
            var blk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
            defer blk.deinit(a);
            try qpack.encodeHeaders(fields, &blk, a);
            var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
            errdefer wire.deinit(a);
            try encodeFrame(FrameType.HEADERS, blk.items, &wire, a);
            return wire;
        }
    };

    // 合法扩展 CONNECT：HEADERS 前缀完整即返回，路径/协议均解析出来。
    const ws_fields = [_]Header{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/chat" },
        .{ .name = ":authority", .value = "example.test" },
    };
    var ws_wire = try build.reqBytes(allocator, &ws_fields);
    defer ws_wire.deinit(allocator);
    // 未完整时返回 null，不当作畸形。
    try std.testing.expect((try parseRequestHead(ws_wire.items[0 .. ws_wire.items.len - 1], allocator)) == null);
    var head = (try parseRequestHead(ws_wire.items, allocator)).?;
    defer head.req.deinit(allocator);
    try std.testing.expectEqualStrings("CONNECT", head.req.method);
    try std.testing.expectEqualStrings("websocket", head.req.protocol);
    try std.testing.expectEqualStrings("/chat", head.req.path);
    try std.testing.expectEqual(ws_wire.items.len, head.consumed);
    try std.testing.expectEqual(ws_wire.items.len, head.req.head_len);

    // :protocol 出现在非 CONNECT 上：协议错误。
    const bad_method = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
    };
    var bad_method_wire = try build.reqBytes(allocator, &bad_method);
    defer bad_method_wire.deinit(allocator);
    try std.testing.expectError(error.InvalidMessage, parseRequestHead(bad_method_wire.items, allocator));

    // 扩展 CONNECT 缺 :path/:scheme：协议错误。
    const bad_connect = [_]Header{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
    };
    var bad_connect_wire = try build.reqBytes(allocator, &bad_connect);
    defer bad_connect_wire.deinit(allocator);
    try std.testing.expectError(error.InvalidMessage, parseRequestHead(bad_connect_wire.items, allocator));

    // 传统 CONNECT（无 :protocol）仍可被完整解析，交给业务层回 501。
    const plain_connect = [_]Header{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "example.test:443" },
    };
    var plain_wire = try build.reqBytes(allocator, &plain_connect);
    defer plain_wire.deinit(allocator);
    var plain = try parseRequest(plain_wire.items, allocator);
    defer plain.deinit(allocator);
    try std.testing.expectEqualStrings("CONNECT", plain.method);
    try std.testing.expectEqualStrings("", plain.protocol);
}

test "server: 恶意字节 fuzz-lite：畸形/截断/位翻转输入不得越界、泄漏或谎报成功" {
    // 确定性语料 + 固定种子位翻转：不吃随机数、不吃环境，任何一次失败都能原样复现。
    // 被测的不是"报什么错"，而是三条底线：不越界、不泄漏（testing.allocator 兜底）、
    // 不把畸形输入当成一个可用响应返回。
    const huffman = @import("huffman.zig");
    const alloc = std.testing.allocator;

    const Probe = struct {
        fn frame(bytes: []const u8) !void {
            const f = decodeFrame(bytes) catch return;
            try std.testing.expect(f.read_len <= bytes.len);
            try std.testing.expect(f.payload.len <= bytes.len);
        }

        fn request(bytes: []const u8) !void {
            var req = parseRequest(bytes, alloc) catch return;
            defer req.deinit(alloc);
            // 走到这里说明伪头部齐全：那请求行就必须真的可用，不能是空壳
            try std.testing.expect(req.method.len > 0);
            try std.testing.expect(req.headers.items.len <= MAX_HEADER_COUNT);
            try std.testing.expect(req.body.len <= bytes.len);
        }

        fn headerBlock(bytes: []const u8) !void {
            var hdrs: std.ArrayListUnmanaged(Header) = .{ .items = &.{}, .capacity = 0 };
            defer hdrs.deinit(alloc);
            var strs: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
            defer {
                for (strs.items) |s| alloc.free(s);
                strs.deinit(alloc);
            }
            qpack.decodeHeaders(bytes, &hdrs, &strs, alloc) catch return;
            // 每条字段行至少占 1 字节：解码条数不可能超过输入字节数
            try std.testing.expect(hdrs.items.len <= bytes.len);
            for (hdrs.items) |h| try std.testing.expect(h.name.len > 0);
        }

        fn huff(bytes: []const u8) !void {
            var out: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
            defer out.deinit(alloc);
            huffman.decodeHuffman(bytes, &out, alloc) catch return;
            // Huffman 最坏情况每比特一个符号，输出长度必须有界
            try std.testing.expect(out.items.len <= bytes.len * 8 + 1);
        }

        fn all(bytes: []const u8) !void {
            try frame(bytes);
            try request(bytes);
            try headerBlock(bytes);
            try huff(bytes);
        }
    };

    const seeds = [_][]const u8{
        &.{},
        &.{0x00},
        &.{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF },
        &.{ 0x01, 0x40, 0xFF, 0xFF, 0xFF, 0xFF }, // HEADERS + 声称 >1MB 的载荷长度
        &.{ 0x00, 0x04, 0x00 }, // 声明 4 字节、实剩 1 字节的 DATA 帧
        &.{ 0x00, 0x00 }, // QPACK 前缀后无内容
        &.{ 0xC0, 0xFF, 0xFF, 0xFF }, // Literal + Huffman 长度溢出
        &.{ 0xFF, 0xFF }, // Huffman：填充非法且缺 EOS
        &.{ 0x01, 0x02, 0x81, 0x1f }, // HEADERS 帧：索引型字段行
        "GET / HTTP/3",
    };

    for (seeds) |seed| try Probe.all(seed);

    var prng: u16 = 0x2a17;
    for (seeds, 0..) |seed, si| {
        var buf: [64]u8 = undefined;
        @memset(&buf, 0);
        const n = @min(seed.len, buf.len);
        @memcpy(buf[0..n], seed[0..n]);
        var round: usize = 0;
        while (round < 96) : (round += 1) {
            prng ^= prng << 7;
            prng ^= prng >> 9;
            prng ^= prng << 8;
            const flips: usize = @as(usize, prng & 3) + 1;
            var k: usize = 0;
            while (k < flips) : (k += 1) {
                const pos = (@as(usize, prng) *% (k + 7)) % buf.len;
                const bit: u3 = @truncate(prng >> 3);
                buf[pos] ^= @as(u8, 1) << bit;
                prng ^= prng << 5;
            }
            const cut = @as(usize, prng >> 4) % (n + 1);
            Probe.all(buf[0..cut]) catch |err| {
                std.debug.print("fuzz-lite 不变式不成立 seed[{d}] round={d} bytes={x}\n", .{ si, round, buf[0..cut] }); // allow-debug-print: fuzz invariant guard
                return err;
            };
        }
    }
}

test {
    _ = @import("server_frames.zig");
    _ = @import("server_control.zig");
}
