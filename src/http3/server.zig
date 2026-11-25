// http3/server.zig
// RFC 9114 HTTP/3 基础帧解包与服务端请求/响应编解码器
const std = @import("std");
const qpack = @import("qpack.zig");
pub const Header = qpack.Header;

pub const FrameType = struct {
    pub const DATA: u64 = 0x00;
    pub const HEADERS: u64 = 0x01;
    pub const CANCEL_PUSH: u64 = 0x03;
    pub const SETTINGS: u64 = 0x04;
    pub const PUSH_PROMISE: u64 = 0x05;
    pub const GOAWAY: u64 = 0x07;
    pub const MAX_PUSH_ID: u64 = 0x0d;
    pub const PRIORITY_UPDATE_REQUEST: u64 = 0x0700;
    pub const PRIORITY_UPDATE_PUSH: u64 = 0x0701;
};

/// RFC 9114 §5.2: GOAWAY 帧解析结果
pub const GoAwayInfo = struct {
    /// 最大 stream/push ID（客户端收到后不应再发起新请求）
    max_id: u64,
};

/// 解析 GOAWAY 帧 payload
pub fn parseGoAway(payload: []const u8) !GoAwayInfo {
    if (payload.len == 0) return error.IncompleteFrame;
    const id_res = try decodeVarInt(payload);
    return .{ .max_id = id_res.val };
}

/// RFC 9218 §2: 优先级帧字段
pub const PriorityField = struct {
    /// 0 = request, 1 = push
    element_type: u8 = 0,
    /// 请求/推送流 ID
    element_id: u64,
    /// 优先级值（urgency: 0-7, incremental: bool）
    urgency: u8 = 3,
    incremental: bool = false,
};

/// 解析 PRIORITY_UPDATE 帧 payload（RFC 9218 §2.2 & §7.1）
pub fn parsePriorityUpdate(payload: []const u8) !PriorityField {
    if (payload.len == 0) return error.IncompleteFrame;
    var pos: usize = 0;
    const id_res = try decodeVarInt(payload[pos..]);
    pos += id_res.len;
    var pf = PriorityField{ .element_id = id_res.val };
    // 剩余字节为 Priority Field Value（RFC 9218 §2.2 / §7.1: ASCII 结构化字典）
    if (pos < payload.len) {
        parsePriorityFieldValue(payload[pos..], &pf);
    }
    return pf;
}

/// 解析 RFC 9218 §2 结构化字段字典（Structured Field Dictionary, RFC 8941）
/// 支持 "u=5, i", "u=0", "i=?1", "i=?0", "u=3", 以及兼容历史二进制格式
pub fn parsePriorityFieldValue(text: []const u8, pf: *PriorityField) void {
    if (text.len == 0) return;

    // 兼容历史遗留的纯数字格式（如果首字节 < 8 且无 '=' 或 'i'，当做旧二进制 urgency 读）
    if (text[0] < 8 and std.mem.indexOfScalar(u8, text, '=') == null and std.mem.indexOfScalar(u8, text, 'i') == null) {
        pf.urgency = text[0];
        return;
    }

    var it = std.mem.tokenizeScalar(u8, text, ',');
    while (it.next()) |raw_member| {
        const member = std.mem.trim(u8, raw_member, " \t\r\n");
        if (member.len == 0) continue;

        if (std.mem.startsWith(u8, member, "u=")) {
            const val_str = std.mem.trim(u8, member[2..], " \t");
            if (val_str.len > 0 and val_str[0] >= '0' and val_str[0] <= '7') {
                pf.urgency = @intCast(val_str[0] - '0');
            }
        } else if (std.mem.eql(u8, member, "i") or std.mem.eql(u8, member, "i=?1")) {
            pf.incremental = true;
        } else if (std.mem.eql(u8, member, "i=?0")) {
            pf.incremental = false;
        }
    }
}

/// 编码 PRIORITY_UPDATE 帧（RFC 9218 §7.1）
pub fn encodePriorityUpdate(
    pf: PriorityField,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    const frame_type = if (pf.element_type == 0)
        FrameType.PRIORITY_UPDATE_REQUEST
    else
        FrameType.PRIORITY_UPDATE_PUSH;

    var payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer payload.deinit(allocator);

    try encodeVarInt(pf.element_id, &payload, allocator);

    // ASCII 格式 Dictionary: "u={d}" / "u={d}, i" / "i"
    var dict_buf: [16]u8 = undefined;
    var dict_len: usize = 0;
    if (pf.urgency != 3 and pf.incremental) {
        const s = try std.fmt.bufPrint(&dict_buf, "u={d}, i", .{pf.urgency});
        dict_len = s.len;
    } else if (pf.urgency != 3) {
        const s = try std.fmt.bufPrint(&dict_buf, "u={d}", .{pf.urgency});
        dict_len = s.len;
    } else if (pf.incremental) {
        const s = try std.fmt.bufPrint(&dict_buf, "i", .{});
        dict_len = s.len;
    }
    if (dict_len > 0) {
        try payload.appendSlice(allocator, dict_buf[0..dict_len]);
    }

    try encodeFrame(frame_type, payload.items, out, allocator);
}
pub const StreamType = struct {
    pub const CONTROL: u64 = 0x00;
    pub const PUSH: u64 = 0x01;
    pub const QPACK_ENCODER: u64 = 0x02;
    pub const QPACK_DECODER: u64 = 0x03;
};

/// RFC 9114 §7.2.4.1: HTTP/3 设置标识符
pub const SettingId = struct {
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    /// RFC 9204 §4.2.2：对端可接收的压缩字段块上限
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
};

pub const Setting = struct {
    id: u64,
    value: u64,
};

pub const DEFAULT_ALT_SVC: []const u8 = "h3=\":8443\"; ma=86400";
pub const SETTINGS_MAX_HEADER_LIST_SIZE: u64 = 65536;
/// 单个 HTTP/3 帧 payload 的硬上限（防御畸形 varint 长度；远大于 64KB 头部总限）
pub const MAX_FRAME_PAYLOAD: u64 = 1 << 20;
/// 整请求体的显式上限：跨帧累计在此收口，不再只依赖流控兜底。超限立即判畸形
/// 回 400（属"已经太多"而非"还没收完"，绝不能再等后续帧攒得更多）。
pub const MAX_REQUEST_BODY: usize = 1 << 20;

/// 单个请求头块（含 trailers）的条目数硬上限。64KB 体积上限本身允许出现上万条
/// 2 字节头部，逐条 append 会让单个请求的解析成本与内存放大失控；真实客户端
/// （含 gRPC / mTLS 场景）远低于此值。
pub const MAX_HEADER_COUNT: usize = 256;
/// QPACK 动态表能力宣告。
///
/// 必须与解码实现一致：`parseRequest` 走静态表路径（`decodeHeaders` 不接
/// DynTable），一旦宣告非 0，对端就会合法地使用动态表插入，而本端解不出来
/// （fail-closed 报 InvalidQpackInstruction）——即"宣告能力 > 实现能力"的互操作硬伤。
/// 动态表完整实现（Section Prefix Base 计算 + decoder stream 反馈）落地后再调回 4096。
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0;
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0;

pub const Request = struct {
    method: []const u8 = "GET",
    path: []const u8 = "/",
    scheme: []const u8 = "https",
    authority: []const u8 = "",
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
    };
    const KIND_COUNT: usize = 5;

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
        // 缓冲区必须覆盖 encodeResponse 内部 ArrayList 的增长序列（头部列表 + QPACK
        // 负载 + 输出缓冲各自的翻倍申请），不只是最终报文长度；最终长度仍受 MAX_BYTES 校验。
        var buf: [1024]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&buf);
        var out: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        encodeResponse(.{ .status = status, .headers = &hdrs, .body = body }, &out, fba.allocator()) catch {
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

    fn bytesOf(self: *const PortTemplates, comptime kind: Kind) ?[]const u8 {
        const n = self.lens[@intFromEnum(kind)];
        if (n == 0) return null;
        return self.items[@intFromEnum(kind)][0..n];
    }

    /// 完整响应（HEADERS [+ DATA]）模板命中查询
    pub fn get(self: *const PortTemplates, status: u16, headers: []const Header, body: []const u8) ?[]const u8 {
        if (!isDefaultHeadersForPort(headers, self.altSvc())) return null;
        if (status == 200) {
            if (std.mem.eql(u8, body, ROOT_BODY)) return self.bytesOf(.root_200);
            if (std.mem.eql(u8, body, STATUS_BODY)) return self.bytesOf(.status_200);
            if (body.len == 0) return self.bytesOf(.headers_200);
        } else if (status == 404) {
            if (std.mem.eql(u8, body, NOT_FOUND_BODY)) return self.bytesOf(.notfound_404);
            if (body.len == 0) return self.bytesOf(.headers_404);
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

/// RFC 9000 规范可变长整数编码（Variable-Length Integer）
pub fn encodeVarInt(val: u64, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    if (val <= 0x3f) {
        try out.append(allocator, @as(u8, @intCast(val)));
    } else if (val <= 0x3fff) {
        var buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &buf, @as(u16, @intCast(val)) | 0x4000, .big);
        try out.appendSlice(allocator, &buf);
    } else if (val <= 0x3fffffff) {
        var buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &buf, @as(u32, @intCast(val)) | 0x80000000, .big);
        try out.appendSlice(allocator, &buf);
    } else {
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, val | 0xc000000000000000, .big);
        try out.appendSlice(allocator, &buf);
    }
}

pub const DecodedVarInt = struct {
    val: u64,
    len: usize,
};

pub fn decodeVarInt(data: []const u8) !DecodedVarInt {
    if (data.len == 0) return error.UnexpectedEof;
    const first = data[0];
    const prefix = first >> 6;
    switch (prefix) {
        0 => return .{ .val = first & 0x3f, .len = 1 },
        1 => {
            if (data.len < 2) return error.UnexpectedEof;
            const raw = std.mem.readInt(u16, data[0..2], .big);
            return .{ .val = raw & 0x3fff, .len = 2 };
        },
        2 => {
            if (data.len < 4) return error.UnexpectedEof;
            const raw = std.mem.readInt(u32, data[0..4], .big);
            return .{ .val = raw & 0x3fffffff, .len = 4 };
        },
        3 => {
            if (data.len < 8) return error.UnexpectedEof;
            const raw = std.mem.readInt(u64, data[0..8], .big);
            return .{ .val = raw & 0x3fffffffffffffff, .len = 8 };
        },
        else => unreachable,
    }
}

pub const DecodedFrame = struct {
    frame_type: u64,
    payload: []const u8,
    read_len: usize,
};

/// 解码单个 HTTP/3 帧
pub fn decodeFrame(data: []const u8) !DecodedFrame {
    var offset: usize = 0;
    const type_res = try decodeVarInt(data[offset..]);
    offset += type_res.len;

    const len_res = try decodeVarInt(data[offset..]);
    offset += len_res.len;

    const payload_len = len_res.val;
    // P0-7: 用减法比较，避免 offset + payload_len 在畸形长度（varint 可达 2^62-1）下溢出；
    // 同时给出单帧硬上限，拒绝超大声明长度（总头部上限另由 MAX_HEADER_LIST_SIZE 把关）。
    if (payload_len > MAX_FRAME_PAYLOAD) return error.FrameTooLarge;
    if (payload_len > data.len - offset) return error.IncompleteFrame;

    const payload = data[offset .. offset + payload_len];
    offset += @intCast(payload_len);

    return .{
        .frame_type = type_res.val,
        .payload = payload,
        .read_len = offset,
    };
}

/// 编码单个 HTTP/3 帧
pub fn encodeFrame(
    frame_type: u64,
    payload: []const u8,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    try encodeVarInt(frame_type, out, allocator);
    try encodeVarInt(payload.len, out, allocator);
    try out.appendSlice(allocator, payload);
}

/// 编码 HTTP/3 SETTINGS 帧
pub fn encodeSettingsFrame(
    settings: []const Setting,
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    var buf: [256]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    var payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    var used_fba = true;
    for (settings) |s| {
        encodeVarInt(s.id, &payload, fba.allocator()) catch {
            used_fba = false;
            break;
        };
        encodeVarInt(s.value, &payload, fba.allocator()) catch {
            used_fba = false;
            break;
        };
    }
    if (used_fba) {
        try encodeFrame(FrameType.SETTINGS, payload.items, out, allocator);
        return;
    }

    // 极大 settings 集合回退路径
    var heap_payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer heap_payload.deinit(allocator);
    for (settings) |s| {
        try encodeVarInt(s.id, &heap_payload, allocator);
        try encodeVarInt(s.value, &heap_payload, allocator);
    }
    try encodeFrame(FrameType.SETTINGS, heap_payload.items, out, allocator);
}

/// 解码 HTTP/3 SETTINGS 帧负载
pub fn decodeSettingsFrame(
    payload: []const u8,
    out: *std.ArrayListUnmanaged(Setting),
    allocator: std.mem.Allocator,
) !void {
    var offset: usize = 0;
    while (offset < payload.len) {
        const id_res = try decodeVarInt(payload[offset..]);
        offset += id_res.len;
        const val_res = try decodeVarInt(payload[offset..]);
        offset += val_res.len;
        try out.append(allocator, .{ .id = id_res.val, .value = val_res.val });
    }
}

/// 对端 HTTP/3 控制流 SETTINGS 的已解析视图（RFC 9114 §7.2.4.1 + RFC 9204 §4.2.2）。
pub const PeerSettings = struct {
    /// 对端可接收的字段节大小上限；未宣告时没有协议限制。
    max_field_section_size: u64 = std.math.maxInt(u64),
    max_header_list_size: u64 = SETTINGS_MAX_HEADER_LIST_SIZE,
    /// 对端自身愿意维护的动态表容量；本端解码走静态表，故只记录不据此发指令。
    qpack_max_table_capacity: u64 = 0,
    qpack_blocked_streams: u64 = 0,
    /// 已完整解析到 SETTINGS 帧。RFC 9114 §7.2.4.1：控制流首帧必须是 SETTINGS。
    parsed: bool = false,

    pub fn apply(self: *PeerSettings, s: Setting) void {
        switch (s.id) {
            SettingId.MAX_FIELD_SECTION_SIZE => self.max_field_section_size = s.value,
            SettingId.QPACK_MAX_TABLE_CAPACITY => self.qpack_max_table_capacity = s.value,
            SettingId.QPACK_BLOCKED_STREAMS => self.qpack_blocked_streams = s.value,
            // RFC 9114 §7.2.4.2：未知设置标识符必须忽略
            else => {},
        }
    }

    /// 本端准备发出的响应头部是否落在对端宣告的额度内
    /// （RFC 9114 §4.2.2 + RFC 9204 §5.2）。两个限额语义不同，都要判：
    ///   - max_field_section_size：QPACK 字段块大小 = 每条 (32 开销 + 名字 + 值)；
    ///   - max_header_list_size：未压缩的头部列表字节数 = 名字 + 值之和。
    /// 超限还硬发，严格对端会判 H3_EXCESSIVE_LOAD 直接断掉整条连接 —— 为一个响应
    /// 牺牲所有连接。`headers` 只传业务头部：`:status` 伪头部由编码路径自己补，
    /// 其开销在这里一并计入（名字 7 + 值 3）。
    pub fn acceptsFieldSection(self: PeerSettings, headers: []const Header) bool {
        var section: u64 = 42; // :status 的字段块开销（32 + 7 + 3）
        var list: u64 = 10; // :status 的未压缩开销（7 + 3）
        for (headers) |h| {
            const line: u64 = @as(u64, h.name.len) + @as(u64, h.value.len);
            section +|= 32;
            section +|= line;
            list +|= line;
        }
        return section <= self.max_field_section_size and list <= self.max_header_list_size;
    }
};

pub const ControlParseResult = enum {
    /// SETTINGS 已完整解析，调用方可停止缓存并释放该流缓冲
    parsed,
    /// 数据尚不完整，等后续重组
    incomplete,
    /// 帧序列非法（非控制流类型 / HEADERS 出现在控制流 / 设置编码残缺）
    malformed,
    missing_settings,
    settings_error,
    excessive_load,
};

/// 增量解析对端控制流（uni stream type 0x00）字节流并抽取 SETTINGS。
/// `data` 为已重组的连续字节（含首字节流类型）。解析成功后控制流其余帧
/// （GOAWAY/MAX_PUSH_ID/PRIORITY_UPDATE）合法但本端不消费，调用方可停止缓存。
pub fn parsePeerControlStream(data: []const u8, settings: *PeerSettings) ControlParseResult {
    if (settings.parsed) return .parsed;
    if (data.len == 0) return .incomplete;

    const ty_res = decodeVarInt(data) catch return .incomplete;
    if (ty_res.val != StreamType.CONTROL) return .malformed;

    var pos: usize = ty_res.len;
    while (pos < data.len) {
        const fr = decodeFrame(data[pos..]) catch |err| switch (err) {
            error.IncompleteFrame, error.UnexpectedEof => return .incomplete,
            else => return .malformed,
        };
        pos += fr.read_len;
        if (fr.frame_type != FrameType.SETTINGS) return .missing_settings;

        // Validate the entire payload before publishing any peer settings.
        var candidate = settings.*;
        var off: usize = 0;
        var identifiers: [256]u64 = undefined;
        var count: usize = 0;
        while (off < fr.payload.len) {
            if (count == identifiers.len) return .excessive_load;
            const id_res = decodeVarInt(fr.payload[off..]) catch return .malformed;
            const after_id = off + id_res.len;
            if (after_id >= fr.payload.len) return .malformed;
            const val_res = decodeVarInt(fr.payload[after_id..]) catch return .malformed;
            // Reserved HTTP/2 settings are forbidden; every identifier must be unique,
            // including unknown extensions.
            if (id_res.val >= 0x02 and id_res.val <= 0x05) return .settings_error;
            identifiers[count] = id_res.val;
            count += 1;
            candidate.apply(.{ .id = id_res.val, .value = val_res.val });
            off = after_id + val_res.len;
        }
        std.mem.sort(u64, identifiers[0..count], {}, std.sort.asc(u64));
        for (identifiers[@min(count, 1)..count], 1..) |id, i| {
            if (id == identifiers[i - 1]) return .settings_error;
        }
        settings.* = candidate;
        settings.parsed = true;
        return .parsed;
    }
    return .incomplete;
}

/// RFC 9204 §4.2/§4.3：每个端点都必须各自发起 QPACK 编码器流与解码器流。
/// 本端宣告 capacity=0，两条流只写类型字节、不发任何指令，但严格对端会校验其存在性。
pub const QPACK_ENCODER_STREAM_INIT = [_]u8{@intCast(StreamType.QPACK_ENCODER)};
pub const QPACK_DECODER_STREAM_INIT = [_]u8{@intCast(StreamType.QPACK_DECODER)};

/// 编码控制流初始序列（Stream Type + SETTINGS 帧）
/// 支持可配置 QPACK 动态表容量
pub fn encodeControlStreamInit(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
) !void {
    try encodeControlStreamInitWithDyn(out, allocator, SETTINGS_QPACK_MAX_TABLE_CAPACITY, SETTINGS_QPACK_BLOCKED_STREAMS);
}

/// 编码控制流初始序列（可配置 QPACK 动态表容量）
/// qpack_max_table_capacity > 0 时宣告动态表支持
pub fn encodeControlStreamInitWithDyn(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    qpack_max_table_capacity: u64,
    qpack_blocked_streams: u64,
) !void {
    // 1. 写入 Stream Type = 0x00 (Control Stream)
    try encodeVarInt(StreamType.CONTROL, out, allocator);

    // 2. 写入 SETTINGS 帧
    const default_settings = [_]Setting{
        .{ .id = SettingId.MAX_FIELD_SECTION_SIZE, .value = SETTINGS_MAX_HEADER_LIST_SIZE },
        .{ .id = SettingId.QPACK_MAX_TABLE_CAPACITY, .value = qpack_max_table_capacity },
        .{ .id = SettingId.QPACK_BLOCKED_STREAMS, .value = qpack_blocked_streams },
    };
    try encodeSettingsFrame(&default_settings, out, allocator);
}

/// 编码 HTTP/3 GOAWAY 帧（RFC 9114 §7.2.6：type=0x07，负载为单个 varint 标识符）。
/// 该帧只能落在控制流上（§7.2.6 "always sent on the control stream"），调用方负责
/// 追加到本端控制流的待发字节序列末尾（SETTINGS 之后，帧与帧天然顺序拼接）。
pub fn encodeGoaway(id: u64, out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    // 帧结构 = varint(type) + varint(length) + varint(id)：负载就那一个 varint，
    // 长度按编码规则直接算出来，不必先编进临时缓冲再量长度（也就不必为它分配内存）。
    try encodeVarInt(FrameType.GOAWAY, out, allocator);
    try encodeVarInt(varIntEncodedLen(id), out, allocator);
    try encodeVarInt(id, out, allocator);
}

/// QUIC varint 编码后的字节数（RFC 9000 §16：2-bit 前缀决定 1/2/4/8 字节）。
pub fn varIntEncodedLen(val: u64) u64 {
    if (val <= 0x3f) return 1;
    if (val <= 0x3fff) return 2;
    if (val <= 0x3fffffff) return 4;
    return 8;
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

inline fn isValidHeaderValue(val: []const u8) bool {
    var i: usize = 0;
    while (i + 16 <= val.len) : (i += 16) {
        const chunk: @Vector(16, u8) = val[i..][0..16].*;
        const has_zero = chunk == @as(@Vector(16, u8), @splat(0));
        const has_cr = chunk == @as(@Vector(16, u8), @splat('\r'));
        const has_lf = chunk == @as(@Vector(16, u8), @splat('\n'));
        if (@reduce(.Or, has_zero | has_cr | has_lf)) return false;
    }
    if (i + 8 <= val.len) {
        const chunk8: @Vector(8, u8) = val[i..][0..8].*;
        const has_zero8 = chunk8 == @as(@Vector(8, u8), @splat(0));
        const has_cr8 = chunk8 == @as(@Vector(8, u8), @splat('\r'));
        const has_lf8 = chunk8 == @as(@Vector(8, u8), @splat('\n'));
        if (@reduce(.Or, has_zero8 | has_cr8 | has_lf8)) return false;
        i += 8;
    }
    if (i + 4 <= val.len) {
        const chunk4: @Vector(4, u8) = val[i..][0..4].*;
        const has_zero4 = chunk4 == @as(@Vector(4, u8), @splat(0));
        const has_cr4 = chunk4 == @as(@Vector(4, u8), @splat('\r'));
        const has_lf4 = chunk4 == @as(@Vector(4, u8), @splat('\n'));
        if (@reduce(.Or, has_zero4 | has_cr4 | has_lf4)) return false;
        i += 4;
    }
    while (i < val.len) : (i += 1) {
        const ch = val[i];
        if (ch == 0 or ch == '\r' or ch == '\n') return false;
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
    var has_method = false;
    var has_path = false;
    var has_scheme = false;
    var has_authority = false;
    var regular_header_seen = false;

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
                    trailers_seen = true; // trailers 不含伪头部，不再扫描
                } else {
                    for (req.headers.items) |h| {
                        if (h.name.len == 0) return error.InvalidMessage;
                        if (h.name[0] == ':') {
                            if (regular_header_seen) return error.InvalidMessage;
                            if (std.mem.eql(u8, h.name, ":path")) {
                                if (has_path) return error.InvalidMessage;
                                if (!std.mem.eql(u8, h.value, "/") and !isValidHeaderValue(h.value)) return error.InvalidMessage;
                                req.path = h.value;
                                has_path = true;
                            } else if (std.mem.eql(u8, h.name, ":method")) {
                                if (has_method) return error.InvalidMessage;
                                if (!std.mem.eql(u8, h.value, "GET") and !std.mem.eql(u8, h.value, "POST") and !isValidHeaderValue(h.value)) return error.InvalidMessage;
                                req.method = h.value;
                                has_method = true;
                            } else if (std.mem.eql(u8, h.name, ":scheme")) {
                                if (has_scheme) return error.InvalidMessage;
                                if (!std.mem.eql(u8, h.value, "https") and !std.mem.eql(u8, h.value, "http") and !isValidHeaderValue(h.value)) return error.InvalidMessage;
                                req.scheme = h.value;
                                has_scheme = true;
                            } else if (std.mem.eql(u8, h.name, ":authority")) {
                                if (has_authority) return error.InvalidMessage;
                                if (!isValidHeaderValue(h.value)) return error.InvalidMessage;
                                req.authority = h.value;
                                has_authority = true;
                            } else if (std.mem.eql(u8, h.name, ":protocol")) {
                                if (!isValidHeaderValue(h.value)) return error.InvalidMessage;
                                // valid RFC 8441 extended CONNECT pseudo-header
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

    // 伪头部完整性验证 (RFC 9114 §4.3.1)；CONNECT 可省略 :path 和 :scheme
    if (!has_method) return error.MissingPseudoHeaderMethod;
    if (!has_path and !std.mem.eql(u8, req.method, "CONNECT")) return error.MissingPseudoHeaderPath;
    if (!has_scheme and !std.mem.eql(u8, req.method, "CONNECT")) return error.MissingPseudoHeaderScheme;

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

test "server: parsePeerControlStream 抽取对端 SETTINGS 并对残缺/违例分级" {
    const allocator = std.testing.allocator;

    // 1. 完整序列：type 0x00 + SETTINGS
    var ctrl: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl.deinit(allocator);
    try encodeControlStreamInit(&ctrl, allocator);
    var ps = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.parsed, parsePeerControlStream(ctrl.items, &ps));
    try std.testing.expect(ps.parsed);
    try std.testing.expectEqual(SETTINGS_QPACK_MAX_TABLE_CAPACITY, ps.qpack_max_table_capacity);
    try std.testing.expectEqual(SETTINGS_MAX_HEADER_LIST_SIZE, ps.max_header_list_size);
    try std.testing.expectEqual(@as(u64, SETTINGS_MAX_HEADER_LIST_SIZE), ps.max_field_section_size);

    // 2. 截断：只给类型字节 → incomplete（不得误判为已解析）
    var ps2 = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.incomplete, parsePeerControlStream(&[_]u8{@intCast(StreamType.CONTROL)}, &ps2));
    try std.testing.expect(!ps2.parsed);

    // 3. 非控制流类型 → malformed
    var ps3 = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.malformed, parsePeerControlStream(&[_]u8{ 0x02, 0x00 }, &ps3));

    // 4. 控制流上出现 HEADERS 帧 → malformed
    var bad: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer bad.deinit(allocator);
    try encodeVarInt(StreamType.CONTROL, &bad, allocator);
    try encodeFrame(FrameType.HEADERS, &[_]u8{0x01}, &bad, allocator);
    var ps4 = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.missing_settings, parsePeerControlStream(bad.items, &ps4));

    // 5. 未知设置标识符被忽略而非报错（RFC 9114 §7.2.4.2）
    var unk: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer unk.deinit(allocator);
    try encodeVarInt(StreamType.CONTROL, &unk, allocator);
    var payload: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer payload.deinit(allocator);
    try encodeVarInt(0x0909, &payload, allocator);
    try encodeVarInt(7, &payload, allocator);
    try encodeFrame(FrameType.SETTINGS, payload.items, &unk, allocator);
    var ps5 = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.parsed, parsePeerControlStream(unk.items, &ps5));
    try std.testing.expectEqual(std.math.maxInt(u64), ps5.max_field_section_size);
}

test "server: HTTP/3 VarInt roundtrip" {
    const allocator = std.testing.allocator;
    const test_values = [_]u64{ 0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824, 4611686018427387903 };

    for (test_values) |expected| {
        var buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
        defer buf.deinit(allocator);

        try encodeVarInt(expected, &buf, allocator);
        const decoded = try decodeVarInt(buf.items);
        try std.testing.expectEqual(expected, decoded.val);
        try std.testing.expectEqual(buf.items.len, decoded.len);
    }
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

test "server: HTTP/3 Control Stream and Settings Frame encode/decode" {
    const allocator = std.testing.allocator;
    var ctrl_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl_buf.deinit(allocator);

    try encodeControlStreamInit(&ctrl_buf, allocator);
    try std.testing.expect(ctrl_buf.items.len > 0);

    // 验证 Stream Type
    const stream_type_res = try decodeVarInt(ctrl_buf.items);
    try std.testing.expectEqual(StreamType.CONTROL, stream_type_res.val);

    // 验证 SETTINGS 帧
    const frame = try decodeFrame(ctrl_buf.items[stream_type_res.len..]);
    try std.testing.expectEqual(FrameType.SETTINGS, frame.frame_type);

    var settings: std.ArrayListUnmanaged(Setting) = .{ .items = &.{}, .capacity = 0 };
    defer settings.deinit(allocator);
    try decodeSettingsFrame(frame.payload, &settings, allocator);
    try std.testing.expectEqual(@as(usize, 3), settings.items.len);
    try std.testing.expectEqual(SettingId.MAX_FIELD_SECTION_SIZE, settings.items[0].id);
    try std.testing.expectEqual(@as(u64, 65536), settings.items[0].value);
    try std.testing.expectEqual(SettingId.QPACK_MAX_TABLE_CAPACITY, settings.items[1].id);
    try std.testing.expectEqual(SETTINGS_QPACK_MAX_TABLE_CAPACITY, settings.items[1].value);
}

test "server: PeerSettings 头部额度：字段块与未压缩列表分别裁决" {
    const h = [_]Header{.{ .name = "content-type", .value = "text/plain" }};
    var ps = PeerSettings{};
    // 默认额度放行。字节账：:status = 10 未压缩 / 42 字段块；
    // content-type+text/plain = 22 未压缩 / 54 字段块 → 合计 32 / 96。
    try std.testing.expect(ps.acceptsFieldSection(&h));
    ps.max_field_section_size = 95;
    try std.testing.expect(!ps.acceptsFieldSection(&h));
    ps.max_field_section_size = 96;
    try std.testing.expect(ps.acceptsFieldSection(&h));
    ps.max_header_list_size = 31;
    try std.testing.expect(!ps.acceptsFieldSection(&h));
    ps.max_header_list_size = 32;
    try std.testing.expect(ps.acceptsFieldSection(&h));
    // 额度为 0 的对端：连裸 :status 都装不下
    ps.max_field_section_size = 0;
    ps.max_header_list_size = 0;
    try std.testing.expect(!ps.acceptsFieldSection(&h));
    try std.testing.expect(!ps.acceptsFieldSection(&.{}));
}

test "server: encodeGoaway 产出 RFC 9114 §7.2.6 的帧字节" {
    var out = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
    defer out.deinit(std.testing.allocator);

    try encodeGoaway(0, &out, std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x07, 0x01, 0x00 }, out.items);

    out.clearRetainingCapacity();
    // 1020 落在双字节 varint 区间：(1020|0x4000) 大端 = 0x43FC
    try encodeGoaway(1020, &out, std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x07, 0x02, 0x43, 0xfc }, out.items);
}

test "server: HTTP/3 ResponseTemplate matches dynamic encodeResponse exactly" {
    const allocator = std.testing.allocator;
    const default_headers = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
        .{ .name = "alt-svc", .value = "h3=\":8443\"; ma=86400; persist=1" },
    };

    // 1. Verify ROOT_200_FINAL
    const root_tmpl = getResponseTemplate(200, &default_headers, "Hello Final");
    try std.testing.expect(root_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.ROOT_200_FINAL, root_tmpl.?);

    // 2. Verify STATUS_200_FINAL
    const status_tmpl = getResponseTemplate(200, &default_headers, "UP-AND-OK");
    try std.testing.expect(status_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.STATUS_200_FINAL, status_tmpl.?);

    // 3. Verify NOT_FOUND_404_FINAL
    const not_found_tmpl = getResponseTemplate(404, &default_headers, "Not Found");
    try std.testing.expect(not_found_tmpl != null);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.NOT_FOUND_404_FINAL, not_found_tmpl.?);

    // 4. Verify encodeResponse uses template
    var wire: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer wire.deinit(allocator);
    try encodeResponse(.{
        .status = 200,
        .headers = &default_headers,
        .body = "Hello Final",
    }, &wire, allocator);
    try std.testing.expectEqualSlices(u8, ResponseTemplate.ROOT_200_FINAL, wire.items);
}

test "server: GOAWAY frame parse" {
    // GOAWAY 帧 payload: varint stream ID
    const payload = [_]u8{0x00}; // stream ID = 0
    const info = try parseGoAway(&payload);
    try std.testing.expectEqual(@as(u64, 0), info.max_id);
}

test "server: GOAWAY frame parse large ID" {
    // stream ID = 100 encoded as QUIC varint (RFC 9000 §16)
    // 100 = 0x64, prefix=00 (1 byte), so byte = 0b00_1100100 = 0x64
    // But 100 > 63, so needs 2 bytes: 0b01_000000 0b0_1100100 = 0x40 0x64
    const payload = [_]u8{ 0x40, 0x64 };
    const info = try parseGoAway(&payload);
    try std.testing.expectEqual(@as(u64, 100), info.max_id);
}

test "server: PRIORITY_UPDATE frame parse" {
    // 1. 兼容旧二进制格式
    const payload = [_]u8{ 0x00, 0x03 };
    const pf = try parsePriorityUpdate(&payload);
    try std.testing.expectEqual(@as(u64, 0), pf.element_id);
    try std.testing.expectEqual(@as(u8, 3), pf.urgency);
    try std.testing.expect(!pf.incremental);

    // 2. RFC 9218 §2 标准 ASCII 字典: "u=5, i"
    const p2 = "\x04u=5, i";
    const pf2 = try parsePriorityUpdate(p2);
    try std.testing.expectEqual(@as(u64, 4), pf2.element_id);
    try std.testing.expectEqual(@as(u8, 5), pf2.urgency);
    try std.testing.expect(pf2.incremental);

    // 3. RFC 9218 §2 标准 ASCII 字典: "u=0"
    const p3 = "\x08u=0";
    const pf3 = try parsePriorityUpdate(p3);
    try std.testing.expectEqual(@as(u64, 8), pf3.element_id);
    try std.testing.expectEqual(@as(u8, 0), pf3.urgency);
    try std.testing.expect(!pf3.incremental);

    // 4. RFC 9218 §2 标准 ASCII 字典: "i=?1"
    const p4 = "\x00i=?1";
    const pf4 = try parsePriorityUpdate(p4);
    try std.testing.expectEqual(@as(u64, 0), pf4.element_id);
    try std.testing.expectEqual(@as(u8, 3), pf4.urgency); // 默认 3
    try std.testing.expect(pf4.incremental);

    // 5. 往返编解码验证
    var out: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer out.deinit(std.testing.allocator);
    try encodePriorityUpdate(.{ .element_id = 12, .urgency = 2, .incremental = true }, &out, std.testing.allocator);
    const decoded_fr = try decodeFrame(out.items);
    try std.testing.expectEqual(FrameType.PRIORITY_UPDATE_REQUEST, decoded_fr.frame_type);
    const pf_rt = try parsePriorityUpdate(decoded_fr.payload);
    try std.testing.expectEqual(@as(u64, 12), pf_rt.element_id);
    try std.testing.expectEqual(@as(u8, 2), pf_rt.urgency);
    try std.testing.expect(pf_rt.incremental);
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

test "server: SETTINGS frame with dynamic table capacity" {
    const allocator = std.testing.allocator;
    var ctrl_buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer ctrl_buf.deinit(allocator);
    try encodeControlStreamInitWithDyn(&ctrl_buf, allocator, 4096, 100);
    try std.testing.expect(ctrl_buf.items.len > 0);

    const stream_type_res = try decodeVarInt(ctrl_buf.items);
    try std.testing.expectEqual(StreamType.CONTROL, stream_type_res.val);

    const frame = try decodeFrame(ctrl_buf.items[stream_type_res.len..]);
    try std.testing.expectEqual(FrameType.SETTINGS, frame.frame_type);

    var settings: std.ArrayListUnmanaged(Setting) = .{ .items = &.{}, .capacity = 0 };
    defer settings.deinit(allocator);
    try decodeSettingsFrame(frame.payload, &settings, allocator);
    try std.testing.expectEqual(@as(usize, 3), settings.items.len);

    var has_dyn_cap = false;
    for (settings.items) |s| {
        if (s.id == SettingId.QPACK_MAX_TABLE_CAPACITY and s.value == 4096) {
            has_dyn_cap = true;
        }
    }
    try std.testing.expect(has_dyn_cap);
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

test "server: peer settings reject duplicates and reserved identifiers atomically" {
    const invalid = [_][]const u8{
        &.{ 0x00, 0x04, 0x04, 0x01, 0x01, 0x01, 0x02 },
        &.{ 0x00, 0x04, 0x02, 0x02, 0x00 },
        &.{ 0x00, 0x04, 0x02, 0x05, 0x00 },
        &.{ 0x00, 0x21, 0x00 },
        &.{ 0x00, 0x04, 0x01, 0x01 },
    };
    for (invalid) |bytes| {
        var settings = PeerSettings{};
        const expected: ControlParseResult = if (bytes[1] == 0x21) .missing_settings else if (bytes.len == 4) .malformed else .settings_error;
        try std.testing.expectEqual(expected, parsePeerControlStream(bytes, &settings));
        try std.testing.expect(!settings.parsed);
        try std.testing.expectEqual(@as(u64, 0), settings.qpack_max_table_capacity);
    }
}

test "server: peer settings bound unique identifiers and detect duplicate unknown identifiers" {
    const a = std.testing.allocator;
    var payload: std.ArrayListUnmanaged(u8) = .empty;
    defer payload.deinit(a);
    var wire: std.ArrayListUnmanaged(u8) = .empty;
    defer wire.deinit(a);
    for (0..256) |i| {
        try encodeVarInt(0x100 + i, &payload, a);
        try encodeVarInt(0, &payload, a);
    }
    try encodeVarInt(StreamType.CONTROL, &wire, a);
    try encodeFrame(FrameType.SETTINGS, payload.items, &wire, a);
    var ok = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.parsed, parsePeerControlStream(wire.items, &ok));

    try encodeVarInt(0x100, &payload, a);
    try encodeVarInt(0, &payload, a);
    wire.clearRetainingCapacity();
    try encodeVarInt(StreamType.CONTROL, &wire, a);
    try encodeFrame(FrameType.SETTINGS, payload.items, &wire, a);
    var excessive = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.excessive_load, parsePeerControlStream(wire.items, &excessive));
    try std.testing.expect(!excessive.parsed);

    payload.clearRetainingCapacity();
    try encodeVarInt(0x100, &payload, a);
    try encodeVarInt(0, &payload, a);
    try encodeVarInt(0x100, &payload, a);
    try encodeVarInt(1, &payload, a);
    wire.clearRetainingCapacity();
    try encodeVarInt(StreamType.CONTROL, &wire, a);
    try encodeFrame(FrameType.SETTINGS, payload.items, &wire, a);
    var duplicate = PeerSettings{};
    try std.testing.expectEqual(ControlParseResult.settings_error, parsePeerControlStream(wire.items, &duplicate));
}
