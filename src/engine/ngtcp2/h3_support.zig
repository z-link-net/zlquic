//! ngtcp2 引擎的 HTTP/3 扩展能力：推送、优先级、控制帧与 RFC 9220 隧道。
// ============================================================================
// 与 native 引擎共享 HTTP/3 线格式；本模块只操作 ngtcp2 ConnectionContext/Stream
// 的通用状态字段，避免把协议细节继续堆进 engine.zig。
// ============================================================================
const std = @import("std");
const binding = @import("binding.zig");
const c = binding.c;
const http3_server = @import("../../http3/server.zig");
const server_control = @import("../../http3/server_control.zig");
const qpack = @import("../../http3/qpack.zig");
const stream_mod = @import("../../quic/stream.zig");
const conn_mod = @import("../../quic/connection.zig");
const logging = @import("../../logging.zig");
const trait = @import("../trait.zig");
const Stream = stream_mod.Stream;
const Connection = conn_mod.Connection;

pub const StreamPriorityMap = std.AutoHashMapUnmanaged(i64, http3_server.PriorityField);
pub const PushPriorityMap = std.AutoHashMapUnmanaged(u64, http3_server.PriorityField);
pub const PushStreamMap = std.AutoHashMapUnmanaged(u64, i64);

pub const max_h3_pushes_per_response: usize = 2;
pub const max_h3_push_body_bytes: usize = 64 * 1024;

pub const RouteDecision = struct {
    status: u16,
    body: []const u8,
    headers: []const http3_server.Header,
    deferred: bool = false,
    tunnel: bool = false,
    body_stable: bool = false,
    dispatch_err: ?anyerror = null,
};

pub fn decideResponse(engine: anytype, req: *const http3_server.Request, alloc: std.mem.Allocator) RouteDecision {
    if (engine.http3_dispatcher) |disp| {
        var resp = http3_server.Response{};
        disp.dispatch_fn(disp.ctx, req, &resp, alloc) catch |err| {
            return .{ .status = 500, .body = "Internal Server Error", .headers = &.{}, .dispatch_err = err };
        };
        return .{
            .status = resp.status,
            .body = resp.body,
            .headers = resp.headers,
            .deferred = resp.deferred,
            .tunnel = resp.tunnel,
            .body_stable = resp.body_stable,
        };
    }
    engine.counters.h3_no_dispatcher +|= 1;
    return .{ .status = 501, .body = "Not Implemented", .headers = &.{} };
}

fn connIdSlice(ctx: anytype) []const u8 {
    return ctx.cid.data[0..ctx.cid.len];
}

fn collectPushPaths(
    headers: []const http3_server.Header,
    paths: *[max_h3_pushes_per_response][256]u8,
    lens: *[max_h3_pushes_per_response]usize,
) usize {
    var n: usize = 0;
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "link")) continue;
        if (n >= max_h3_pushes_per_response) break;
        const value = h.value;
        var has_preload = false;
        var idx: usize = 0;
        while (idx + 4 <= value.len) : (idx += 1) {
            if (std.ascii.eqlIgnoreCase(value[idx .. idx + 4], "rel=")) {
                var pos = idx + 4;
                if (pos < value.len and value[pos] == '"') pos += 1;
                if (pos + 7 <= value.len and std.ascii.eqlIgnoreCase(value[pos .. pos + 7], "preload")) {
                    has_preload = true;
                    break;
                }
            }
        }
        if (!has_preload) continue;
        const lt = std.mem.indexOfScalar(u8, value, '<') orelse continue;
        const gt = std.mem.indexOfScalarPos(u8, value, lt + 1, '>') orelse continue;
        const ppath = std.mem.trim(u8, value[lt + 1 .. gt], " \t");
        if (ppath.len == 0 or ppath.len > paths[n].len or ppath[0] != '/') continue;
        if (std.mem.indexOf(u8, ppath, "://") != null) continue;
        @memcpy(paths[n][0..ppath.len], ppath);
        lens[n] = ppath.len;
        n += 1;
    }
    return n;
}

/// 根据响应头 `Link: <path>; rel=preload` 触发 H3 服务器推送：每个推送资源开一条
/// server-uni 推送流，并把对应 PUSH_PROMISE 帧追加到 `promise_bytes`（由调用方写到
/// 请求流响应之前）。遵守对端 MAX_PUSH_ID、QUIC server-uni 流额度与 64 KiB 正文上限。
pub fn executePushPromises(
    ctx: anytype,
    qc: *Connection,
    req: *const http3_server.Request,
    headers: []const http3_server.Header,
    promise_bytes: *std.ArrayListUnmanaged(u8),
) void {
    const engine = ctx.engine;
    const allocator = engine.allocator;
    const disp = engine.http3_dispatcher orelse return;
    const max_push = ctx.peer_max_push_id orelse return;

    var paths: [max_h3_pushes_per_response][256]u8 = undefined;
    var lens: [max_h3_pushes_per_response]usize = [_]usize{0} ** max_h3_pushes_per_response;
    const count = collectPushPaths(headers, &paths, &lens);
    if (count == 0) return;

    for (0..count) |pi| {
        if (ctx.next_push_id > max_push) return;
        const ppath = paths[pi][0..lens[pi]];
        const push_id = ctx.next_push_id;

        var preq = http3_server.Request{
            .method = "GET",
            .path = ppath,
            .scheme = if (req.scheme.len > 0) req.scheme else "https",
            .authority = req.authority,
            .peer_ip4 = req.peer_ip4,
            .peer_known = req.peer_known,
            .peer_ip6 = req.peer_ip6,
            .peer_is_v6 = req.peer_is_v6,
        };
        var pres_arena = std.heap.ArenaAllocator.init(allocator);
        defer pres_arena.deinit();
        var pres = http3_server.Response{};
        disp.dispatch_fn(disp.ctx, &preq, &pres, pres_arena.allocator()) catch continue;
        if (pres.deferred or pres.tunnel or pres.status != 200) continue;
        if (pres.body.len > max_h3_push_body_bytes) continue;

        var sbuf: std.ArrayListUnmanaged(u8) = .empty;
        defer sbuf.deinit(allocator);
        http3_server.encodeVarInt(http3_server.StreamType.PUSH, &sbuf, allocator) catch continue;
        http3_server.encodeVarInt(push_id, &sbuf, allocator) catch continue;
        http3_server.encodeResponse(.{
            .status = pres.status,
            .headers = pres.headers,
            .body = pres.body,
        }, &sbuf, allocator) catch continue;

        var qblock: std.ArrayListUnmanaged(u8) = .empty;
        defer qblock.deinit(allocator);
        const authority = if (req.authority.len > 0) req.authority else "localhost";
        const scheme = if (req.scheme.len > 0) req.scheme else "https";
        const fields = [_]qpack.Header{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = scheme },
            .{ .name = ":authority", .value = authority },
            .{ .name = ":path", .value = ppath },
        };
        qpack.encodeHeaders(fields[0..], &qblock, allocator) catch continue;

        var payload: std.ArrayListUnmanaged(u8) = .empty;
        defer payload.deinit(allocator);
        http3_server.encodeVarInt(push_id, &payload, allocator) catch continue;
        payload.appendSlice(allocator, qblock.items) catch continue;

        var frame_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer frame_buf.deinit(allocator);
        http3_server.encodeFrame(http3_server.FrameType.PUSH_PROMISE, payload.items, &frame_buf, allocator) catch continue;

        const prev_promises = promise_bytes.items.len;
        promise_bytes.appendSlice(allocator, frame_buf.items) catch continue;

        var push_stream_id: i64 = 0;
        if (c.ngtcp2_conn_open_uni_stream(ctx.conn, &push_stream_id, null) != 0) {
            promise_bytes.items.len = prev_promises;
            return;
        }
        const pstream = qc.getOrCreateStream(push_stream_id) catch {
            promise_bytes.items.len = prev_promises;
            return;
        };
        _ = c.ngtcp2_conn_set_stream_user_data(ctx.conn, push_stream_id, pstream);
        pstream.h3_uni_type = @intCast(http3_server.StreamType.PUSH);
        pstream.h3_drop_rx = true;
        _ = pstream.write(sbuf.items) catch {
            promise_bytes.items.len = prev_promises;
            return;
        };
        qc.markStreamTxPending(push_stream_id);

        if (ctx.push_stream_ids.get(push_id) != null or ctx.push_stream_ids.count() < http3_server.max_priority_entries) {
            ctx.push_stream_ids.put(allocator, push_id, push_stream_id) catch return;
        }
        if (ctx.push_priorities.get(push_id)) |pf| {
            if (ctx.stream_priorities.get(push_stream_id) == null and ctx.stream_priorities.count() >= http3_server.max_priority_entries) {
                ctx.stream_priorities.clearAndFree(allocator);
            }
            ctx.stream_priorities.put(allocator, push_stream_id, pf) catch {
                return;
            };
        }
        ctx.next_push_id += 1;
    }
}

fn applyPeerControlFrame(ctx: anytype, stream_id: i64, frame_type: u64, payload: []const u8) bool {
    _ = stream_id;
    switch (frame_type) {
        http3_server.FrameType.SETTINGS => {
            if (ctx.peer_h3_settings.parsed) return false;
            const res = server_control.applySettingsPayload(payload, &ctx.peer_h3_settings);
            if (res != .parsed) return false;
            std.log.debug("[H3_PEER_SETTINGS] qpack_cap={} max_field_section={} max_header_list={}", .{
                ctx.peer_h3_settings.qpack_max_table_capacity,
                ctx.peer_h3_settings.max_field_section_size,
                ctx.peer_h3_settings.max_header_list_size,
            });
            return true;
        },
        http3_server.FrameType.MAX_PUSH_ID => {
            const id_res = http3_server.decodeVarInt(payload) catch return false;
            if (id_res.len != payload.len) return false;
            if (ctx.peer_max_push_id) |prev| {
                if (id_res.val < prev) return false;
            }
            ctx.peer_max_push_id = id_res.val;
            return true;
        },
        http3_server.FrameType.PRIORITY_UPDATE_REQUEST => {
            const pf = http3_server.parsePriorityUpdate(payload) catch return true;
            if (pf.element_id > std.math.maxInt(i64)) return true;
            const sid: i64 = @intCast(pf.element_id);
            if ((sid & 3) != 0) return true;
            if (ctx.stream_priorities.get(sid) == null and ctx.stream_priorities.count() >= http3_server.max_priority_entries) {
                ctx.stream_priorities.clearAndFree(ctx.engine.allocator);
            }
            ctx.stream_priorities.put(ctx.engine.allocator, sid, pf) catch return true;
            return true;
        },
        http3_server.FrameType.DATA, http3_server.FrameType.HEADERS => return false,
        http3_server.FrameType.PRIORITY_UPDATE_PUSH => {
            const pf = http3_server.parsePriorityUpdate(payload) catch return true;
            if (ctx.push_priorities.get(pf.element_id) == null and ctx.push_priorities.count() >= http3_server.max_priority_entries) {
                ctx.push_priorities.clearAndFree(ctx.engine.allocator);
            }
            ctx.push_priorities.put(ctx.engine.allocator, pf.element_id, pf) catch return true;
            if (ctx.push_stream_ids.get(pf.element_id)) |sid| {
                if (ctx.stream_priorities.get(sid) == null and ctx.stream_priorities.count() >= http3_server.max_priority_entries) {
                    ctx.stream_priorities.clearAndFree(ctx.engine.allocator);
                }
                ctx.stream_priorities.put(ctx.engine.allocator, sid, pf) catch return true;
            }
            return true;
        },
        else => return true,
    }
}

fn markControlMalformed(ctx: anytype, stream: *Stream, stream_id: i64) void {
    ctx.engine.peer_log.h3_peer_ctrl_malformed.log(.warn, "[H3_PEER_CTRL_MALFORMED] stream_id={} rx_len={}", .{ stream_id, stream.getRxData().len });
    stream.h3_drop_rx = true;
    stream.discardRx();
    if (comptime @hasField(@TypeOf(ctx.*), "h3_control_error")) ctx.h3_control_error = true;
}

/// 增量消费对端控制流：首帧必须是 SETTINGS，后续消费 MAX_PUSH_ID 与
/// PRIORITY_UPDATE_REQUEST/PUSH（RFC 9114 §7.2 + RFC 9218 §7.1）。
pub fn consumeControlStream(ctx: anytype, stream_id: i64, stream: *Stream) void {
    if (!ctx.peer_ctrl_type_consumed) {
        const data = stream.getRxData();
        if (data.len == 0) return;
        const ty = http3_server.decodeVarInt(data) catch return;
        if (ty.val != http3_server.StreamType.CONTROL) {
            markControlMalformed(ctx, stream, stream_id);
            return;
        }
        stream.consumeRx(ty.len) catch return;
        ctx.peer_ctrl_type_consumed = true;
    }
    while (true) {
        const data = stream.getRxData();
        if (data.len == 0) return;
        const frame = http3_server.decodeFrame(data) catch |err| switch (err) {
            error.IncompleteFrame, error.UnexpectedEof => return,
            else => {
                markControlMalformed(ctx, stream, stream_id);
                return;
            },
        };
        if (!ctx.peer_h3_settings.parsed and frame.frame_type != http3_server.FrameType.SETTINGS) {
            markControlMalformed(ctx, stream, stream_id);
            return;
        }
        if (!applyPeerControlFrame(ctx, stream_id, frame.frame_type, frame.payload)) {
            markControlMalformed(ctx, stream, stream_id);
            return;
        }
        stream.consumeRx(frame.read_len) catch return;
        if (ctx.peer_h3_settings.parsed and stream.getRxData().len == 0) return;
    }
}

fn tunnelMalformed(ctx: anytype, stream: *Stream, stream_id: i64) void {
    ctx.engine.peer_log.h3_tunnel_malformed.log(.warn, "[H3_TUNNEL_MALFORMED] stream_id={} rx_len={}", .{ stream_id, stream.getRxData().len });
    stream.h3_tunnel = false;
    if (!stream.h3_tun_ended) {
        stream.h3_tun_ended = true;
        notifyTunnelReset(ctx, stream_id);
    }
}

/// 增量消费隧道流上的 HTTP/3 帧：DATA 帧载荷交付业务层，其它帧跳过。
pub fn feedTunnel(ctx: anytype, stream_id: i64, stream: *Stream, bytes: []const u8) void {
    const disp = ctx.engine.http3_dispatcher orelse return;
    const cbs = disp.tunnel orelse return;
    var off: usize = 0;
    while (off < bytes.len) {
        switch (stream.h3_tun_state) {
            .frame_type, .frame_len => {
                if (stream.h3_tun_varint_len >= stream.h3_tun_varint.len) {
                    tunnelMalformed(ctx, stream, stream_id);
                    return;
                }
                stream.h3_tun_varint[stream.h3_tun_varint_len] = bytes[off];
                stream.h3_tun_varint_len += 1;
                off += 1;
                const need: u8 = @as(u8, 1) << @intCast(stream.h3_tun_varint[0] >> 6);
                if (stream.h3_tun_varint_len < need) continue;
                const val = blk: {
                    const dv = http3_server.decodeVarInt(stream.h3_tun_varint[0..need]) catch {
                        tunnelMalformed(ctx, stream, stream_id);
                        return;
                    };
                    break :blk dv.val;
                };
                stream.h3_tun_varint_len = 0;
                if (stream.h3_tun_state == .frame_type) {
                    stream.h3_tun_frame_type = val;
                    stream.h3_tun_state = .frame_len;
                } else {
                    stream.h3_tun_remaining = val;
                    if (val == 0) {
                        stream.h3_tun_state = .frame_type;
                    } else if (stream.h3_tun_frame_type == http3_server.FrameType.DATA) {
                        stream.h3_tun_state = .data;
                    } else {
                        stream.h3_tun_state = .skip;
                    }
                }
            },
            .data => {
                const avail = bytes.len - off;
                const take: usize = @intCast(@min(stream.h3_tun_remaining, avail));
                cbs.on_data(disp.ctx, connIdSlice(ctx), stream_id, bytes[off .. off + take]);
                off += take;
                stream.h3_tun_remaining -= take;
                if (stream.h3_tun_remaining == 0) stream.h3_tun_state = .frame_type;
            },
            .skip => {
                const avail = bytes.len - off;
                const take: usize = @intCast(@min(stream.h3_tun_remaining, avail));
                off += take;
                stream.h3_tun_remaining -= take;
                if (stream.h3_tun_remaining == 0) stream.h3_tun_state = .frame_type;
            },
        }
    }
}

pub fn pumpTunnel(ctx: anytype, stream: *Stream, skip: usize) !void {
    const rx = stream.getRxData();
    if (rx.len > skip) feedTunnel(ctx, stream.id, stream, rx[skip..]);
    if (stream.fin_received) notifyTunnelEnd(ctx, stream.id, stream);
    if (rx.len > 0) try stream.consumeRx(rx.len);
}

/// 未收全请求帧时仅解析 HEADERS 前缀，识别 RFC 9220 扩展 CONNECT 并立即派发。
pub fn parseConnectHead(data: []const u8, allocator: std.mem.Allocator) ?http3_server.Request {
    const maybe = http3_server.parseRequestHead(data, allocator) catch return null;
    var head = maybe orelse return null;
    if (std.mem.eql(u8, head.req.method, "CONNECT")) return head.req;
    head.req.deinit(allocator);
    return null;
}

pub fn notifyTunnelEnd(ctx: anytype, stream_id: i64, stream: *Stream) void {
    if (stream.h3_tun_ended) return;
    stream.h3_tun_ended = true;
    const disp = ctx.engine.http3_dispatcher orelse return;
    const cbs = disp.tunnel orelse return;
    cbs.on_end(disp.ctx, connIdSlice(ctx), stream_id);
}

pub fn notifyTunnelReset(ctx: anytype, stream_id: i64) void {
    const disp = ctx.engine.http3_dispatcher orelse return;
    const cbs = disp.tunnel orelse return;
    cbs.on_reset(disp.ctx, connIdSlice(ctx), stream_id);
}

fn streamPriorityLess(priorities: *const StreamPriorityMap, a_id: i64, b_id: i64) bool {
    const default = http3_server.PriorityField{ .element_id = 0, .urgency = 3, .incremental = false };
    const pa = priorities.get(a_id) orelse default;
    const pb = priorities.get(b_id) orelse default;
    if (pa.urgency != pb.urgency) return pa.urgency < pb.urgency;
    if (pa.incremental != pb.incremental) return !pa.incremental;
    return a_id < b_id;
}

/// RFC 9218：按 urgency 升序（0 最高）、同 urgency 非 incremental 优先对 TX 流排序。
pub fn sortStreamsByPriority(items: []i64, priorities: *const StreamPriorityMap) void {
    if (items.len < 2 or priorities.count() == 0) return;
    var i: usize = 1;
    while (i < items.len) : (i += 1) {
        const key = items[i];
        var j = i;
        while (j > 0 and streamPriorityLess(priorities, key, items[j - 1])) : (j -= 1) {
            items[j] = items[j - 1];
        }
        items[j] = key;
    }
}

test "ngtcp2 h3_support: priority sort orders urgency and incremental" {
    var map: StreamPriorityMap = .empty;
    defer map.deinit(std.testing.allocator);
    const a = std.testing.allocator;
    try map.put(a, 4, .{ .element_id = 4, .urgency = 5, .incremental = false });
    try map.put(a, 8, .{ .element_id = 8, .urgency = 1, .incremental = true });
    try map.put(a, 12, .{ .element_id = 12, .urgency = 1, .incremental = false });

    var ids = [_]i64{ 0, 4, 8, 12 };
    sortStreamsByPriority(ids[0..], &map);
    try std.testing.expectEqual(@as(i64, 12), ids[0]);
    try std.testing.expectEqual(@as(i64, 8), ids[1]);
    try std.testing.expectEqual(@as(i64, 0), ids[2]);
    try std.testing.expectEqual(@as(i64, 4), ids[3]);
}

const FakeEngine = struct {
    allocator: std.mem.Allocator,
    peer_log: struct {
        h3_peer_ctrl_malformed: logging.LogThrottle = .{},
        h3_tunnel_malformed: logging.LogThrottle = .{},
    } = .{},
    http3_dispatcher: ?trait.Http3Dispatcher = null,
};

const TestCtx = struct {
    engine: *FakeEngine,
    peer_h3_settings: http3_server.PeerSettings = .{},
    peer_ctrl_stream_id: ?i64 = null,
    peer_ctrl_type_consumed: bool = false,
    peer_max_push_id: ?u64 = null,
    next_push_id: u64 = 0,
    stream_priorities: StreamPriorityMap = .{},
    push_priorities: PushPriorityMap = .{},
    push_stream_ids: PushStreamMap = .{},
    cid: trait.ConnectionId = trait.ConnectionId.init(&.{ 0xaa, 0xbb, 0xcc, 0xdd }),

    fn deinit(self: *TestCtx) void {
        const a = self.engine.allocator;
        self.stream_priorities.deinit(a);
        self.push_priorities.deinit(a);
        self.push_stream_ids.deinit(a);
    }
};

test "ngtcp2 h3_support: control stream consumes SETTINGS, MAX_PUSH_ID and PRIORITY_UPDATE" {
    const allocator = std.testing.allocator;
    var fake = FakeEngine{ .allocator = allocator };
    var ctx = TestCtx{ .engine = &fake };
    defer ctx.deinit();

    var bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer bytes.deinit(allocator);
    try http3_server.encodeVarInt(http3_server.StreamType.CONTROL, &bytes, allocator);
    try http3_server.encodeSettingsFrame(&.{}, &bytes, allocator);

    var payload: std.ArrayListUnmanaged(u8) = .empty;
    defer payload.deinit(allocator);
    try http3_server.encodeVarInt(5, &payload, allocator);
    try http3_server.encodeFrame(http3_server.FrameType.MAX_PUSH_ID, payload.items, &bytes, allocator);

    try http3_server.encodePriorityUpdate(.{ .element_id = 4, .urgency = 1, .incremental = false }, &bytes, allocator);
    try http3_server.encodePriorityUpdate(.{ .element_type = 1, .element_id = 0, .urgency = 0, .incremental = true }, &bytes, allocator);

    const stream = try Stream.init(allocator, 3);
    defer stream.deinit();
    stream.h3_uni_type = 0x00;
    try stream.ingestRxDataAtOffset(0, bytes.items, false);
    consumeControlStream(&ctx, 3, stream);

    try std.testing.expect(ctx.peer_h3_settings.parsed);
    try std.testing.expectEqual(@as(?u64, 5), ctx.peer_max_push_id);
    try std.testing.expectEqual(@as(u8, 1), ctx.stream_priorities.get(4).?.urgency);
    try std.testing.expectEqual(@as(u8, 0), ctx.push_priorities.get(0).?.urgency);
    try std.testing.expect(ctx.push_priorities.get(0).?.incremental);
    try std.testing.expectEqual(@as(usize, 0), stream.getRxData().len);
}

const TunnelRecorder = struct {
    data: [64]u8 = undefined,
    data_len: usize = 0,
    ends: usize = 0,
    resets: usize = 0,
    last_sid: i64 = 0,
    last_cid: [4]u8 = undefined,

    fn onData(ctx: ?*anyopaque, cid: []const u8, sid: i64, data: []const u8) void {
        const self: *TunnelRecorder = @ptrCast(@alignCast(ctx.?));
        self.last_sid = sid;
        const n = @min(cid.len, self.last_cid.len);
        @memcpy(self.last_cid[0..n], cid[0..n]);
        @memcpy(self.data[self.data_len .. self.data_len + data.len], data);
        self.data_len += data.len;
    }
    fn onEnd(ctx: ?*anyopaque, cid: []const u8, sid: i64) void {
        _ = cid;
        _ = sid;
        const self: *TunnelRecorder = @ptrCast(@alignCast(ctx.?));
        self.ends += 1;
    }
    fn onReset(ctx: ?*anyopaque, cid: []const u8, sid: i64) void {
        _ = cid;
        _ = sid;
        const self: *TunnelRecorder = @ptrCast(@alignCast(ctx.?));
        self.resets += 1;
    }
};

test "ngtcp2 h3_support: tunnel delivers DATA payload incrementally and ignores other frames" {
    const allocator = std.testing.allocator;
    var rec = TunnelRecorder{};
    var fake = FakeEngine{
        .allocator = allocator,
        .http3_dispatcher = .{
            .ctx = &rec,
            .dispatch_fn = undefined,
            .tunnel = .{
                .on_data = TunnelRecorder.onData,
                .on_end = TunnelRecorder.onEnd,
                .on_reset = TunnelRecorder.onReset,
            },
        },
    };
    var ctx = TestCtx{ .engine = &fake };
    defer ctx.deinit();
    const stream = try Stream.init(allocator, 0);
    defer stream.deinit();
    stream.h3_tunnel = true;

    var bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer bytes.deinit(allocator);
    try http3_server.encodeFrame(http3_server.FrameType.DATA, "hello ", &bytes, allocator);
    try http3_server.encodeFrame(0x21, "ignored", &bytes, allocator);
    try http3_server.encodeFrame(http3_server.FrameType.DATA, "world", &bytes, allocator);
    try stream.ingestRxDataAtOffset(0, bytes.items, true);

    feedTunnel(&ctx, 0, stream, stream.getRxData());
    notifyTunnelEnd(&ctx, 0, stream);
    try std.testing.expectEqualStrings("hello world", rec.data[0..rec.data_len]);
    try std.testing.expectEqual(@as(usize, 1), rec.ends);
    try std.testing.expectEqual(@as(usize, 0), rec.resets);
    try std.testing.expectEqual(@as(i64, 0), rec.last_sid);
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb, 0xcc, 0xdd }, rec.last_cid[0..]);
}
