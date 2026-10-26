// quic/connection.zig
// QUIC 连接抽象与状态机（RFC 9000 第 5 章、第 10 章）
//
// 职责：
//   - 维护单条 QUIC 连接的六态生命周期（initial, handshaking, established, closing, draining, closed）
//   - 严格约束合法状态跃迁（isValidTransition / transitionTo），防护非法状态跳变
//   - 提供基于单调时钟的超时生命周期模型（PTO、Idle Timeout、Draining Timeout 3*PTO）
//   - 维护连接内的所有活跃 Stream，提供按 StreamId 的多路复用查找
//   - 导出 ConnectionTable（路由表实现已解耦至 connection_table.zig）
const std = @import("std");
const stream_mod = @import("stream.zig");
const Stream = stream_mod.Stream;
const trait = @import("../engine/trait.zig");
pub const ConnectionId = trait.ConnectionId;
pub const RemoteAddr = trait.RemoteAddr;

pub const connection_table = @import("connection_table.zig");
pub const ConnectionTable = connection_table.ConnectionTable;

/// QUIC 连接六态状态机（RFC 9000 §5）
pub const ConnectionState = enum {
    initial,
    handshaking,
    established,
    closing,
    draining,
    closed,
};

/// 状态机跃迁合法性校验
pub fn isValidTransition(from: ConnectionState, to: ConnectionState) bool {
    if (from == to) return true;
    return switch (from) {
        .initial => switch (to) {
            .handshaking, .closing, .draining, .closed => true,
            else => false,
        },
        .handshaking => switch (to) {
            .established, .closing, .draining, .closed => true,
            else => false,
        },
        .established => switch (to) {
            .closing, .draining, .closed => true,
            else => false,
        },
        .closing => switch (to) {
            .draining, .closed => true,
            else => false,
        },
        .draining => switch (to) {
            .closed => true,
            else => false,
        },
        .closed => false,
    };
}

/// 定时器超时动作类型
pub const TimeoutAction = enum {
    none,
    send_probe,      // PTO 触发探测重传
    enter_draining,  // closing 窗口耗尽进入 draining
    close_idle,      // 空闲超时关闭连接
    destroy_drained, // draining 周期（3*PTO）结束，彻底销毁
};

pub const Connection = struct {
    allocator: std.mem.Allocator,
    scid: ConnectionId, // Source Connection ID
    dcid: ConnectionId, // Destination Connection ID
    remote_addr: RemoteAddr,
    state: ConnectionState = .initial,

    // 底层协议引擎句柄（例如 *c.ngtcp2_conn）
    engine_conn: ?*anyopaque = null,

    // 连接内部的流集合（按 StreamId 索引）
    streams: std.AutoHashMap(i64, *Stream),

    // 活跃统计与时间戳（纳秒）
    created_at_ns: i128,
    last_active_ns: i128,
    bytes_sent: u64 = 0,
    bytes_recv: u64 = 0,
    packets_sent: u64 = 0,
    packets_recv: u64 = 0,

    // RFC 9000 / RFC 9002 定时器与 RTT 状态
    idle_timeout_ns: i128 = 30_000_000_000, // 30 秒默认空闲超时 (RFC 9000 §10.1)
    pto_ns: i128 = 1_000_000_000,          // 1 秒初始探测超时 PTO (RFC 9002 §6.2.1)
    pto_count: u32 = 0,                     // 连续 PTO 触发次数（指数退避）
    pto_deadline_ns: ?i128 = null,          // 当前待触发的 PTO 截止时间
    closing_deadline_ns: ?i128 = null,      // closing 状态截止时间
    draining_deadline_ns: ?i128 = null,     // draining 状态截止时间 (3 * PTO)
    rtt_ns: i128 = 100_000_000,             // 平滑 RTT 预估值（默认 100ms）
    rtt_var_ns: i128 = 50_000_000,          // RTT 方差预估值（默认 50ms）

    // 用户业务上下文指针（供应用层挂载 RequestContext 等）
    user_data: ?*anyopaque = null,

    // HTTP/3 控制流状态 (RFC 9114 §6.2.1)
    control_stream_id: ?i64 = null,
    control_stream_opened: bool = false,

    // 已关闭流 ID 队列：driveConnectionTx 只需从此队列取流 ID 清理，避免全量遍历
    closed_stream_ids: std.ArrayListUnmanaged(i64) = .{ .items = &.{}, .capacity = 0 },

    // 活跃 H3 请求流 ID 队列：仅包含有待解析 HTTP/3 请求的流 ID，避免全量遍历 streams
    h3_pending_streams: std.ArrayListUnmanaged(i64) = .{ .items = &.{}, .capacity = 0 },

    // 活跃 TX 流队列：仅包含有待发数据的流 ID，writePacket 仅扫描此队列替代全量遍历
    // tx_stream_rotate_idx 实现轮转调度（round-robin），避免低 ID 流饥饿
    tx_pending_streams: std.ArrayListUnmanaged(i64) = .{ .items = &.{}, .capacity = 0 },
    tx_stream_rotate_idx: usize = 0,

    // 连接迁移验证状态（RFC 9000 §9.3）
    // PATH_CHALLENGE 发送后等待 PATH_RESPONSE
    path_challenge_pending: bool = false,
    /// PATH_CHALLENGE 携带的 8 字节随机数据
    path_challenge_data: [8]u8 = [_]u8{0} ** 8,
    /// 新路径验证完成的时间戳
    path_validated_ns: ?i128 = null,

    pub fn init(
        allocator: std.mem.Allocator,
        scid: ConnectionId,
        dcid: ConnectionId,
        remote_addr: RemoteAddr,
        now_ns: i128,
    ) !*Connection {
        const conn = try allocator.create(Connection);
        conn.* = .{
            .allocator = allocator,
            .scid = scid,
            .dcid = dcid,
            .remote_addr = remote_addr,
            .streams = std.AutoHashMap(i64, *Stream).init(allocator),
            .created_at_ns = now_ns,
            .last_active_ns = now_ns,
        };
        return conn;
    }

    pub fn deinit(self: *Connection) void {
        var iter = self.streams.iterator();
        while (iter.next()) |entry| {
            entry.value_ptr.*.deinit();
        }
        self.streams.deinit();
        self.closed_stream_ids.deinit(self.allocator);
        self.h3_pending_streams.deinit(self.allocator);
        self.tx_pending_streams.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    /// 执行连接状态跃迁（带合法性校验与定时器联动）
    pub fn transitionTo(self: *Connection, new_state: ConnectionState, now_ns: i128) error{InvalidStateTransition}!void {
        if (!isValidTransition(self.state, new_state)) {
            return error.InvalidStateTransition;
        }
        self.state = new_state;
        if (new_state == .closing) {
            self.closing_deadline_ns = now_ns + self.pto_ns * 3;
        } else if (new_state == .draining) {
            self.draining_deadline_ns = now_ns + self.pto_ns * 3;
        } else if (new_state == .closed) {
            self.draining_deadline_ns = null;
            self.closing_deadline_ns = null;
            self.pto_deadline_ns = null;
        }
    }

    /// 获取或创建指定 ID 的流
    pub fn getOrCreateStream(self: *Connection, stream_id: i64) !*Stream {
        if (self.streams.get(stream_id)) |s| {
            return s;
        }

        const s = try Stream.init(self.allocator, stream_id);
        errdefer s.deinit();
        try self.streams.put(stream_id, s);
        return s;
    }

    /// 查询流
    pub fn getStream(self: *const Connection, stream_id: i64) ?*Stream {
        return self.streams.get(stream_id);
    }

    /// 标记流已关闭，加入待清理队列（由 streamCloseCallback 或 Stream.close 调用）
    pub fn markStreamClosed(self: *Connection, stream_id: i64) void {
        if (self.getStream(stream_id)) |s| {
            if (s.is_closed_queued) return;
            s.is_closed_queued = true;
        }
        self.closed_stream_ids.append(self.allocator, stream_id) catch {};
    }

    /// 清理所有已关闭且无待发数据的流（从 closed_stream_ids 队列消费）
    pub fn drainClosedStreams(self: *Connection) void {
        if (self.closed_stream_ids.items.len == 0) return;
        var write_idx: usize = 0;
        for (self.closed_stream_ids.items) |id| {
            if (self.streams.get(id)) |s| {
                if (s.state == .closed and s.getPendingTxData().len == 0) {
                    if (self.control_stream_id == null or id != self.control_stream_id.?) {
                        // 可以安全清理
                        if (self.streams.fetchRemove(id)) |entry| {
                            entry.value.deinit();
                        }
                        continue; // 不保留到 write_idx
                    }
                }
            }
            // 不满足清理条件，保留在队列中
            self.closed_stream_ids.items[write_idx] = id;
            write_idx += 1;
        }
        self.closed_stream_ids.items.len = write_idx;
    }

    /// 关闭并移除指定流（直接调用场景）
    pub fn closeStream(self: *Connection, stream_id: i64) void {
        if (self.streams.fetchRemove(stream_id)) |entry| {
            entry.value.deinit();
        }
    }

    /// 生成并发送 PATH_CHALLENGE（RFC 9000 §9.3）
    /// 返回 8 字节随机挑战数据，应用层应将其封装在 QUIC PATH_CHALLENGE 帧中发送
    pub fn initiatePathChallenge(self: *Connection) [8]u8 {
        _ = std.os.linux.getrandom(&self.path_challenge_data, self.path_challenge_data.len, 0);
        self.path_challenge_pending = true;
        return self.path_challenge_data;
    }

    /// 验证收到的 PATH_RESPONSE 是否匹配待验证的 PATH_CHALLENGE（RFC 9000 §9.3）
    pub fn handlePathResponse(self: *Connection, response_data: [8]u8) bool {
        if (!self.path_challenge_pending) return false;
        if (!std.mem.eql(u8, &self.path_challenge_data, &response_data)) return false;
        self.path_challenge_pending = false;
        self.path_validated_ns = blk: {
            var ts: std.c.timespec = undefined;
            if (std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts) == 0) {
                break :blk @as(i128, @as(i64, ts.sec) * 1_000_000_000 + ts.nsec);
            }
            break :blk 0;
        };
        return true;
    }

    /// 处理收到的 PATH_CHALLENGE（RFC 9000 §9.3）
    /// 应用层应立即回复 PATH_RESPONSE 帧携带相同的 8 字节数据
    pub fn handlePathChallenge(challenge_data: [8]u8) [8]u8 {
        return challenge_data; // Echo back
    }

    /// 检查连接迁移路径验证是否完成
    pub fn isPathValidated(self: *const Connection) bool {
        return self.path_validated_ns != null and !self.path_challenge_pending;
    }

    /// 标记流有待发数据，加入活跃 TX 流队列（O(1) 标志位去重）
    pub fn markStreamTxPending(self: *Connection, stream_id: i64) void {
        if (self.getStream(stream_id)) |s| {
            if (s.is_tx_pending) return;
            s.is_tx_pending = true;
        }
        self.tx_pending_streams.append(self.allocator, stream_id) catch {};
    }

    /// 标记流有待解析的 HTTP/3 请求数据，加入活跃 H3 流队列（O(1) 标志位去重）
    pub fn markH3StreamPending(self: *Connection, stream_id: i64) void {
        if (self.getStream(stream_id)) |s| {
            if (s.is_h3_pending) return;
            s.is_h3_pending = true;
        }
        self.h3_pending_streams.append(self.allocator, stream_id) catch return;
    }

    /// 消费并清空活跃 H3 流队列（处理后调用，重置队列并清除标志位）
    pub fn drainH3PendingStreams(self: *Connection) []const i64 {
        const items = self.h3_pending_streams.items;
        for (items) |sid| {
            if (self.getStream(sid)) |s| {
                s.is_h3_pending = false;
            }
        }
        self.h3_pending_streams = .{ .items = &.{}, .capacity = 0 };
        return items;
    }

    /// 轮转获取下一个有待发数据的流 ID，同时清理已无数据的流
    /// 返回 null 表示无活跃 TX 流
    pub fn getNextTxStream(self: *Connection) ?i64 {
        if (self.tx_pending_streams.items.len == 0) return null;

        var checked: usize = 0;
        while (checked < self.tx_pending_streams.items.len) {
            const idx = self.tx_stream_rotate_idx % self.tx_pending_streams.items.len;
            self.tx_stream_rotate_idx += 1;
            const stream_id = self.tx_pending_streams.items[idx];

            if (self.streams.get(stream_id)) |s| {
                const pending = s.getPendingTxData();
                const need_fin = s.fin_sent and !s.fin_submitted;
                if (pending.len > 0 or need_fin) {
                    return stream_id;
                }
                s.is_tx_pending = false;
            }

            // 流已无待发数据或已被移除，从队列中删除（swapRemove + 调整 rotate_idx）
            self.tx_pending_streams.items[idx] = self.tx_pending_streams.items[self.tx_pending_streams.items.len - 1];
            self.tx_pending_streams.items.len -= 1;
            if (self.tx_pending_streams.items.len > 0) {
                self.tx_stream_rotate_idx %= self.tx_pending_streams.items.len;
            } else {
                self.tx_stream_rotate_idx = 0;
                return null;
            }
            checked += 1;
        }
        return null;
    }

    /// 显式将流移出活跃 TX 队列（用于流关闭或底层报错不可写时）
    pub fn removeStreamFromTxPending(self: *Connection, stream_id: i64) void {
        if (self.getStream(stream_id)) |s| {
            s.is_tx_pending = false;
        }
        for (self.tx_pending_streams.items, 0..) |id, i| {
            if (id == stream_id) {
                self.tx_pending_streams.items[i] = self.tx_pending_streams.items[self.tx_pending_streams.items.len - 1];
                self.tx_pending_streams.items.len -= 1;
                if (self.tx_pending_streams.items.len > 0) {
                    self.tx_stream_rotate_idx %= self.tx_pending_streams.items.len;
                } else {
                    self.tx_stream_rotate_idx = 0;
                }
                break;
            }
        }
    }

    /// 初始化并注册 HTTP/3 服务端控制流（Uni Stream）
    pub fn initHttp3ControlStream(self: *Connection, stream_id: i64) !*Stream {
        const s = try self.getOrCreateStream(stream_id);
        self.control_stream_id = stream_id;
        self.control_stream_opened = true;
        return s;
    }

    /// 更新连接活跃时间戳
    pub inline fn touch(self: *Connection, now_ns: i128) void {
        self.last_active_ns = now_ns;
    }

    /// 判断连接是否已空闲超时
    pub inline fn isExpired(self: *const Connection, now_ns: i128, timeout_ns: i128) bool {
        return (now_ns - self.last_active_ns) > timeout_ns;
    }

    /// 调度下一次 PTO 定时器（按指数退避）
    pub fn schedulePto(self: *Connection, now_ns: i128) void {
        const backoff: i128 = @as(i128, 1) << @intCast(@min(self.pto_count, 10));
        self.pto_deadline_ns = now_ns + self.pto_ns * backoff;
    }

    /// 取消当前待触发的 PTO
    pub fn cancelPto(self: *Connection) void {
        self.pto_deadline_ns = null;
        self.pto_count = 0;
    }

    /// 基于采样 RTT 更新平滑 RTT 与 PTO 估算（RFC 9002 §5.3）
    pub fn updateRtt(self: *Connection, sample_rtt_ns: i128) void {
        if (sample_rtt_ns <= 0) return;
        const diff = @abs(self.rtt_ns - sample_rtt_ns);
        self.rtt_var_ns = @divTrunc(self.rtt_var_ns * 3 + @as(i128, @intCast(diff)), 4);
        self.rtt_ns = @divTrunc(self.rtt_ns * 7 + sample_rtt_ns, 8);
        self.pto_ns = self.rtt_ns + @max(self.rtt_var_ns * 4, 1_000_000);
    }

    /// 获取连接下一次需要唤醒的最近截止时间戳
    pub fn getExpiry(self: *const Connection, now_ns: i128) ?i128 {
        _ = now_ns;
        if (self.state == .closed) return null;
        if (self.state == .draining) return self.draining_deadline_ns;
        if (self.state == .closing) return self.closing_deadline_ns;

        var min_expiry: ?i128 = self.last_active_ns + self.idle_timeout_ns;
        if (self.pto_deadline_ns) |pto_dl| {
            if (min_expiry == null or pto_dl < min_expiry.?) {
                min_expiry = pto_dl;
            }
        }
        return min_expiry;
    }

    /// 根据当前时钟推进连接定时器并裁决触发动作
    pub fn handleTimeout(self: *Connection, now_ns: i128) TimeoutAction {
        if (self.state == .closed) return .none;

        // Draining 状态：3*PTO 过去后静默销毁
        if (self.state == .draining) {
            if (self.draining_deadline_ns) |dd| {
                if (now_ns >= dd) {
                    self.state = .closed;
                    return .destroy_drained;
                }
            }
            return .none;
        }

        // Closing 状态：排空期到期后转为 draining
        if (self.state == .closing) {
            if (self.closing_deadline_ns) |cd| {
                if (now_ns >= cd) {
                    self.state = .draining;
                    self.draining_deadline_ns = now_ns + self.pto_ns * 3;
                    return .enter_draining;
                }
            }
            return .none;
        }

        // 空闲超时判定
        if (now_ns - self.last_active_ns >= self.idle_timeout_ns) {
            self.state = .closed;
            return .close_idle;
        }

        // PTO 到期重传判定
        if (self.pto_deadline_ns) |pdl| {
            if (now_ns >= pdl) {
                self.pto_count += 1;
                self.schedulePto(now_ns);
                return .send_probe;
            }
        }

        return .none;
    }
};

// ============================================================================
// 单元测试
// ============================================================================
test "Connection and Stream lifecycle" {
    const allocator = std.testing.allocator;
    const cid = ConnectionId.init("test_cid_001");
    const addr = RemoteAddr{ .ip = 0x7F000001, .port = 8080 };
    const now: i128 = 1000_000_000;

    const conn = try Connection.init(allocator, cid, cid, addr, now);
    defer conn.deinit();

    try std.testing.expectEqual(ConnectionState.initial, conn.state);
    try std.testing.expectEqual(@as(usize, 0), conn.streams.count());

    // 创建 Stream 0 和 Stream 4
    const s0 = try conn.getOrCreateStream(0);
    _ = try s0.write("request payload");
    try std.testing.expectEqual(@as(usize, 1), conn.streams.count());

    const s4 = try conn.getOrCreateStream(4);
    try std.testing.expectEqual(@as(usize, 2), conn.streams.count());
    _ = s4;

    // 获取并验证
    const found = conn.getStream(0);
    try std.testing.expect(found != null);
    try std.testing.expectEqualStrings("request payload", found.?.getPendingTxData());

    // 移除单个流
    conn.closeStream(0);
    try std.testing.expectEqual(@as(usize, 1), conn.streams.count());
    try std.testing.expect(conn.getStream(0) == null);
}

test "Connection state machine six states transitions and fail-closed checks" {
    const allocator = std.testing.allocator;
    const cid = ConnectionId.init("test_cid_fsm");
    const addr = RemoteAddr{ .ip = 0x7F000001, .port = 443 };
    const now: i128 = 1_000_000_000;

    const conn = try Connection.init(allocator, cid, cid, addr, now);
    defer conn.deinit();

    // 正常主干流转：initial -> handshaking -> established -> closing -> draining -> closed
    try std.testing.expectEqual(ConnectionState.initial, conn.state);
    try conn.transitionTo(.handshaking, now);
    try std.testing.expectEqual(ConnectionState.handshaking, conn.state);
    try conn.transitionTo(.established, now);
    try std.testing.expectEqual(ConnectionState.established, conn.state);
    try conn.transitionTo(.closing, now);
    try std.testing.expectEqual(ConnectionState.closing, conn.state);
    try conn.transitionTo(.draining, now);
    try std.testing.expectEqual(ConnectionState.draining, conn.state);
    try conn.transitionTo(.closed, now);
    try std.testing.expectEqual(ConnectionState.closed, conn.state);

    // 非法反向流转测试：已 closed 不能再跳回 established 或 handshaking
    try std.testing.expectError(error.InvalidStateTransition, conn.transitionTo(.established, now));
    try std.testing.expectError(error.InvalidStateTransition, conn.transitionTo(.handshaking, now));
}

test "Connection timer PTO and idle timeout drivers" {
    const allocator = std.testing.allocator;
    const cid = ConnectionId.init("test_cid_timer");
    const addr = RemoteAddr{ .ip = 0x7F000001, .port = 443 };
    var now: i128 = 1_000_000_000;

    const conn = try Connection.init(allocator, cid, cid, addr, now);
    defer conn.deinit();

    conn.idle_timeout_ns = 5_000_000_000; // 5s idle timeout
    conn.pto_ns = 200_000_000;            // 200ms PTO

    // 调度 PTO
    conn.schedulePto(now);
    try std.testing.expect(conn.pto_deadline_ns != null);
    try std.testing.expectEqual(now + 200_000_000, conn.getExpiry(now).?);

    // 未超时返回 none
    now += 100_000_000;
    try std.testing.expectEqual(TimeoutAction.none, conn.handleTimeout(now));

    // PTO 到期触发 send_probe
    now += 150_000_000; // now = 1_250_000_000 (>= 1_200_000_000)
    try std.testing.expectEqual(TimeoutAction.send_probe, conn.handleTimeout(now));
    try std.testing.expectEqual(@as(u32, 1), conn.pto_count);

    // 活跃数据刷新 last_active_ns，取消 PTO
    conn.cancelPto();
    conn.touch(now);

    // 推进 6s 触发 idle timeout
    now += 6_000_000_000;
    try std.testing.expectEqual(TimeoutAction.close_idle, conn.handleTimeout(now));
    try std.testing.expectEqual(ConnectionState.closed, conn.state);
}

test "Connection draining 3*PTO quiet destruction" {
    const allocator = std.testing.allocator;
    const cid = ConnectionId.init("test_cid_drain");
    const addr = RemoteAddr{ .ip = 0, .port = 0 };
    var now: i128 = 10_000_000;

    const conn = try Connection.init(allocator, cid, cid, addr, now);
    defer conn.deinit();

    conn.pto_ns = 100_000_000; // 100ms
    try conn.transitionTo(.draining, now);
    try std.testing.expectEqual(now + 300_000_000, conn.draining_deadline_ns.?);

    // 未到期
    now += 200_000_000;
    try std.testing.expectEqual(TimeoutAction.none, conn.handleTimeout(now));

    // 到期 (300ms 满)
    now += 100_000_000;
    try std.testing.expectEqual(TimeoutAction.destroy_drained, conn.handleTimeout(now));
    try std.testing.expectEqual(ConnectionState.closed, conn.state);
}

test "PATH_CHALLENGE / PATH_RESPONSE validation" {
    const conn = try Connection.init(std.testing.allocator, .{ .len = 8, .data = [_]u8{1} ** 20 }, .{ .len = 8, .data = [_]u8{2} ** 20 }, .{ .ip = 0, .port = 0 }, 0);
    defer conn.deinit();

    // 初始状态：未验证
    try std.testing.expect(!conn.isPathValidated());

    // 发起 PATH_CHALLENGE
    const challenge = conn.initiatePathChallenge();
    try std.testing.expect(conn.path_challenge_pending);
    try std.testing.expect(!conn.isPathValidated());

    // 收到不匹配的 PATH_RESPONSE
    const wrong_response: [8]u8 = [_]u8{0xFF} ** 8;
    try std.testing.expect(!conn.handlePathResponse(wrong_response));
    try std.testing.expect(!conn.isPathValidated());

    // 收到匹配的 PATH_RESPONSE
    try std.testing.expect(conn.handlePathResponse(challenge));
    try std.testing.expect(!conn.path_challenge_pending);
    try std.testing.expect(conn.isPathValidated());
}

test "PATH_CHALLENGE echo" {
    const challenge_data: [8]u8 = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    const response = Connection.handlePathChallenge(challenge_data);
    try std.testing.expectEqualSlices(u8, &challenge_data, &response);
}
