// quic/connection.zig
// QUIC 连接抽象与状态机（RFC 9000 第 5 章、第 10 章）
//
// 职责：
//   - 维护单条 QUIC 连接的六态生命周期（initial, handshaking, established, closing, draining, closed）
//   - 严格约束合法状态跃迁（isValidTransition / transitionTo），防护非法状态跳变
//   - 提供基于单调时钟的超时生命周期模型（PTO、Idle Timeout、Draining Timeout 3*PTO）
//   - 维护连接内的所有活跃 Stream，提供按 StreamId 的多路复用查找
//
// 连接→报文的 CID 路由由 engine 侧的 ConnectionMap 负责，本文件不再导出路由表。
const std = @import("std");
const stream_mod = @import("stream.zig");
const Stream = stream_mod.Stream;
const trait = @import("../engine/trait.zig");
pub const ConnectionId = trait.ConnectionId;
pub const RemoteAddr = trait.RemoteAddr;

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
    send_probe, // PTO 触发探测重传
    enter_draining, // closing 窗口耗尽进入 draining
    close_idle, // 空闲超时关闭连接
    destroy_drained, // draining 周期（3*PTO）结束，彻底销毁
};

/// 轻量级无锁扁平开放寻址流表，彻底消除 std.AutoHashMap 的 Wyhash、桶内存分配及 Swiss-table 探针开销
pub const StreamMap = struct {
    pub const CAPACITY: usize = 128;
    pub const Entry = struct {
        id: i64,
        stream: *Stream,
    };

    entries: [CAPACITY]?Entry = [_]?Entry{null} ** CAPACITY,
    overflow: std.AutoHashMapUnmanaged(i64, *Stream) = .{},
    active_count: usize = 0,

    inline fn slot(id: i64) usize {
        return @as(usize, @intCast(@as(u64, @bitCast(id)) >> 2)) & (CAPACITY - 1);
    }

    pub inline fn count(self: *const StreamMap) usize {
        return self.active_count;
    }

    pub fn get(self: *const StreamMap, id: i64) ?*Stream {
        var idx = slot(id);
        var step: usize = 0;
        while (step < CAPACITY) : (step += 1) {
            if (self.entries[idx]) |entry| {
                if (entry.id == id) return entry.stream;
            } else {
                break;
            }
            idx = (idx + 1) & (CAPACITY - 1);
        }
        if (self.active_count > CAPACITY) {
            return self.overflow.get(id);
        }
        return null;
    }

    pub fn put(self: *StreamMap, allocator: std.mem.Allocator, id: i64, stream: *Stream) !void {
        var idx = slot(id);
        var step: usize = 0;
        while (step < CAPACITY) : (step += 1) {
            if (self.entries[idx]) |entry| {
                if (entry.id == id) {
                    self.entries[idx] = .{ .id = id, .stream = stream };
                    return;
                }
            } else {
                self.entries[idx] = .{ .id = id, .stream = stream };
                self.active_count += 1;
                return;
            }
            idx = (idx + 1) & (CAPACITY - 1);
        }
        try self.overflow.put(allocator, id, stream);
        self.active_count += 1;
    }

    pub fn fetchRemove(self: *StreamMap, id: i64) ?struct { key: i64, value: *Stream } {
        var idx = slot(id);
        var step: usize = 0;
        while (step < CAPACITY) : (step += 1) {
            if (self.entries[idx]) |entry| {
                if (entry.id == id) {
                    const st = entry.stream;
                    self.entries[idx] = null;
                    self.active_count -= 1;
                    // Backward shift cluster to maintain probe chain
                    var hole = idx;
                    var next = (hole + 1) & (CAPACITY - 1);
                    while (self.entries[next]) |ne| {
                        const ideal = slot(ne.id);
                        const dist_to_ideal = (next -% ideal) & (CAPACITY - 1);
                        const dist_to_hole = (next -% hole) & (CAPACITY - 1);
                        if (dist_to_ideal >= dist_to_hole) {
                            self.entries[hole] = ne;
                            self.entries[next] = null;
                            hole = next;
                        }
                        next = (next + 1) & (CAPACITY - 1);
                    }
                    return .{ .key = id, .value = st };
                }
            } else {
                break;
            }
            idx = (idx + 1) & (CAPACITY - 1);
        }
        if (self.overflow.fetchRemove(id)) |kv| {
            self.active_count -= 1;
            return .{ .key = kv.key, .value = kv.value };
        }
        return null;
    }

    pub fn deinit(self: *StreamMap, allocator: std.mem.Allocator) void {
        for (&self.entries) |*slot_entry| {
            if (slot_entry.*) |entry| {
                entry.stream.deinit();
                slot_entry.* = null;
            }
        }
        var iter = self.overflow.iterator();
        while (iter.next()) |entry| {
            entry.value_ptr.*.deinit();
        }
        self.overflow.deinit(allocator);
        self.active_count = 0;
    }
};

pub const Connection = struct {
    allocator: std.mem.Allocator,
    scid: ConnectionId, // Source Connection ID
    dcid: ConnectionId, // Destination Connection ID
    remote_addr: RemoteAddr,
    state: ConnectionState = .initial,

    // 底层协议引擎句柄（例如 *c.ngtcp2_conn）
    engine_conn: ?*anyopaque = null,

    // 连接内部的流集合（按 StreamId 索引，O(1) 扁平开地址无分配哈希表）
    streams: StreamMap = .{},
    last_stream_id: i64 = -1,
    last_stream: ?*Stream = null,

    // 流对象池：复用已关闭流，消除逐请求 malloc/free
    stream_pool: std.ArrayListUnmanaged(*Stream) = .{ .items = &.{}, .capacity = 0 },

    // 活跃统计与时间戳（纳秒）
    created_at_ns: i128,
    last_active_ns: i128,
    bytes_sent: u64 = 0,
    bytes_recv: u64 = 0,
    packets_sent: u64 = 0,
    packets_recv: u64 = 0,

    // RFC 9000 / RFC 9002 定时器与 RTT 状态
    idle_timeout_ns: i128 = 30_000_000_000, // 30 秒默认空闲超时 (RFC 9000 §10.1)
    pto_ns: i128 = 1_000_000_000, // 1 秒初始探测超时 PTO (RFC 9002 §6.2.1)
    pto_count: u32 = 0, // 连续 PTO 触发次数（指数退避）
    pto_deadline_ns: ?i128 = null, // 当前待触发的 PTO 截止时间
    closing_deadline_ns: ?i128 = null, // closing 状态截止时间
    draining_deadline_ns: ?i128 = null, // draining 状态截止时间 (3 * PTO)
    rtt_ns: i128 = 100_000_000, // 平滑 RTT 预估值（默认 100ms）
    rtt_var_ns: i128 = 50_000_000, // RTT 方差预估值（默认 50ms）

    // 用户业务上下文指针（供应用层挂载 RequestContext 等）
    user_data: ?*anyopaque = null,

    // HTTP/3 控制流状态 (RFC 9114 §6.2.1)
    control_stream_id: ?i64 = null,
    control_stream_opened: bool = false,

    // 已关闭流 ID 队列：driveConnectionTx 只需从此队列取流 ID 清理，避免全量遍历
    closed_stream_ids: std.ArrayListUnmanaged(i64) = .{ .items = &.{}, .capacity = 0 },

    // 活跃 H3 请求流 ID 队列：仅包含有待解析 HTTP/3 请求的流 ID，避免全量遍历 streams
    h3_pending_streams: std.ArrayListUnmanaged(i64) = .{ .items = &.{}, .capacity = 0 },

    /// H3 队列双缓冲的另一半：drainH3PendingStreams 交换出来的快照缓冲区。
    /// 由 finishH3PendingDrain 归还（只置 len，保留 capacity 复用）。
    /// 之所以不能"返回 items 后把队列置空"：那会把已分配缓冲区所有权丢弃，
    /// 每轮 drain 泄漏一块堆内存（见测试 "drainH3PendingStreams 不泄漏缓冲区"）。
    h3_drained_streams: std.ArrayListUnmanaged(i64) = .{ .items = &.{}, .capacity = 0 },

    // 活跃 TX 流队列：仅包含有待发数据的流 ID，writePacket 仅扫描此队列替代全量遍历
    // tx_stream_rotate_idx 实现轮转调度（round-robin），避免低 ID 流饥饿
    tx_pending_streams: std.ArrayListUnmanaged(i64) = .{ .items = &.{}, .capacity = 0 },
    tx_stream_rotate_idx: usize = 0,

    /// 三条活跃队列入队失败（分配耗尽）的累计次数。
    /// 队列丢弃必须可观测：静默 catch{} 会让"流失联"这种硬故障只表现为响应不发送。
    pending_queue_drops: u64 = 0,

    pub const MAX_POOLED_STREAMS: usize = 32;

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
            .streams = .{},
            .created_at_ns = now_ns,
            .last_active_ns = now_ns,
        };
        return conn;
    }

    pub fn deinit(self: *Connection) void {
        self.streams.deinit(self.allocator);
        for (self.stream_pool.items) |s| {
            s.deinit();
        }
        self.stream_pool.deinit(self.allocator);
        self.closed_stream_ids.deinit(self.allocator);
        self.h3_pending_streams.deinit(self.allocator);
        self.h3_drained_streams.deinit(self.allocator);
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
        if (stream_id == self.last_stream_id and self.last_stream != null) {
            return self.last_stream.?;
        }
        if (self.streams.get(stream_id)) |s| {
            self.last_stream_id = stream_id;
            self.last_stream = s;
            return s;
        }

        var s: *Stream = undefined;
        if (self.stream_pool.pop()) |pooled| {
            pooled.resetForReuse(stream_id);
            s = pooled;
        } else {
            s = try Stream.init(self.allocator, stream_id);
        }
        errdefer {
            if (self.stream_pool.items.len < MAX_POOLED_STREAMS) {
                self.stream_pool.append(self.allocator, s) catch s.deinit();
            } else {
                s.deinit();
            }
        }
        try self.streams.put(self.allocator, stream_id, s);
        self.last_stream_id = stream_id;
        self.last_stream = s;
        return s;
    }

    /// 查询流
    pub fn getStream(self: *const Connection, stream_id: i64) ?*Stream {
        if (stream_id == self.last_stream_id) {
            return self.last_stream;
        }
        return self.streams.get(stream_id);
    }

    /// 标记流已关闭，加入待清理队列（由 streamCloseCallback 或 Stream.close 调用）
    pub fn markStreamClosed(self: *Connection, stream_id: i64) void {
        if (self.getStream(stream_id)) |s| {
            if (s.is_closed_queued) return;
            // 次序即正确性：入队成功后才置 flag。先置 flag 再 append 的话，一次分配
            // 失败就让 flag 永久为真而队列里没有这个 ID —— 该流既不会被驱动也不会被
            // 回收（僵尸流），后续 mark 还会被 flag 短路，永无补救机会。
            self.closed_stream_ids.append(self.allocator, stream_id) catch {
                self.pending_queue_drops +|= 1;
                return;
            };
            s.is_closed_queued = true;
        }
    }

    /// 清理所有已关闭且无待发数据的流（从 closed_stream_ids 队列消费）
    pub fn drainClosedStreams(self: *Connection) void {
        if (self.closed_stream_ids.items.len == 0) return;
        var write_idx: usize = 0;
        for (self.closed_stream_ids.items) |id| {
            if (self.streams.get(id)) |s| {
                if (s.state == .closed and s.getPendingTxData().len == 0) {
                    if (self.control_stream_id == null or id != self.control_stream_id.?) {
                        // 可以安全清理并归还对象池
                        if (self.streams.fetchRemove(id)) |entry| {
                            if (id == self.last_stream_id) {
                                self.last_stream_id = -1;
                                self.last_stream = null;
                            }
                            if (self.stream_pool.items.len < MAX_POOLED_STREAMS) {
                                entry.value.resetForReuse(0);
                                self.stream_pool.append(self.allocator, entry.value) catch entry.value.deinit();
                            } else {
                                entry.value.deinit();
                            }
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
            if (stream_id == self.last_stream_id) {
                self.last_stream_id = -1;
                self.last_stream = null;
            }
            if (self.stream_pool.items.len < MAX_POOLED_STREAMS) {
                entry.value.resetForReuse(0);
                self.stream_pool.append(self.allocator, entry.value) catch entry.value.deinit();
            } else {
                entry.value.deinit();
            }
        }
    }

    /// 标记流有待发数据，加入活跃 TX 流队列（O(1) 标志位去重）
    pub fn markStreamTxPending(self: *Connection, stream_id: i64) void {
        if (self.getStream(stream_id)) |s| {
            if (s.is_tx_pending) return;
            self.tx_pending_streams.append(self.allocator, stream_id) catch {
                self.pending_queue_drops +|= 1;
                return; // 不置 flag：下轮有数据时会重新入队
            };
            s.is_tx_pending = true;
        }
    }

    /// 标记流有待解析的 HTTP/3 请求数据，加入活跃 H3 流队列（O(1) 标志位去重）
    pub fn markH3StreamPending(self: *Connection, stream_id: i64) void {
        if (self.getStream(stream_id)) |s| {
            if (s.is_h3_pending) return;
            self.h3_pending_streams.append(self.allocator, stream_id) catch {
                self.pending_queue_drops +|= 1;
                return;
            };
            s.is_h3_pending = true;
        }
    }

    /// 取出本轮待处理的 H3 流 ID 快照（双缓冲交换，零分配零泄漏）。
    ///
    /// 契约：返回切片在 `finishH3PendingDrain()` 之前有效且只读；
    /// 调用方必须在处理完（含错误返回路径，建议用 defer）后调用 finish，
    /// 否则下一轮 drain 会触发断言（防止快照被遗忘后缓冲持续累积）。
    pub fn drainH3PendingStreams(self: *Connection) []const i64 {
        std.debug.assert(self.h3_drained_streams.items.len == 0); // 上一轮快照必须已归还
        for (self.h3_pending_streams.items) |sid| {
            if (self.getStream(sid)) |s| {
                s.is_h3_pending = false;
            }
        }
        // 交换两个缓冲区：pending 拿到上一轮已置空的缓冲（复用其 capacity），
        // drained 持有本轮快照。
        const pending = self.h3_pending_streams;
        self.h3_pending_streams = self.h3_drained_streams;
        self.h3_drained_streams = pending;
        return self.h3_drained_streams.items;
    }

    /// 归还 H3 快照缓冲区（只清空长度，保留 capacity 供下轮复用）
    pub fn finishH3PendingDrain(self: *Connection) void {
        self.h3_drained_streams.items.len = 0;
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
test "connection: Connection and Stream lifecycle" {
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

test "connection: Connection stream pool recycling" {
    const allocator = std.testing.allocator;
    const cid = ConnectionId.init("test_cid_pool");
    const addr = RemoteAddr{ .ip = 0x7F000001, .port = 443 };
    const now: i128 = 1_000_000_000;

    const conn = try Connection.init(allocator, cid, cid, addr, now);
    defer conn.deinit();

    // 1. 创建流 0
    const s0 = try conn.getOrCreateStream(0);
    _ = try s0.write("hello");
    s0.consumePendingTx(5);
    s0.state = .closed;

    // 2. 标记关闭并排空
    conn.markStreamClosed(0);
    conn.drainClosedStreams();
    // 应该已进入 stream_pool
    try std.testing.expectEqual(@as(usize, 0), conn.streams.count());
    try std.testing.expectEqual(@as(usize, 1), conn.stream_pool.items.len);

    // 3. 创建流 4，应该复用 s0 的指针
    const s4 = try conn.getOrCreateStream(4);
    try std.testing.expectEqual(@as(usize, 0), conn.stream_pool.items.len);
    try std.testing.expectEqual(s0, s4);
    try std.testing.expectEqual(@as(i64, 4), s4.id);
    try std.testing.expectEqual(@as(usize, 0), s4.getPendingTxData().len);
}

test "connection: Connection state machine six states transitions and fail-closed checks" {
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

test "connection: Connection timer PTO and idle timeout drivers" {
    const allocator = std.testing.allocator;
    const cid = ConnectionId.init("test_cid_timer");
    const addr = RemoteAddr{ .ip = 0x7F000001, .port = 443 };
    var now: i128 = 1_000_000_000;

    const conn = try Connection.init(allocator, cid, cid, addr, now);
    defer conn.deinit();

    conn.idle_timeout_ns = 5_000_000_000; // 5s idle timeout
    conn.pto_ns = 200_000_000; // 200ms PTO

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

test "connection: Connection draining 3*PTO quiet destruction" {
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

test "connection: drainH3PendingStreams 不泄漏缓冲区（双缓冲容量复用）" {
    // 1000 轮 mark→drain→finish：任何一轮丢弃缓冲都会被 testing.allocator 报为泄漏
    const conn = try Connection.init(
        std.testing.allocator,
        .{ .len = 8, .data = [_]u8{1} ** 20 },
        .{ .len = 8, .data = [_]u8{2} ** 20 },
        .{},
        0,
    );
    defer conn.deinit();

    var k: i64 = 0;
    while (k < 7) : (k += 1) {
        _ = try conn.getOrCreateStream(k);
    }

    var i: usize = 0;
    while (i < 1000) : (i += 1) {
        conn.markH3StreamPending(@intCast(i % 7));
        const snapshot = conn.drainH3PendingStreams();
        try std.testing.expect(snapshot.len > 0);
        conn.finishH3PendingDrain();
        // 队列必须已可继续 append（capacity 来自复用缓冲）
        try std.testing.expectEqual(@as(usize, 0), conn.h3_pending_streams.items.len);
    }
}

test "connection: mark* 入队失败不得置 flag（否则该流永久失联）" {
    const conn = try Connection.init(
        std.testing.allocator,
        .{ .len = 8, .data = [_]u8{1} ** 20 },
        .{ .len = 8, .data = [_]u8{2} ** 20 },
        .{},
        0,
    );
    defer conn.deinit();
    const s = try conn.getOrCreateStream(0);

    // 零预算分配器：模拟三条队列 append 失败
    var backing: [0]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    const original = conn.allocator;
    conn.allocator = fba.allocator();
    conn.markStreamTxPending(0);
    conn.markH3StreamPending(0);
    conn.markStreamClosed(0);
    conn.allocator = original;

    try std.testing.expect(!s.is_tx_pending);
    try std.testing.expect(!s.is_h3_pending);
    try std.testing.expect(!s.is_closed_queued);
    try std.testing.expectEqual(@as(usize, 0), conn.tx_pending_streams.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.h3_pending_streams.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.closed_stream_ids.items.len);
    try std.testing.expectEqual(@as(u64, 3), conn.pending_queue_drops);

    // flag 未被脏置位短路：分配恢复后按正常次序（write → mark）该流重新可被驱动
    _ = try s.write("retry");
    conn.markStreamTxPending(0);
    try std.testing.expect(s.is_tx_pending);
    try std.testing.expectEqual(@as(usize, 1), conn.tx_pending_streams.items.len);
    try std.testing.expectEqual(@as(i64, 0), conn.getNextTxStream().?);
}
