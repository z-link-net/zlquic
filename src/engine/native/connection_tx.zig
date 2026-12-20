//! 待发送报文队列管理。
const conn_types = @import("connection_types.zig");
const MAX_PENDING_TX = conn_types.MAX_PENDING_TX;
const PendingTxPacket = conn_types.PendingTxPacket;
const TxSpace = conn_types.TxSpace;
const congestion = @import("congestion.zig");
const recovery = @import("recovery.zig");
const retransmit = @import("retransmit.zig");
const short_packet = @import("short_packet.zig");
const swallowed = @import("../../swallowed.zig");
const connection_mtu = @import("connection_mtu.zig");
const connection_response = @import("connection_response.zig");

/// 查看队首待发送数据报（零拷贝只读借用指针）
pub fn peekPendingTx(self: anytype) ?*const PendingTxPacket {
    if (self.gate.tx_count == 0) return null;
    return &self.pending_tx[self.gate.tx_head];
}

/// 预检整个前缀，因为同一批次中可能提交多个
/// 报文后才会真正写入传输层。
pub fn canOfferPending(self: anytype, index: usize) bool {
    var initial = recovery.SentNumberHistory.Preflight.init(&self.initial_space.sent_numbers);
    var handshake = recovery.SentNumberHistory.Preflight.init(&self.handshake_space.sent_numbers);
    var app = recovery.SentNumberHistory.Preflight.init(&self.app_space.sent_numbers);
    for (0..index + 1) |i| {
        const pkt = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
        const history = switch (pkt.space) {
            .initial => &initial,
            .handshake => &handshake,
            .app => &app,
        };
        history.record(pkt.pn) catch return false;
    }
    return true;
}

pub fn takeApplicationLimitedSignal(self: anytype, pkt: *const PendingTxPacket, flight: usize) bool {
    if (!self.response_producer_drained or !pkt.response_fin or pkt.pto_probe or !pkt.ack_eliciting or
        self.gate.state != .established or self.gate.tx_count != 1 or
        self.pending_responses.count() != 0 or
        self.retransmit_ledger.ready_entry_counts[@intFromEnum(retransmit.Space.application)] != 0)
        return false;
    const cc = &self.congestion_ctrl;
    if (!congestion.CongestionController.isBbrFamily(cc.algo) or
        flight +| pkt.len +| cc.max_datagram_size > cc.congestion_window)
        return false;
    self.response_producer_drained = false;
    _ = congestion.app_limited_signals.fetchAdd(1, .monotonic);
    return true;
}

/// 确认消费队首数据报，推进队列游标（内部核心，供单包或批量消费）
pub fn consumePendingTxPacket(self: anytype, now_ts: u64) void {
    short_packet.consumePendingTxPacket(self, now_ts);
}

/// 批量消费后按需刷新重传队列、关闭请求与待回响应
pub fn postTxFlush(self: anytype) void {
    if (self.gate.state == .handshaking or self.gate.state == .established) self.flushRetransmissions();
    if (self.close_pending) connection_response.tryQueueClose(self);
    if (self.gate.state == .established) {
        // ACK 先占坑：flushResponses 会把 MAX_PENDING_TX 填满，后排队会让 ACK
        // 在起搏积压期间一直拿不到槽位（ACK 头阻塞）。
        self.queueAppAck() catch {
            swallowed.note(.ack_queue);
        };
        self.flushResponses();
    }
    if (self.gate.state == .established) _ = connection_mtu.queueMtuProbe(self, self.last_activity_ts);
}

/// 确认消费队首数据报并立即冲刷（单包调用语义，兼容单包驱动与测试）
pub fn consumePendingTxAt(self: anytype, now_ts: u64) void {
    consumePendingTxPacket(self, now_ts);
    self.postTxFlush();
}

pub fn consumePendingTx(self: anytype) void {
    self.consumePendingTxAt(self.last_activity_ts);
}

/// 弹出一个就绪待发送数据报（兼容旧测试按值调用）
pub fn popPendingTx(self: anytype) ?PendingTxPacket {
    if (self.peekPendingTx()) |pkt| {
        const copy = pkt.*;
        self.consumePendingTx();
        return copy;
    }
    return null;
}

/// 获取下一个待发槽位（原地构建，彻底避免 1508 字节栈拷贝）
pub fn reservePendingTxSlot(self: anytype) !*PendingTxPacket {
    if (self.gate.tx_count == MAX_PENDING_TX) return error.WouldBlock;
    const slot = &self.pending_tx[self.gate.tx_tail];
    slot.* = .{};
    slot.retransmit_reservation = null;
    slot.ack_eliciting = true;
    self.gate.tx_tail = (self.gate.tx_tail + 1) % MAX_PENDING_TX;
    self.gate.tx_count += 1;
    return slot;
}

/// 回滚最近一次 `reservePendingTxSlot`：仅用于尚未写入任何账本预留、也尚未
/// 分配包号的失败分支（例如加密本身报错），把环形队列尾部指针还原。
pub fn rollbackPendingTxSlot(self: anytype) void {
    if (self.gate.tx_count == 0) return;
    self.gate.tx_tail = (self.gate.tx_tail + MAX_PENDING_TX - 1) % MAX_PENDING_TX;
    self.gate.tx_count -= 1;
}

pub fn appKeysReady(self: anytype) bool {
    return self.app_key_update != null or self.app_space.crypto_keys.tx_aead != null;
}

/// 客户端安装 0-RTT 发送密钥（由 TLS 0-RTT early traffic secret 派生）。
pub fn installEarlyKeys(self: anytype, key: [16]u8, iv: [12]u8, hp: [16]u8) !void {
    if (self.is_server) return error.StreamDirectionViolation;
    if (self.zero_rtt_tx.tx_aead != null) self.zero_rtt_tx.deinit(self.crypto_prov);
    self.zero_rtt_tx.tx_aead = try self.crypto_prov.aeadCreate(.aes_128_gcm, &key, &iv);
    errdefer {
        if (self.zero_rtt_tx.tx_aead) |a| self.crypto_prov.aeadDestroy(a);
        self.zero_rtt_tx.tx_aead = null;
    }
    self.zero_rtt_tx.tx_hp = try self.crypto_prov.hpCreate(&hp);
    @memcpy(&self.zero_rtt_tx.tx_iv, &iv);
}

/// 客户端是否具备发送 0-RTT 的密钥。
pub fn earlyDataReady(self: anytype) bool {
    return !self.is_server and self.zero_rtt_tx.tx_aead != null and self.zero_rtt_tx.tx_hp != null;
}

pub fn countQueued(self: anytype, space: TxSpace) usize {
    var count: usize = 0;
    for (0..self.gate.tx_count) |i| {
        const pkt = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
        if (pkt.tracked and pkt.space == space) count += 1;
    }
    return count;
}

pub fn reserveSpace(self: anytype, space: TxSpace) !*PendingTxPacket {
    return self.reserveSpaceFor(space, false);
}

pub fn reserveSpaceFor(self: anytype, space: TxSpace, probe: bool) !*PendingTxPacket {
    if (!self.trackerHasCapacityFor(space, 1, probe) or (!probe and self.gate.tx_count >= MAX_PENDING_TX - 1)) return error.WouldBlock;
    const slot = try self.reservePendingTxSlot();
    slot.space = space;
    return slot;
}

pub fn trackerHasCapacity(self: anytype, space: TxSpace, needed: usize) bool {
    return self.trackerHasCapacityFor(space, needed, false);
}

pub fn trackerHasCapacityFor(self: anytype, space: TxSpace, needed: usize, probe: bool) bool {
    const tracker = switch (space) {
        .initial => &self.initial_sent,
        .handshake => &self.handshake_sent,
        .app => &self.app_sent,
    };
    const queued = countQueued(self, space);
    const capacity = recovery.MAX_TRACKED_PACKETS - @as(usize, if (probe) 0 else 1);
    return needed <= capacity -| (tracker.count + queued);
}

/// 入队一个待发数据报（保留作为兼容入口）
pub fn pushPendingTx(self: anytype, pkt: PendingTxPacket) !void {
    if (self.gate.tx_count >= MAX_PENDING_TX - 1 or (pkt.tracked and !trackerHasCapacity(self, pkt.space, 1))) return error.WouldBlock;
    const slot = try self.reservePendingTxSlot();
    slot.* = pkt;
}
