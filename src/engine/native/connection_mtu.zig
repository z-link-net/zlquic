//! Native QUIC 路径 MTU 与 DPLPMTUD 探测（per-path MTU）。
//!
//! 从 connection.zig 下沉以便 MTU 状态机内聚。函数以 `self: anytype` 接收连接，
//! 只访问字段与公开方法，避免 import 环。默认 `path_max_datagram_size=1200`
//! （QUIC 最小值），仅当 `config.enable_pmtud` 开启才向上探测。

const std = @import("std");
const frame = @import("frame.zig");
const retransmit = @import("retransmit.zig");

/// 路径 MTU 上界：对端 max_udp_payload_size、配置 max_ptu、本地缓冲与探测收紧取最小。
pub fn mtuCeiling(self: anytype) u32 {
    const buffer_cap: u32 = 1500;
    const peer: u32 = @intCast(@min(self.peer_max_udp_payload_size, @as(u64, buffer_cap)));
    var ceiling = @min(@min(peer, @as(u32, self.config.max_ptu)), buffer_cap);
    if (self.mtu_search_ceiling != 0) ceiling = @min(ceiling, self.mtu_search_ceiling);
    return @max(ceiling, 1200);
}

/// 当前路径实际可用单报文上限（不小于 QUIC 最小值 1200）。
pub fn effectiveMaxDatagramSize(self: anytype) u32 {
    return @max(1200, @min(self.path_max_datagram_size, mtuCeiling(self)));
}

pub fn setPathMtu(self: anytype, mtu: u32) void {
    self.path_max_datagram_size = @max(1200, @min(mtu, mtuCeiling(self)));
}

/// 开始一次向上探测；返回目标报文大小（0 表示当前不应探测）。
pub fn beginMtuProbe(self: anytype, now_ts: u64) u32 {
    if (!self.config.enable_pmtud) return 0;
    if (self.gate.state != .established) return 0;
    if (self.mtu_probe_inflight) {
        if (now_ts -% self.mtu_probe_started_ts < 3 *| self.rtt.computePto(0, true)) return 0;
        onMtuProbeLost(self);
    }
    if (now_ts < self.mtu_next_probe_ts) return 0;
    const ceiling = mtuCeiling(self);
    if (self.path_max_datagram_size >= ceiling) return 0;
    const target = @min(self.path_max_datagram_size + 64, ceiling);
    self.mtu_probe_inflight = true;
    self.mtu_probe_target = target;
    self.mtu_probe_pn = null;
    self.mtu_probe_started_ts = now_ts;
    self.mtu_next_probe_ts = now_ts +| @max(self.rtt.smoothed_rtt, std.time.ns_per_ms);
    return target;
}

pub fn onMtuProbeAcked(self: anytype) void {
    if (!self.mtu_probe_inflight) return;
    if (self.mtu_probe_target > self.path_max_datagram_size) self.path_max_datagram_size = self.mtu_probe_target;
    self.mtu_probe_inflight = false;
    self.mtu_probe_target = 0;
    self.mtu_probe_pn = null;
}

pub fn onMtuProbeLost(self: anytype) void {
    if (!self.mtu_probe_inflight) return;
    if (self.mtu_probe_target > 1200) {
        const cap = self.mtu_probe_target - 1;
        self.mtu_search_ceiling = if (self.mtu_search_ceiling == 0) cap else @min(self.mtu_search_ceiling, cap);
    }
    self.mtu_probe_inflight = false;
    self.mtu_probe_target = 0;
    self.mtu_probe_pn = null;
    self.mtu_next_probe_ts = self.last_activity_ts +| @max(self.rtt.smoothed_rtt, std.time.ns_per_ms);
}

pub fn cancelMtuProbe(self: anytype) void {
    self.mtu_probe_inflight = false;
    self.mtu_probe_target = 0;
    self.mtu_probe_pn = null;
}

pub fn noteMtuProbePn(self: anytype, pn: u64) void {
    if (self.mtu_probe_inflight and self.mtu_probe_pn == null) self.mtu_probe_pn = pn;
}

/// ACK 处理钩子：探测包号被确认则提升路径 MTU。
pub fn mtuProbeAckHook(self: anytype, intervals: []const retransmit.AckRange) void {
    const pn = self.mtu_probe_pn orelse return;
    for (intervals) |r| {
        if (pn >= r.low and pn <= r.high) {
            onMtuProbeAcked(self);
            return;
        }
    }
}

/// 发送一个填充到探测目标的 PING（DPLPMTUD 探测）。返回是否已入队。
pub fn queueMtuProbe(self: anytype, now_ts: u64) bool {
    const target = beginMtuProbe(self, now_ts);
    if (target == 0) return false;
    // 预留 4 字节包号以覆盖最坏情况，保证整包不超过 target。
    const overhead: usize = 1 + @as(usize, self.dcid.len) + 4 + 16;
    const payload_len: usize = @max(@as(usize, target) -| overhead, 1);
    if (payload_len > 1500) {
        cancelMtuProbe(self);
        return false;
    }
    var payload: [1500]u8 = undefined;
    payload[0] = @intFromEnum(frame.FrameType.ping);
    @memset(payload[1..payload_len], 0);
    const slot = self.reserveSpaceFor(.app, true) catch {
        cancelMtuProbe(self);
        return false;
    };
    const tx_pn = self.app_space.next_tx_pn;
    slot.len = self.protectApp(tx_pn, payload[0..payload_len], slot.data[0..]) catch {
        self.rollbackPendingTxSlot();
        cancelMtuProbe(self);
        return false;
    };
    slot.pn = tx_pn;
    slot.tracked = true;
    slot.pto_probe = false;
    slot.space = .app;
    self.app_space.next_tx_pn += 1;
    noteMtuProbePn(self, tx_pn);
    return true;
}
