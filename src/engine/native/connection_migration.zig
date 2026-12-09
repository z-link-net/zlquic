//! Native QUIC 连接迁移：候选路径校验（主候选 + 并发候选）。
//!
//! 从 connection.zig 下沉以便迁移状态机内聚。函数以 `self: anytype` 接收连接，
//! 只访问字段与公开方法，避免 import 环。PATH_CHALLENGE/PATH_RESPONSE 的报文
//! 构造仍在 short_packet.zig，本模块负责候选登记、抗放大记账与晋升。

const std = @import("std");
const trait = @import("../trait.zig");
const cp = @import("../../crypto_provider.zig");
const trans_p = @import("../../transport_provider.zig");
const transport_params = @import("transport_params.zig");
const short_packet = @import("short_packet.zig");

const RemoteAddr = trait.RemoteAddr;

/// 由 UDP 数据报构造对端地址。
pub fn datagramAddr(dgram: trans_p.UdpDatagram) RemoteAddr {
    if (dgram.remote_addr) |ra| return ra;
    var addr = RemoteAddr{ .family = dgram.remote_family, .port = dgram.remote_port };
    if (dgram.remote_family == .ipv4) {
        addr.ip = dgram.remote_ip;
    } else {
        @memcpy(&addr.ip6, &dgram.remote_ip6);
    }
    return addr;
}

/// 判断数据报是否来自任一迁移候选地址（主候选或并发候选）。
pub fn isCandidateDatagram(self: anytype, dgram: trans_p.UdpDatagram) bool {
    const addr = datagramAddr(dgram);
    if (self.candidate_addr) |c| if (c.eql(addr)) return true;
    return findExtraCandidate(self, addr) != null;
}

/// 收到未知地址的 1-RTT 报文：启动/追加一次路径校验（若允许迁移）。
pub fn startMigrationFromDatagram(self: anytype, dgram: trans_p.UdpDatagram, now_ts: u64) bool {
    const addr = datagramAddr(dgram);
    if (!trackCandidate(self, addr, now_ts)) return false;
    noteCandidateBytesReceivedFor(self, addr, dgram.data.len);
    return true;
}

/// 开始验证新候选地址。PATH_CHALLENGE 由收到的候选报文按抗放大限额触发。
pub fn startMigrationTo(self: anytype, addr: RemoteAddr, now_ts: u64) bool {
    return trackCandidate(self, addr, now_ts);
}

/// 主候选为空则占主位，否则追加并发候选（各候选独立超时/重试）。
fn trackCandidate(self: anytype, addr: RemoteAddr, now_ts: u64) bool {
    if (!self.config.enable_connection_migration) return false;
    if (self.peer_disable_active_migration) return false;
    if (self.gate.state != .established or !self.appKeysReady()) return false;
    if (self.remote_addr.eql(addr)) return false;
    if (self.candidate_addr) |c| {
        if (c.eql(addr)) {
            if (now_ts -% self.candidate_started_ts < migrationChallengeTimeout(self)) return false;
            self.candidate_addr = null;
            self.path_challenge = null;
            self.candidate_bytes_received = 0;
            self.candidate_bytes_sent = 0;
        }
    } else if (findExtraCandidate(self, addr)) |idx| {
        const extra = &self.extra_candidates[idx].?;
        if (now_ts -% extra.started_ts < migrationChallengeTimeout(self)) return false;
        extra.* = .{ .addr = addr, .started_ts = now_ts };
        return true;
    }
    if (self.candidate_addr == null) {
        self.candidate_addr = addr;
        self.candidate_started_ts = now_ts;
        self.candidate_bytes_received = 0;
        self.candidate_bytes_sent = 0;
        self.path_challenge = null;
        return true;
    }
    for (&self.extra_candidates) |*slot| {
        if (slot.* == null) {
            slot.* = .{ .addr = addr, .started_ts = now_ts };
            return true;
        }
    }
    return false;
}

fn findExtraCandidate(self: anytype, addr: RemoteAddr) ?usize {
    for (self.extra_candidates, 0..) |slot, i| {
        if (slot) |c| if (c.addr.eql(addr)) return i;
    }
    return null;
}

/// 应用服务端宣告的 preferred_address：优先 IPv4，其次 IPv6，启动路径校验迁移。
/// 迁移开关与地址去重由 `trackCandidate` 把关（RFC 9000 §9.6）。
pub fn applyPreferredAddress(self: anytype, pa: transport_params.PreferredAddress, now_ts: u64) bool {
    if (pa.hasIpv4()) {
        var addr = RemoteAddr{ .family = .ipv4, .port = pa.ipv4_port };
        addr.ip = std.mem.readInt(u32, &pa.ipv4_addr, .big);
        if (startMigrationTo(self, addr, now_ts)) return true;
    }
    if (pa.hasIpv6()) {
        var addr = RemoteAddr{ .family = .ipv6, .port = pa.ipv6_port };
        @memcpy(&addr.ip6, &pa.ipv6_addr);
        if (startMigrationTo(self, addr, now_ts)) return true;
    }
    return false;
}

/// 记录主候选收到的字节（兼容旧调用）。
pub fn noteCandidateBytesReceived(self: anytype, len: usize) void {
    const addr = self.candidate_addr orelse return;
    noteCandidateBytesReceivedFor(self, addr, len);
}

/// 记录指定候选收到的字节，并在额度允许时发送其 PATH_CHALLENGE。
pub fn noteCandidateBytesReceivedFor(self: anytype, addr: RemoteAddr, len: usize) void {
    if (self.candidate_addr) |c| {
        if (c.eql(addr)) {
            self.candidate_bytes_received +|= len;
            _ = maybeSendCandidateChallenge(self);
            return;
        }
    }
    if (findExtraCandidate(self, addr)) |idx| {
        if (self.extra_candidates[idx]) |*extra| extra.bytes_received +|= len;
        _ = maybeSendExtraChallenge(self, idx);
    }
}

/// 记录指定候选已发送字节（PATH_CHALLENGE/PATH_RESPONSE）。
pub fn noteCandidateBytesSent(self: anytype, addr: RemoteAddr, len: usize) void {
    if (self.candidate_addr) |c| {
        if (c.eql(addr)) {
            self.candidate_bytes_sent +|= len;
            return;
        }
    }
    if (findExtraCandidate(self, addr)) |idx| {
        if (self.extra_candidates[idx]) |*extra| extra.bytes_sent +|= len;
    }
}

/// 候选校验超时：主候选与并发候选各自独立清理，允许重新发起。
pub fn expireCandidateIfTimedOut(self: anytype, now_ts: u64) void {
    if (self.candidate_addr != null and now_ts -% self.candidate_started_ts >= migrationChallengeTimeout(self)) {
        self.candidate_addr = null;
        self.path_challenge = null;
        self.candidate_bytes_received = 0;
        self.candidate_bytes_sent = 0;
    }
    for (&self.extra_candidates, 0..) |*slot, i| {
        if (slot.*) |extra| {
            if (now_ts -% extra.started_ts >= migrationChallengeTimeout(self)) self.extra_candidates[i] = null;
        }
    }
}

/// 候选路径报文入口（兼容：默认主候选地址）。
pub fn ingestValidationDatagram(self: anytype, raw_pkt: []const u8, now_ts: u64) !void {
    return ingestValidationDatagramFrom(self, self.candidate_addr, raw_pkt, now_ts);
}

/// 指定来源地址的候选报文入口：仅处理 PATH_CHALLENGE/PATH_RESPONSE。
pub fn ingestValidationDatagramFrom(self: anytype, addr: ?RemoteAddr, raw_pkt: []const u8, now_ts: u64) !void {
    expireCandidateIfTimedOut(self, now_ts);
    self.validation_addr = addr;
    self.validation_only = true;
    defer {
        self.validation_only = false;
        self.validation_addr = null;
    }
    try self.ingestDatagram(raw_pkt, now_ts);
    if (addr) |a| noteCandidateBytesReceivedFor(self, a, raw_pkt.len);
}

/// 3× 抗放大额度是否允许再发送 len 字节（校验响应按来源候选记账）。
pub fn candidateAllows(self: anytype, len: usize) bool {
    if (self.validation_addr) |addr| return candidateAllowsFor(self, addr, len);
    const allowance = 3 *| self.candidate_bytes_received;
    return self.candidate_bytes_sent +| len <= allowance;
}

pub fn candidateAllowsFor(self: anytype, addr: RemoteAddr, len: usize) bool {
    if (self.candidate_addr) |c| {
        if (c.eql(addr)) {
            const allowance = 3 *| self.candidate_bytes_received;
            return self.candidate_bytes_sent +| len <= allowance;
        }
    }
    if (findExtraCandidate(self, addr)) |idx| {
        const extra = self.extra_candidates[idx].?;
        const allowance = 3 *| extra.bytes_received;
        return extra.bytes_sent +| len <= allowance;
    }
    return true;
}

fn maybeSendCandidateChallenge(self: anytype) bool {
    const candidate = self.candidate_addr orelse return false;
    if (self.path_challenge != null) return false;
    if (self.gate.state != .established or !self.appKeysReady()) return false;
    if (!candidateAllowsFor(self, candidate, 64)) return false;
    var token: [8]u8 = undefined;
    cp.fillRandom(&token) catch return false;
    short_packet.probePathTo(self, token, candidate) catch return false;
    return true;
}

fn maybeSendExtraChallenge(self: anytype, idx: usize) bool {
    const extra = self.extra_candidates[idx] orelse return false;
    if (extra.challenge != null) return false;
    if (self.gate.state != .established or !self.appKeysReady()) return false;
    if (!candidateAllowsFor(self, extra.addr, 64)) return false;
    var token: [8]u8 = undefined;
    cp.fillRandom(&token) catch return false;
    short_packet.probeExtraPathTo(self, token, idx) catch return false;
    return true;
}

/// 晋升指定候选为首选路径并清空所有候选（含主候选）。
pub fn promoteCandidate(self: anytype, addr: RemoteAddr) void {
    self.remote_addr = addr;
    self.path_validated = true;
    self.candidate_addr = null;
    self.path_challenge = null;
    self.candidate_bytes_received = 0;
    self.candidate_bytes_sent = 0;
    for (&self.extra_candidates) |*slot| slot.* = null;
    // 新路径 PMTU 未知：回落到 QUIC 最小值并重置 PMTUD 搜索。
    self.path_max_datagram_size = 1200;
    self.mtu_search_ceiling = 0;
    self.mtu_probe_inflight = false;
    self.mtu_probe_target = 0;
    self.mtu_probe_pn = null;
}

fn migrationChallengeTimeout(self: anytype) u64 {
    return @max(3 * self.rtt.computePto(0, true), std.time.ns_per_s);
}
