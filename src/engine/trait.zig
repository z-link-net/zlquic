// engine/trait.zig
// QUIC 引擎抽象接口（VTable 模式）
//
// zlquic 自包含的类型定义，不依赖 zlcore。
// zlcore 引用 zlquic 时，通过此接口驱动 QUIC 引擎。

const std = @import("std");
const crypto_provider = @import("../crypto_provider.zig");
const transport_provider = @import("../transport_provider.zig");

pub const CryptoProvider = crypto_provider.CryptoProvider;
pub const TransportProvider = transport_provider.TransportProvider;

pub const ConnectionId = struct {
    data: [20]u8 = [_]u8{0} ** 20,
    len: u8 = 0,

    pub fn init(bytes: []const u8) ConnectionId {
        var cid: ConnectionId = .{};
        cid.len = @intCast(@min(bytes.len, 20));
        @memcpy(cid.data[0..cid.len], bytes[0..cid.len]);
        return cid;
    }

    pub fn hash(self: ConnectionId) u64 {
        var hasher = std.hash.Wyhash.init(0);
        hasher.update(self.data[0..self.len]);
        return hasher.final();
    }

    pub fn eql(l: ConnectionId, r: ConnectionId) bool {
        return l.len == r.len and std.mem.eql(u8, l.data[0..l.len], r.data[0..r.len]);
    }

    pub fn copy(self: *ConnectionId, bytes: []const u8) void {
        @memset(&self.data, 0);
        self.len = @intCast(@min(bytes.len, 20));
        @memcpy(self.data[0..self.len], bytes[0..self.len]);
    }

    pub fn slice(self: ConnectionId) []const u8 {
        return self.data[0..self.len];
    }
};

pub const ConnectionIdContext = struct {
    pub fn hash(self: @This(), s: ConnectionId) u64 {
        _ = self;
        return s.hash();
    }
    pub fn eql(self: @This(), a: ConnectionId, b: ConnectionId) bool {
        _ = self;
        return a.eql(b);
    }
};

/// 地址族：ipv4 / ipv6。RemoteAddr 默认 ipv4，保证既有 `.ip = .., .port = ..` 字面量兼容。
pub const AddrFamily = enum(u8) {
    ipv4,
    ipv6,
};

/// 对端地址。
/// - ipv4：`ip` 为**主机字节序** u32（沿用历史约定），`ip6` 未使用；
/// - ipv6：`ip6` 为 16 字节**网络字节序**数组（`in6_addr` 原样），`ip` 通常留 0 或填 v4-mapped 前缀（不参与发送路径）。
/// 新增字段带默认值，既有 v4-only 字面量无需修改即可编译。
pub const RemoteAddr = struct {
    ip: u32 = 0,
    port: u16 = 0,
    family: AddrFamily = .ipv4,
    ip6: [16]u8 = [_]u8{0} ** 16,

    /// 主机字节序 u32（IPv4）；对端为 IPv6 时返回 0（调用方应通过 `ip6` 取地址）。
    pub fn ipv4Host(self: RemoteAddr) u32 {
        return if (self.family == .ipv4) self.ip else 0;
    }

    /// IPv4 网络序 u32（`s_addr` 内存字节按 native u32 读，与 zlcore PeerAddr.ip4 /
    /// firewall 黑名单口径一致）。`ip` 字段为主机字节序（首段在 MSB），故需 byteswap。
    /// IPv6 返回 0（上层按身份未知 → 放行）。
    pub fn ipv4NetOrder(self: RemoteAddr) u32 {
        return if (self.family == .ipv4) @byteSwap(self.ip) else 0;
    }

    /// 判定同一地址（按 family 分支比较）。
    pub fn eql(l: RemoteAddr, r: RemoteAddr) bool {
        if (l.family != r.family) return false;
        if (l.port != r.port) return false;
        return switch (l.family) {
            .ipv4 => l.ip == r.ip,
            .ipv6 => std.mem.eql(u8, &l.ip6, &r.ip6),
        };
    }
};

pub const Stats = struct {
    bytes_sent: u64,
    bytes_recv: u64,
    packets_sent: u64,
    packets_recv: u64,
    retransmissions: u64,
    min_rtt: u64,
    smoothed_rtt: u64,
};

/// QUIC 引擎抽象 — 由 zlcore 通过此接口驱动 QUIC 协议处理
///
/// 引擎初始化时需要注入两个 provider：
///   - `crypto` : 加密提供者（由 zlcore 实现，提供 AEAD/HKDF/HP 等能力）
///   - `transport` : UDP 传输提供者（由 zlcore 实现，提供底层收发能力）
pub const QuicEngine = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        deinit: *const fn (*anyopaque) void,

        // 连接管理
        createConnection: *const fn (*anyopaque, ConnectionId) anyerror!void,
        closeConnection: *const fn (*anyopaque, ConnectionId) void,

        // 数据处理
        onUdpPacket: *const fn (*anyopaque, []const u8, RemoteAddr) anyerror!void,

        // 状态查询
        getConnectionStats: *const fn (*anyopaque, ConnectionId) ?Stats,
    };

    pub fn deinit(self: QuicEngine) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn createConnection(self: QuicEngine, conn_id: ConnectionId) !void {
        return self.vtable.createConnection(self.ptr, conn_id);
    }

    pub fn closeConnection(self: QuicEngine, conn_id: ConnectionId) void {
        return self.vtable.closeConnection(self.ptr, conn_id);
    }

    pub fn onUdpPacket(self: QuicEngine, data: []const u8, addr: RemoteAddr) !void {
        return self.vtable.onUdpPacket(self.ptr, data, addr);
    }

    pub fn getConnectionStats(self: QuicEngine, conn_id: ConnectionId) ?Stats {
        return self.vtable.getConnectionStats(self.ptr, conn_id);
    }
};

test "ConnectionId init, slice, eql, and hash" {
    const raw = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const cid1 = ConnectionId.init(&raw);
    try std.testing.expectEqual(@as(u8, 8), cid1.len);
    try std.testing.expectEqualSlices(u8, &raw, cid1.slice());

    const cid2 = ConnectionId.init(&raw);
    try std.testing.expect(cid1.eql(cid2));
    try std.testing.expectEqual(cid1.hash(), cid2.hash());

    const raw_diff = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 9 };
    const cid3 = ConnectionId.init(&raw_diff);
    try std.testing.expect(!cid1.eql(cid3));

    var cid4: ConnectionId = .{};
    cid4.copy(&raw);
    try std.testing.expect(cid1.eql(cid4));

    const ctx = ConnectionIdContext{};
    try std.testing.expect(ctx.eql(cid1, cid2));
    try std.testing.expectEqual(ctx.hash(cid1), ctx.hash(cid2));
}

test "RemoteAddr default v4 backward-compat literal + family/ip6 eql dispatch" {
    // 兼容旧字面量：只填 ip/port，family/ip6 走默认值
    const v4_a = RemoteAddr{ .ip = 0x7F000001, .port = 8443 };
    try std.testing.expectEqual(AddrFamily.ipv4, v4_a.family);
    try std.testing.expectEqual(@as(u32, 0x7F000001), v4_a.ip);
    try std.testing.expectEqual(@as(usize, 16), v4_a.ip6.len);

    const v4_b = RemoteAddr{ .ip = 0x7F000001, .port = 8443 };
    try std.testing.expect(v4_a.eql(v4_b));

    // v6 字面量：family + ip6 网络序 16B；与同地址 v6 相等，与 v4 不等
    var ip6: [16]u8 = [_]u8{0} ** 16;
    ip6[0] = 0x20;
    ip6[1] = 0x01;
    ip6[15] = 0x01; // 2001::1
    const v6_a = RemoteAddr{ .port = 443, .family = .ipv6, .ip6 = ip6 };
    const v6_b = RemoteAddr{ .port = 443, .family = .ipv6, .ip6 = ip6 };
    try std.testing.expect(v6_a.eql(v6_b));
    try std.testing.expect(!v6_a.eql(v4_a));
    // ipv4Host helper 在 v6 场景返回 0
    try std.testing.expectEqual(@as(u32, 0), v6_a.ipv4Host());
}

test "RemoteAddr.ipv4NetOrder swaps host-order ip for firewall compat" {
    // 10.1.2.3：主机序数值 0x0A010203（首段在 MSB）；网络序 native u32 应为 0x0302010a
    const a = RemoteAddr{ .ip = 0x0A010203, .port = 443, .family = .ipv4 };
    try std.testing.expectEqual(@as(u32, 0x0302010a), a.ipv4NetOrder());
    var ip6: [16]u8 = undefined;
    @memset(&ip6, 0);
    const v6 = RemoteAddr{ .port = 443, .family = .ipv6, .ip6 = ip6 };
    try std.testing.expectEqual(@as(u32, 0), v6.ipv4NetOrder());
}
