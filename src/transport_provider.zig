// transport_provider.zig
// UDP 传输提供者接口（TransportProvider）
//
// 职责边界：
//   - 本接口由 zlquic 定义，zlcore 负责实现并注入
//   - zlquic 不直接依赖 zlcore.protocols.udp，通过此接口抽象底层 UDP 操作
//   - 传输边界不越界：zlquic 只定义"需要什么 UDP 操作"，不关心"怎么收发"
//
// 依赖方向：
//   zlcore ──引用──▶ zlquic（zlcore 作为上层，注入 TransportProvider 实现）

const std = @import("std");
const trait_mod = @import("engine/trait.zig");

/// UDP 句柄（u64 数值，与 posix fd 及 zlstack handle 统一）
pub const UdpHandle = u64;

/// 地址族别名（与 trait.AddrFamily 同一 enum，供 UdpDatagram/RemoteAddr 共用）
pub const AddrFamily = trait_mod.AddrFamily;
pub const RemoteAddr = trait_mod.RemoteAddr;
pub const TransmitDatagram = trait_mod.TransmitDatagram;

/// 批量发送消息
pub const BatchMsg = struct {
    data: []const u8,
    dst: RemoteAddr,
};

/// 接收到的数据报视图
pub const UdpDatagram = struct {
    data: []const u8,
    remote_ip: u32 = 0,
    remote_port: u16 = 0,
    local_port: u16 = 0,
    lease_handle: ?*anyopaque = null,
    gso_size: u16 = 0,
    release_fn: ?*const fn (?*anyopaque) void = null,
    /// IPv6 支持：新增字段带默认值，老 v4 provider 无需修改；
    /// remote_family 默认 .ipv4 表示沿用 remote_ip（host-order u32）路径。
    remote_family: AddrFamily = .ipv4,
    /// 网络字节序 16 字节 IPv6 地址（仅 remote_family==.ipv6 有效）
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    /// 对端完整地址（provider 若在 recv 中一次性构造，engine 可直接引用；
    /// 若为 null，engine 依据 remote_family/remote_ip/remote_ip6/remote_port 组装）
    remote_addr: ?RemoteAddr = null,

    // 字段别名以向后兼容
    pub inline fn src_ip(self: UdpDatagram) u32 {
        return self.remote_ip;
    }
    pub inline fn src_port(self: UdpDatagram) u16 {
        return self.remote_port;
    }

    /// 组装为 RemoteAddr：优先使用 provider 已填好的 remote_addr；
    /// 否则按 remote_family + ip/ip6 + port 合成（IPv4 沿用 host-order u32 约定）。
    pub fn toRemoteAddr(self: UdpDatagram) RemoteAddr {
        if (self.remote_addr) |a| return a;
        return switch (self.remote_family) {
            .ipv4 => .{
                .ip = self.remote_ip,
                .port = self.remote_port,
                .family = .ipv4,
            },
            .ipv6 => .{
                .ip = 0,
                .port = self.remote_port,
                .family = .ipv6,
                .ip6 = self.remote_ip6,
            },
        };
    }

    pub inline fn isZeroCopy(self: UdpDatagram) bool {
        return self.lease_handle != null;
    }

    pub inline fn release(self: *UdpDatagram) void {
        if (self.release_fn) |rf| {
            rf(self.lease_handle);
            self.lease_handle = null;
        }
    }
};

/// 传输提供者接口 — 通过 VTable 实现运行时多态
pub const TransportProvider = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// 打开 UDP 套接字并绑定到指定端口
        /// - 返回句柄
        open: *const fn (*anyopaque, local_port: u16) anyerror!UdpHandle,

        /// 关闭 UDP 套接字
        close: *const fn (*anyopaque, UdpHandle) void,

        /// 发送数据报到指定目标
        /// - 返回发送字节数
        sendTo: *const fn (*anyopaque, UdpHandle, dst_ip: u32, dst_port: u16, data: []const u8) anyerror!usize,

        /// 接收数据报（阻塞或非阻塞，由实现决定）
        /// - `out` : 输出缓冲
        /// - 返回接收到的数据报信息
        recv: *const fn (*anyopaque, UdpHandle, out: []u8) anyerror!UdpDatagram,

        /// 释放接收到的数据报（如涉及租约/引用计数）
        release: *const fn (*anyopaque, *UdpDatagram) void,

        /// 零拷贝直接接收数据报（可选）
        recvDatagram: ?*const fn (*anyopaque, UdpHandle) anyerror!UdpDatagram = null,

        /// 批量接收数据报（可选，如用户态驱动的 RX 批量拉取）
        recvBatch: ?*const fn (*anyopaque, UdpHandle, []UdpDatagram) anyerror!usize = null,

        /// 面向 RemoteAddr 的发送（可选）。
        /// 若实现则 engine 会优先使用此入口，支持 IPv4/IPv6 分发；
        /// 若未实现（null），engine 回退到 sendTo(dst_ip, dst_port, data)（v4-only 兼容路径）。
        sendToAddr: ?*const fn (*anyopaque, UdpHandle, RemoteAddr, []const u8) anyerror!usize = null,

        /// 批量发送多个数据报（可选，如用户态驱动的 TX 批量推送或 GSO）
        sendBatch: ?*const fn (*anyopaque, UdpHandle, []const BatchMsg) usize = null,

        /// 批量发送多个 TransmitDatagram（可选，直接接收引擎输出，消除中间中转结构）
        sendTransmitBatch: ?*const fn (*anyopaque, UdpHandle, []const TransmitDatagram) usize = null,

        /// 刷出发送队列或通知对端（可选，如用户态驱动的 eventfd 通知）
        flushTx: ?*const fn (*anyopaque, UdpHandle) void = null,

        /// 预分配 TX 缓冲区（可选，用于 QUIC TX 就地零拷贝封装）
        acquireTxBuffer: ?*const fn (*anyopaque, UdpHandle) ?[]u8 = null,

        /// 释放未使用的预分配 TX 缓冲区
        releaseTxBuffer: ?*const fn (*anyopaque, UdpHandle, []u8) void = null,
    };

    pub fn open(self: TransportProvider, local_port: u16) !UdpHandle {
        return self.vtable.open(self.ptr, local_port);
    }

    pub fn close(self: TransportProvider, handle: UdpHandle) void {
        self.vtable.close(self.ptr, handle);
    }

    pub fn sendTo(self: TransportProvider, handle: UdpHandle, dst_ip: u32, dst_port: u16, data: []const u8) !usize {
        return self.vtable.sendTo(self.ptr, handle, dst_ip, dst_port, data);
    }

    pub fn recv(self: TransportProvider, handle: UdpHandle, out: []u8) !UdpDatagram {
        return self.vtable.recv(self.ptr, handle, out);
    }

    pub fn release(self: TransportProvider, dgram: *UdpDatagram) void {
        self.vtable.release(self.ptr, dgram);
    }

    /// 面向 RemoteAddr 的发送。
    /// - 若 provider 实现 sendToAddr，直接调用；
    /// - 否则回退到 v4 sendTo（要求 addr.family==.ipv4；IPv6 走此路径视为不支持）。
    pub fn sendToAddr(self: TransportProvider, handle: UdpHandle, addr: RemoteAddr, data: []const u8) !usize {
        if (self.vtable.sendToAddr) |f| {
            return f(self.ptr, handle, addr, data);
        }
        if (addr.family != .ipv4) return error.AddressFamilyNotSupported;
        return self.vtable.sendTo(self.ptr, handle, addr.ip, addr.port, data);
    }

    /// 立即刷出底层发送缓冲区及通知
    pub fn flushTx(self: TransportProvider, handle: UdpHandle) void {
        if (self.vtable.flushTx) |f| {
            f(self.ptr, handle);
        }
    }

    /// 批量发送多个数据报
    pub fn sendBatch(self: TransportProvider, handle: UdpHandle, msgs: []const BatchMsg) usize {
        if (self.vtable.sendBatch) |f| {
            return f(self.ptr, handle, msgs);
        }
        var sent: usize = 0;
        for (msgs) |m| {
            _ = self.sendToAddr(handle, m.dst, m.data) catch break;
            sent += 1;
        }
        return sent;
    }

    /// 批量发送多个 TransmitDatagram（直接接收引擎出站切片，0 中转拷贝）
    pub fn sendTransmitBatch(self: TransportProvider, handle: UdpHandle, dgrams: []const TransmitDatagram) ?usize {
        if (self.vtable.sendTransmitBatch) |f| {
            return f(self.ptr, handle, dgrams);
        }
        return null;
    }

    /// 预分配 TX 缓冲区
    pub fn acquireTxBuffer(self: TransportProvider, handle: UdpHandle) ?[]u8 {
        if (self.vtable.acquireTxBuffer) |f| {
            return f(self.ptr, handle);
        }
        return null;
    }

    /// 释放未使用的预分配 TX 缓冲区
    pub fn releaseTxBuffer(self: TransportProvider, handle: UdpHandle, buf: []u8) void {
        if (self.vtable.releaseTxBuffer) |f| {
            f(self.ptr, handle, buf);
        }
    }
};
