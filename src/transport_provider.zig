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

/// UDP 句柄（不透明类型，由实现方管理）
pub const UdpHandle = *anyopaque;

/// 接收到的数据报视图
pub const UdpDatagram = struct {
    data: []const u8,
    src_ip: u32,
    src_port: u16,
    // 实现方可附加额外字段（如租约指针），zlquic 不关心
    _opaque: ?*anyopaque = null,
};

/// 传输提供者接口 — 通过 VTable 实现运行时多态
pub const TransportProvider = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// 打开 UDP 套接字并绑定到指定端口
        /// - 返回不透明句柄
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
};
