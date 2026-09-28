// transport.zig
// QUIC 传输层
//
// 使用 zlcore.protocols.udp 访问底层 UDP 能力，直接复用 UdpDatagramView。
const std = @import("std");
const zlcore = @import("zlcore");
const udp_api = zlcore.protocols.udp;

/// 直接复用 zlcore 平台层结构化零拷贝数据报类型
pub const UdpDatagramView = udp_api.UdpDatagramView;

pub const UdpTransport = struct {
    udp_handle: udp_api.Handle,
    local_port: u16,

    pub fn init(local_port: u16) !UdpTransport {
        const handle = try udp_api.open(local_port);
        return .{
            .udp_handle = handle,
            .local_port = local_port,
        };
    }

    pub fn deinit(self: *UdpTransport) void {
        udp_api.close(self.udp_handle) catch |err| {
            std.debug.print("UdpTransport deinit: close failed: {any}\n", .{err});
        };
    }

    pub fn sendTo(self: *UdpTransport, dst_ip: u32, dst_port: u16, data: []const u8) !usize {
        return udp_api.sendTo(self.udp_handle, dst_ip, dst_port, data);
    }

    pub fn recv(self: *UdpTransport, out: []u8) !udp_api.RecvResult {
        return udp_api.recv(self.udp_handle, out);
    }

    /// 结构化零拷贝数据报接收（直接拿到包含对端 IP、端口与租约的视图）
    pub fn recvDatagram(self: *UdpTransport) !UdpDatagramView {
        return udp_api.recvDatagramZc(self.udp_handle);
    }

    /// 接收数据报（等价于 recvDatagram）
    pub inline fn recvFrom(self: *UdpTransport) !UdpDatagramView {
        return self.recvDatagram();
    }

    /// 释放数据报租约
    pub inline fn releasePacket(self: *UdpTransport, dgram: *UdpDatagramView) void {
        _ = self;
        dgram.release();
    }
};
