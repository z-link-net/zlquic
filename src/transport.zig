// transport.zig
// QUIC 传输层
//
// 使用 TransportProvider 接口访问底层 UDP 能力。
// zlquic 不直接依赖 zlcore，传输能力由 zlcore 通过 TransportProvider 注入。

const std = @import("std");
const transport_provider = @import("transport_provider.zig");

pub const UdpDatagramView = transport_provider.UdpDatagram;
pub const TransportProvider = transport_provider.TransportProvider;

pub const UdpTransport = struct {
    provider: TransportProvider,
    udp_handle: transport_provider.UdpHandle,
    local_port: u16,

    pub fn init(provider: TransportProvider, local_port: u16) !UdpTransport {
        const handle = try provider.open(local_port);
        return .{
            .provider = provider,
            .udp_handle = handle,
            .local_port = local_port,
        };
    }

    pub fn deinit(self: *UdpTransport) void {
        self.provider.close(self.udp_handle);
    }

    pub fn sendTo(self: *UdpTransport, dst_ip: u32, dst_port: u16, data: []const u8) !usize {
        return self.provider.sendTo(self.udp_handle, dst_ip, dst_port, data);
    }

    pub fn recv(self: *UdpTransport, out: []u8) !UdpDatagramView {
        return self.provider.recv(self.udp_handle, out);
    }

    /// 接收数据报（等价于 recv）
    pub inline fn recvFrom(self: *UdpTransport, out: []u8) !UdpDatagramView {
        return self.recv(out);
    }

    /// 释放数据报租约
    pub inline fn releasePacket(self: *UdpTransport, dgram: *UdpDatagramView) void {
        self.provider.release(dgram);
    }
};
