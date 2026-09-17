// transport.zig
// QUIC 传输层
//
// P4 风险优化：使用 zlcore.protocols.udp 而非 zlcore.impl.zlstack_socket，
// 让 zlquic 面向 zlcore 自身的 UDP 协议，不直接绑定具体实现。
const std = @import("std");
const zlcore = @import("zlcore");
const udp_api = zlcore.protocols.udp;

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
            // 记录关闭错误，但不 panic
            std.debug.print("UdpTransport deinit: close failed: {any}\n", .{err});
        };
    }

    pub fn sendTo(self: *UdpTransport, dst_ip: u32, dst_port: u16, data: []const u8) !usize {
        return udp_api.sendTo(self.udp_handle, dst_ip, dst_port, data);
    }

    pub fn recv(self: *UdpTransport, out: []u8) !udp_api.RecvResult {
        return udp_api.recv(self.udp_handle, out);
    }

    pub const QuicDatagram = struct {
        data: []const u8,
        remote_ip: u32,
        remote_port: u16,
        local_port: u16,
        lease_handle: ?*anyopaque = null,
        gso_size: u16 = 0,

        pub inline fn release(self: *QuicDatagram) void {
            if (self.lease_handle) |h| {
                zlcore.protocols.udp.releaseZcBuffer(h);
                self.lease_handle = null;
            }
        }
    };

    pub const UdpPacket = struct {
        data: []const u8,
        ip: u32,
        port: u16,
        handle: ?*anyopaque = null,

        pub fn release(self: UdpPacket) void {
            if (self.handle) |h| {
                zlcore.protocols.udp.releaseZcBuffer(h);
            }
        }
    };

    pub fn recvFrom(self: *UdpTransport) !UdpPacket {
        const dgram = try zlcore.protocols.udp.recvDatagramZc(self.udp_handle);
        return UdpPacket{
            .data = dgram.data,
            .ip = dgram.remote_ip,
            .port = dgram.remote_port,
            .handle = dgram.lease_handle,
        };
    }

    pub fn recvZcPacket(self: *UdpTransport) !QuicDatagram {
        const dgram = try zlcore.protocols.udp.recvDatagramZc(self.udp_handle);
        return QuicDatagram{
            .data = dgram.data,
            .remote_ip = dgram.remote_ip,
            .remote_port = dgram.remote_port,
            .local_port = dgram.local_port,
            .lease_handle = dgram.lease_handle,
            .gso_size = dgram.gso_size,
        };
    }

    pub fn releasePacket(self: *UdpTransport, dgram: *QuicDatagram) void {
        _ = self;
        dgram.release();
    }

    pub fn wait(self: *UdpTransport, event_loop: *zlcore.traits.event_loop.EventLoop, timeout_ms: i32) !usize {
        _ = self;
        return event_loop.wait(timeout_ms);
    }

    pub fn reap(self: *UdpTransport, event_loop: *zlcore.traits.event_loop.EventLoop) ?zlcore.traits.event_loop.Event {
        _ = self;
        return event_loop.reap();
    }
};
