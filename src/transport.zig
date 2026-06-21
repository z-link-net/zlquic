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

    pub const UdpPacket = struct {
        data: []const u8,
        ip: u32,
        port: u16,
        handle: *anyopaque,

        pub fn release(self: UdpPacket) void {
            zlcore.protocols.udp.releaseZcBuffer(self.handle);
        }
    };

    pub fn recvFrom(self: *UdpTransport) !UdpPacket {
        const zc = try zlcore.protocols.udp.recvZc(self.udp_handle);
        const PacketBuf = udp_api.PacketBuf;
        const pkt: *PacketBuf = @ptrCast(@alignCast(zc.handle));

        // Safety check: ensure buffer address and length are valid
        if (pkt.buf_len == 0 or pkt.data_off >= pkt.buf_len) {
            zlcore.protocols.udp.releaseZcBuffer(zc.handle);
            return error.InvalidPacket;
        }

        // Find the IP header start
        var ip_hdr_len: usize = 20; // Default fallback
        const max_ip_hdr_len = @min(60, pkt.buf_len); // IPv4 header max = 15 * 4 = 60
        var x: usize = 5;
        while (x <= 15) : (x += 1) {
            const len = x * 4;
            if (len > max_ip_hdr_len) continue;
            if (pkt.data_off < 8 + len) continue;
            const first_byte_offset = pkt.data_off - 8 - len;
            // Boundary check before reading
            if (first_byte_offset < 0 or first_byte_offset + 10 >= pkt.buf_len) continue;
            if (pkt.buf_addr[first_byte_offset] == (0x40 + x) and pkt.buf_addr[first_byte_offset + 9] == 17) {
                ip_hdr_len = len;
                break;
            }
        }

        const first_byte_offset = pkt.data_off - 8 - ip_hdr_len;
        // Final boundary validation before extracting IP/port
        if (first_byte_offset < 0 or first_byte_offset + 16 > pkt.buf_len) {
            zlcore.protocols.udp.releaseZcBuffer(zc.handle);
            return error.InvalidPacket;
        }
        if (pkt.data_off < 8 or pkt.data_off - 8 + 2 > pkt.buf_len) {
            zlcore.protocols.udp.releaseZcBuffer(zc.handle);
            return error.InvalidPacket;
        }

        const src_ip = std.mem.readInt(u32, pkt.buf_addr[first_byte_offset + 12 .. first_byte_offset + 16][0..4], .big);
        const src_port = std.mem.readInt(u16, pkt.buf_addr[pkt.data_off - 8 .. pkt.data_off - 6][0..2], .big);

        return UdpPacket{
            .data = zc.data,
            .ip = src_ip,
            .port = src_port,
            .handle = zc.handle,
        };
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
