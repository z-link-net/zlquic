// transport.zig
// QUIC 传输层
//
// 使用 TransportProvider 接口访问底层 UDP 能力，并提供默认内置 POSIX 兼容实现。
// zlquic 不直接依赖 zlcore，传输能力可由 zlcore 通过 TransportProvider 注入。

const std = @import("std");
const transport_provider = @import("transport_provider.zig");

pub const UdpDatagramView = transport_provider.UdpDatagram;
pub const TransportProvider = transport_provider.TransportProvider;
pub const UdpHandle = transport_provider.UdpHandle;

pub const UdpTransport = struct {
    provider: ?TransportProvider = null,
    udp_handle: UdpHandle = 0,
    local_port: u16 = 0,
    // L-6: recv_buf 改为堆分配指针，避免 64KB 栈溢出风险
    // UdpTransport 结构体若在栈上创建，64KB 的 recv_buf 会导致栈溢出
    // 改为指针按需分配，deinit 时释放
    recv_buf: ?[]u8 = null,
    allocator: std.mem.Allocator = std.heap.page_allocator,

    const RECV_BUF_SIZE = 65536;

    pub fn initWithProvider(p: TransportProvider, port: u16) !UdpTransport {
        const handle = try p.open(port);
        return .{
            .provider = p,
            .udp_handle = handle,
            .local_port = port,
        };
    }

    pub fn init(port: u16) !UdpTransport {
        const rc = std.os.linux.socket(
            std.posix.AF.INET,
            std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC,
            0,
        );
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) return error.SystemResources;
        const fd: i32 = @intCast(rc);
        errdefer _ = std.os.linux.close(fd);

        // Multi-worker HTTP/3: every worker calls init() on the same UDP port.
        // SO_REUSEPORT must be set on ALL sockets before any bind, otherwise
        // the second worker fails with EADDRINUSE (12.5 startup blocker).
        const one: c_int = 1;
        _ = std.os.linux.setsockopt(
            fd,
            std.os.linux.SOL.SOCKET,
            std.os.linux.SO.REUSEPORT,
            std.mem.asBytes(&one),
            @sizeOf(c_int),
        );

        var sa = std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = std.mem.nativeToBig(u16, port),
            .addr = 0,
            .zero = [_]u8{0} ** 8,
        };
        const bind_rc = std.os.linux.bind(fd, @ptrCast(&sa), @sizeOf(std.posix.sockaddr.in));
        const bind_err = std.os.linux.errno(bind_rc);
        if (bind_err != .SUCCESS) return error.AddressInUse;

        return .{
            .provider = null,
            .udp_handle = @as(u64, @intCast(fd)),
            .local_port = port,
        };
    }

    pub fn deinit(self: *UdpTransport) void {
        if (self.provider) |p| {
            p.close(self.udp_handle);
        } else if (self.udp_handle > 0) {
            _ = std.os.linux.close(@intCast(self.udp_handle));
            self.udp_handle = 0;
        }
        // L-6: 释放堆分配的 recv_buf
        if (self.recv_buf) |buf| {
            self.allocator.free(buf);
            self.recv_buf = null;
        }
    }

    /// L-6: 按需分配 recv_buf（惰性分配，首次使用时创建）
    fn ensureRecvBuf(self: *UdpTransport) ![]u8 {
        if (self.recv_buf) |buf| return buf;
        const buf = try self.allocator.alloc(u8, RECV_BUF_SIZE);
        self.recv_buf = buf;
        return buf;
    }

    pub fn sendTo(self: *UdpTransport, dst_ip: u32, dst_port: u16, data: []const u8) !usize {
        if (self.provider) |p| {
            return p.sendTo(self.udp_handle, dst_ip, dst_port, data);
        }
        var sa = std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = std.mem.nativeToBig(u16, dst_port),
            .addr = dst_ip,
            .zero = [_]u8{0} ** 8,
        };
        const rc = std.os.linux.sendto(
            @intCast(self.udp_handle),
            data.ptr,
            data.len,
            std.os.linux.MSG.NOSIGNAL,
            @ptrCast(&sa),
            @sizeOf(std.posix.sockaddr.in),
        );
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) return switch (err) {
            .AGAIN => error.WouldBlock,
            else => error.SystemResources,
        };
        return rc;
    }

    pub fn recv(self: *UdpTransport, out: []u8) !UdpDatagramView {
        if (self.provider) |p| {
            return p.recv(self.udp_handle, out);
        }
        var src_addr: std.posix.sockaddr.in = undefined;
        var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
        const rc = std.os.linux.recvfrom(
            @intCast(self.udp_handle),
            out.ptr,
            out.len,
            0,
            @ptrCast(&src_addr),
            &addr_len,
        );
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) return switch (err) {
            .AGAIN => error.WouldBlock,
            else => error.SystemResources,
        };
        return .{
            .data = out[0..rc],
            .remote_ip = src_addr.addr,
            .remote_port = std.mem.bigToNative(u16, src_addr.port),
            .local_port = self.local_port,
        };
    }

    pub fn recvDatagram(self: *UdpTransport) !UdpDatagramView {
        const buf = try self.ensureRecvBuf();
        if (self.provider) |p| {
            if (p.vtable.recvDatagram) |rd| {
                return rd(p.ptr, self.udp_handle);
            }
            return p.recv(self.udp_handle, buf);
        }
        return self.recv(buf);
    }

    pub inline fn recvFrom(self: *UdpTransport, out: []u8) !UdpDatagramView {
        return self.recv(out);
    }

    pub inline fn releasePacket(self: *UdpTransport, dgram: *UdpDatagramView) void {
        if (self.provider) |p| {
            p.release(dgram);
        } else {
            dgram.release();
        }
    }
};
