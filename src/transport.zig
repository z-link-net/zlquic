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
pub const RemoteAddr = transport_provider.RemoteAddr;
pub const AddrFamily = transport_provider.AddrFamily;

/// Linux sockaddr_storage 等价物：128 字节日志对齐到 usize，容纳 sockaddr_in / sockaddr_in6。
/// Zig 0.16 std 未直接暴露 sockaddr_storage，此处手写以保持 recvfrom 输出缓冲可寻址。
const SockRaw = extern struct {
    storage: [128]u8 align(@alignOf(usize)) = [_]u8{0} ** 128,

    pub inline fn family(self: *const SockRaw) u16 {
        return @as(*align(1) const u16, @ptrCast(&self.storage)).*;
    }
};
const AF_INET_LOCAL: u16 = 2; // Linux AF_INET
const AF_INET6_LOCAL: u16 = 10; // Linux AF_INET6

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

    /// GSO 批量发送消息
    pub const BatchMsg = struct {
        data: []const u8,
        dst: transport_provider.RemoteAddr,
    };

    pub fn initWithProvider(p: TransportProvider, port: u16) !UdpTransport {
        const handle = try p.open(port);
        return .{
            .provider = p,
            .udp_handle = handle,
            .local_port = port,
        };
    }

    pub fn init(port: u16) !UdpTransport {
        // 双栈监听：AF_INET6 + IPV6_V6ONLY=0 → 单 socket 同时接收 IPv4/IPv6 UDP。
        // 若内核未启用 IPv6（返回 EAFNOSUPPORT），回退到原有 AF_INET 单栈路径。
        const proto = std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC;
        var fd: i32 = undefined;
        var use_v6 = true;
        {
            const rc6 = std.os.linux.socket(std.posix.AF.INET6, proto, 0);
            const err6 = std.os.linux.errno(rc6);
            if (err6 == .SUCCESS) {
                fd = @intCast(rc6);
            } else {
                // 内核不支持 IPv6 socket，回退到 IPv4 单栈
                const rc4 = std.os.linux.socket(std.posix.AF.INET, proto, 0);
                const err4 = std.os.linux.errno(rc4);
                if (err4 != .SUCCESS) return error.SystemResources;
                fd = @intCast(rc4);
                use_v6 = false;
            }
        }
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

        if (use_v6) {
            // IPV6_V6ONLY=0 → 双栈：v4 报文以 v4-mapped 形式在 sockaddr_in6 中呈现。
            const zero: c_int = 0;
            _ = std.os.linux.setsockopt(
                fd,
                std.os.linux.SOL.IPV6,
                0x21, // IPV6_V6ONLY (linux/in6.h)
                std.mem.asBytes(&zero),
                @sizeOf(c_int),
            );
            var sa6 = std.posix.sockaddr.in6{
                .family = std.posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, port),
                .flowinfo = 0,
                .addr = [_]u8{0} ** 16, // in6addr_any
                .scope_id = 0,
            };
            const bind_rc = std.os.linux.bind(fd, @ptrCast(&sa6), @sizeOf(std.posix.sockaddr.in6));
            const bind_err = std.os.linux.errno(bind_rc);
            if (bind_err != .SUCCESS) {
                // 双栈 bind 失败时不轻易回退（可能端口已占用），直接返回错误，让运维感知
                return error.AddressInUse;
            }
        } else {
            var sa = std.posix.sockaddr.in{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, port),
                .addr = 0,
                .zero = [_]u8{0} ** 8,
            };
            const bind_rc = std.os.linux.bind(fd, @ptrCast(&sa), @sizeOf(std.posix.sockaddr.in));
            const bind_err = std.os.linux.errno(bind_rc);
            if (bind_err != .SUCCESS) return error.AddressInUse;
        }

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

    /// 兼容 API：v4-only 发送；IPv6 provider 场景下依然会转成 RemoteAddr 分发。
    pub fn sendTo(self: *UdpTransport, dst_ip: u32, dst_port: u16, data: []const u8) !usize {
        return self.sendToAddr(.{ .ip = dst_ip, .port = dst_port, .family = .ipv4 }, data);
    }

    /// 主 API：按 RemoteAddr.family 分派 sockaddr_in / sockaddr_in6。
    /// - provider 若实现 vtable.sendToAddr → 转发；
    /// - 否则内建 POSIX 路径直接构造对应 sockaddr 发送。
    pub fn sendToAddr(self: *UdpTransport, dst: RemoteAddr, data: []const u8) !usize {
        if (self.provider) |p| {
            return p.sendToAddr(self.udp_handle, dst, data);
        }
        const fd: i32 = @intCast(self.udp_handle);
        switch (dst.family) {
            .ipv4 => {
                var sa = std.posix.sockaddr.in{
                    .family = std.posix.AF.INET,
                    .port = std.mem.nativeToBig(u16, dst.port),
                    .addr = std.mem.nativeToBig(u32, dst.ip),
                    .zero = [_]u8{0} ** 8,
                };
                const rc = std.os.linux.sendto(
                    fd,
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
            },
            .ipv6 => {
                var sa6 = std.posix.sockaddr.in6{
                    .family = std.posix.AF.INET6,
                    .port = std.mem.nativeToBig(u16, dst.port),
                    .flowinfo = 0,
                    .addr = dst.ip6,
                    .scope_id = 0,
                };
                const rc = std.os.linux.sendto(
                    fd,
                    data.ptr,
                    data.len,
                    std.os.linux.MSG.NOSIGNAL,
                    @ptrCast(&sa6),
                    @sizeOf(std.posix.sockaddr.in6),
                );
                const err = std.os.linux.errno(rc);
                if (err != .SUCCESS) return switch (err) {
                    .AGAIN => error.WouldBlock,
                    else => error.SystemResources,
                };
                return rc;
            },
        }
    }

    /// 立即刷出当前传输层的待发数据与底层事件通知
    pub fn flushTx(self: *UdpTransport) void {
        if (self.provider) |p| {
            p.flushTx(self.udp_handle);
        }
    }

    /// Linux mmsghdr 结构体（sendmmsg / recvmmsg 系统调用参数）
    const Mmsghdr = extern struct {
        msg_hdr: std.os.linux.msghdr,
        msg_len: u32,
    };

    /// Linux sendmmsg 系统调用号 (x86_64)
    extern "c" fn syscall3(n: usize, a1: usize, a2: usize, a3: usize) usize;

    /// UDP GSO 批量发送 — 使用 Linux sendmmsg 系统调用 (syscall 307)
    /// 将多个 UDP 数据报合并到一次系统调用中发送，显著降低 syscall 开销
    /// 返回成功发送的数据报数量
    pub fn sendmmsgBatch(self: *UdpTransport, msgs: []const BatchMsg) usize {
        if (self.provider) |p| {
            // provider 路径：逐个发送（provider 可能不支持 GSO）
            var sent: usize = 0;
            for (msgs) |m| {
                _ = p.sendTo(self.udp_handle, m.data, m.dst) catch break;
                sent += 1;
            }
            return sent;
        }

        // 原生路径：使用 sendmmsg 系统调用批量发送
        const fd: i32 = @intCast(self.udp_handle);
        const batch_size = @min(msgs.len, 64); // 内核上限 UIO_MAXIOV=1024，实际 64 足够

        // 在栈上构建 mmsghdr 数组 + iov 数组 + sockaddr 数组
        var mmsgs: [64]Mmsghdr = undefined;
        var iovecs: [64]std.os.linux.iovec_const = undefined;
        var sa_storage: [64]SockRaw = undefined;

        var valid: usize = 0;
        for (msgs[0..batch_size]) |m| {
            const sa = &sa_storage[valid];
            @memset(&sa.storage, 0);
            switch (m.dst.family) {
                .ipv4 => {
                    const s4: *std.posix.sockaddr.in = @ptrCast(sa);
                    s4.family = std.posix.AF.INET;
                    s4.port = std.mem.nativeToBig(u16, m.dst.port);
                    s4.addr = std.mem.nativeToBig(u32, m.dst.ip);
                    iovecs[valid] = .{ .base = @constCast(m.data.ptr), .len = m.data.len };
                    mmsgs[valid] = .{
                        .msg_hdr = .{
                            .name = @ptrCast(sa),
                            .namelen = @sizeOf(std.posix.sockaddr.in),
                            .iov = @ptrCast(&iovecs[valid]),
                            .iovlen = 1,
                            .control = null,
                            .controllen = 0,
                            .flags = 0,
                        },
                        .msg_len = 0,
                    };
                },
                .ipv6 => {
                    const s6: *std.posix.sockaddr.in6 = @ptrCast(sa);
                    s6.family = std.posix.AF.INET6;
                    s6.port = std.mem.nativeToBig(u16, m.dst.port);
                    s6.flowinfo = 0;
                    s6.addr = m.dst.ip6;
                    s6.scope_id = 0;
                    iovecs[valid] = .{ .base = @constCast(m.data.ptr), .len = m.data.len };
                    mmsgs[valid] = .{
                        .msg_hdr = .{
                            .name = @ptrCast(sa),
                            .namelen = @sizeOf(std.posix.sockaddr.in6),
                            .iov = @ptrCast(&iovecs[valid]),
                            .iovlen = 1,
                            .control = null,
                            .controllen = 0,
                            .flags = 0,
                        },
                        .msg_len = 0,
                    };
                },
            }
            valid += 1;
        }
        if (valid == 0) return 0;

        // sendmmsg syscall (307 on x86_64)
        const rc = std.os.linux.syscall3(307, @intCast(fd), @intFromPtr(&mmsgs), valid);
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) {
            // 回退到逐个 sendto
            var sent: usize = 0;
            for (msgs[0..batch_size]) |m| {
                // P1-3: 修复参数顺序 — sendToAddr(dst, data)
                _ = self.sendToAddr(m.dst, m.data) catch break;
                sent += 1;
            }
            return sent;
        }
        return @intCast(rc);
    }

    /// 批量接收 UDP 数据报 — 使用 Linux recvmmsg 系统调用 (syscall 299)
    /// 返回成功接收的数据报数量，填充 out_dgrams
    pub fn recvmmsgBatch(self: *UdpTransport, out_bufs: [][]u8, out_dgrams: []UdpDatagramView) usize {
        const batch_size = @min(@min(out_bufs.len, out_dgrams.len), 64);
        if (batch_size == 0) return 0;

        if (self.provider) |p| {
            // provider 路径：逐个接收
            var received: usize = 0;
            for (out_bufs[0..batch_size]) |buf| {
                // P1-4: 填充 out_dgrams，否则调用方拿到空视图
                out_dgrams[received] = p.recv(self.udp_handle, buf) catch break;
                received += 1;
            }
            return received;
        }

        // 原生路径：使用 recvmmsg 系统调用批量接收
        const fd: i32 = @intCast(self.udp_handle);
        var mmsgs: [64]Mmsghdr = undefined;
        var iovecs: [64]std.os.linux.iovec = undefined;
        var sa_storage: [64]SockRaw = undefined;
        var addr_lens: [64]std.posix.socklen_t = undefined;

        for (out_bufs[0..batch_size], 0..) |buf, i| {
            addr_lens[i] = @sizeOf(SockRaw);
            @memset(&sa_storage[i].storage, 0);
            iovecs[i] = .{ .base = buf.ptr, .len = buf.len };
            mmsgs[i] = .{
                .msg_hdr = .{
                    .name = @ptrCast(&sa_storage[i]),
                    .namelen = addr_lens[i],
                    .iov = @ptrCast(&iovecs[i]),
                    .iovlen = 1,
                    .control = null,
                    .controllen = 0,
                    .flags = 0,
                },
                .msg_len = 0,
            };
        }

        // recvmmsg syscall (299 on x86_64), flags=0 (non-blocking handled by socket O_NONBLOCK)
        const rc = std.os.linux.syscall3(299, @intCast(fd), @intFromPtr(&mmsgs), 0);
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) return 0;

        const received: usize = @intCast(rc);
        for (0..received) |i| {
            const data_len: usize = mmsgs[i].msg_len;
            const ss = &sa_storage[i];
            const fam = ss.family();
            if (fam == AF_INET_LOCAL) {
                const sa: *const std.posix.sockaddr.in = @ptrCast(ss);
                out_dgrams[i] = .{
                    .data = out_bufs[i][0..data_len],
                    .remote_ip = sa.addr,
                    .remote_port = std.mem.bigToNative(u16, sa.port),
                    .local_port = self.local_port,
                    .remote_family = .ipv4,
                };
            } else if (fam == AF_INET6_LOCAL) {
                const sa6: *const std.posix.sockaddr.in6 = @ptrCast(ss);
                const bytes = sa6.addr;
                out_dgrams[i] = .{
                    .data = out_bufs[i][0..data_len],
                    .remote_ip = 0,
                    .remote_port = std.mem.bigToNative(u16, sa6.port),
                    .local_port = self.local_port,
                    .remote_family = .ipv6,
                    .remote_ip6 = bytes,
                };
            }
        }
        return received;
    }

    /// 尝试设置 UDP GSO 批量发送缓冲区大小（Linux UDP_SEGMENT）
    /// 通过 setsockopt(SOL_UDP, UDP_SEGMENT) 设置默认 segment 大小
    pub fn enableGso(self: *UdpTransport, max_segment_size: u32) !void {
        if (self.provider != null) return; // provider 自行管理
        const fd: i32 = @intCast(self.udp_handle);
        // Linux SOL_UDP = 0x11, UDP_SEGMENT = 103
        const SOL_UDP: u32 = 0x11;
        const UDP_SEGMENT: u32 = 103;
        const seg_size: u32 = max_segment_size;
        const rc = std.os.linux.setsockopt(fd, SOL_UDP, UDP_SEGMENT, &seg_size, @sizeOf(u32));
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) return error.SystemResources;
    }

    /// 设置 SO_INCOMING_CPU 绑定连接到特定 CPU（P3-16 Worker 亲和性）
    pub fn setIncomingCpu(self: *UdpTransport, cpu_id: u32) !void {
        if (self.provider != null) return;
        const fd: i32 = @intCast(self.udp_handle);
        // Linux SO_INCOMING_CPU = 49
        const SO_INCOMING_CPU: u32 = 49;
        const rc = std.os.linux.setsockopt(fd, std.os.linux.SOL.SOCKET, SO_INCOMING_CPU, &cpu_id, @sizeOf(u32));
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) return error.SystemResources;
    }

    pub fn recv(self: *UdpTransport, out: []u8) !UdpDatagramView {
        if (self.provider) |p| {
            return p.recv(self.udp_handle, out);
        }
        // 用 SockRaw (128B, sockaddr_storage 等价) 承接，按 sa_family 分派 v4/v6；
        // 双栈 socket 上 v4 报文呈现为 v4-mapped。
        var ss: SockRaw = .{};
        var addr_len: std.posix.socklen_t = @sizeOf(SockRaw);
        const rc = std.os.linux.recvfrom(
            @intCast(self.udp_handle),
            out.ptr,
            out.len,
            0,
            @ptrCast(&ss),
            &addr_len,
        );
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) return switch (err) {
            .AGAIN => error.WouldBlock,
            else => error.SystemResources,
        };
        const fam = ss.family();
        if (fam == AF_INET_LOCAL) {
            const sa: *const std.posix.sockaddr.in = @ptrCast(&ss);
            return .{
                .data = out[0..rc],
                .remote_ip = sa.addr,
                .remote_port = std.mem.bigToNative(u16, sa.port),
                .local_port = self.local_port,
                .remote_family = .ipv4,
            };
        }
        if (fam == AF_INET6_LOCAL) {
            const sa6: *const std.posix.sockaddr.in6 = @ptrCast(&ss);
            const bytes = sa6.addr; // [16]u8 直接（Zig 0.16 sockaddr.in6.addr）
            // v4-mapped (::ffff:a.b.c.d) → 抽出 v4 填 remote_ip，保持上游 v4-only 逻辑无感
            const is_v4_mapped =
                bytes[0] == 0 and bytes[1] == 0 and bytes[2] == 0 and bytes[3] == 0 and
                bytes[4] == 0 and bytes[5] == 0 and bytes[6] == 0 and bytes[7] == 0 and
                bytes[8] == 0 and bytes[9] == 0 and bytes[10] == 0xff and bytes[11] == 0xff;
            if (is_v4_mapped) {
                // 网络字节序 4 字节 → host-order u32（沿用既有 remote_ip 约定）
                const n: u32 = (@as(u32, bytes[12]) << 24) | (@as(u32, bytes[13]) << 16) |
                    (@as(u32, bytes[14]) << 8) | @as(u32, bytes[15]);
                return .{
                    .data = out[0..rc],
                    .remote_ip = std.mem.bigToNative(u32, n),
                    .remote_port = std.mem.bigToNative(u16, sa6.port),
                    .local_port = self.local_port,
                    .remote_family = .ipv4,
                };
            }
            return .{
                .data = out[0..rc],
                .remote_ip = 0,
                .remote_port = std.mem.bigToNative(u16, sa6.port),
                .local_port = self.local_port,
                .remote_family = .ipv6,
                .remote_ip6 = bytes,
            };
        }
        return error.AddressFamilyNotSupported;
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
