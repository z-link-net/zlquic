//! QUIC 传输层与内置 POSIX UDP 实现。
// QUIC 传输层
//
// 使用 TransportProvider 接口访问底层 UDP 能力，并提供默认内置 POSIX 兼容实现。
// zlquic 不直接依赖 zlcore，传输能力可由 zlcore 通过 TransportProvider 注入。

const std = @import("std");
const transport_provider = @import("transport_provider.zig");
const swallowed = @import("swallowed.zig");

pub const UdpDatagramView = transport_provider.UdpDatagram;
pub const TransportProvider = transport_provider.TransportProvider;
pub const UdpHandle = transport_provider.UdpHandle;
pub const RemoteAddr = transport_provider.RemoteAddr;
pub const AddrFamily = transport_provider.AddrFamily;
pub const TransmitDatagram = transport_provider.TransmitDatagram;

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
const IPPROTO_UDP_OPT: i32 = 17;
const UDP_GRO_OPT: i32 = 104;
const UDP_SEGMENT_OPT: i32 = 103;

const GsoState = struct {
    var disabled: bool = false;
};

/// sendto/recvfrom 的 errno → 语义错误。
///
/// 此前除 EAGAIN 外全部塌缩成 error.SystemResources，调用方与日志都分不清三种情况：
///   - 稍后重试即可（EAGAIN/EINTR/ENOBUFS：socket 缓冲满或被信号打断）；
///   - 这条报文本身发不出去（EMSGSIZE 超过路径 MTU）；
///   - 路径不通（EHOSTUNREACH/ENETUNREACH/ENETDOWN/ECONNREFUSED/EPERM）。
/// 三者的正确处置完全不同（续发 / 丢弃 / 关闭连接），先分开才谈得上处理。
pub const SendError = error{
    WouldBlock,
    MessageOversize,
    NetworkUnreachable,
    ConnectionRefused,
    PermissionDenied,
    SystemResources,
};

fn posixSendErrnoToError(err: std.os.linux.E) SendError!void {
    return switch (err) {
        .AGAIN, .INTR, .NOBUFS => error.WouldBlock,
        .MSGSIZE => error.MessageOversize,
        .HOSTUNREACH, .NETUNREACH, .NETDOWN => error.NetworkUnreachable,
        .CONNREFUSED => error.ConnectionRefused,
        .PERM, .ACCES => error.PermissionDenied,
        else => error.SystemResources,
    };
}

pub const UdpTransport = struct {
    provider: ?TransportProvider = null,
    udp_handle: UdpHandle = 0,
    local_port: u16 = 0,
    allocator: std.mem.Allocator = std.heap.page_allocator,

    // 性能-2: 批量收包缓冲池（惰性分配，池内每个视图独占一条缓冲，彼此不共享内存）。
    /// 视图 data 的生命周期到下一次 recvBatch 为止（互不覆盖，池内每条缓冲独占一个视图）。
    recv_pool: [RECV_BATCH][]u8 = undefined,
    recv_pool_ready: bool = false,

    const RECV_BUF_SIZE = 65536;
    /// 单次批量收包上界：把"每报文一次 recvfrom"摊薄成 1/N。
    const RECV_BATCH = 64;

    /// GSO 批量发送消息
    pub const BatchMsg = transport_provider.BatchMsg;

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

        // 多 worker HTTP/3：每个 worker 都在同一 UDP 端口调用 init()。
        // 必须在任何 bind 之前对全部 socket 设置 SO_REUSEPORT，否则
        // 第二个 worker 会因 EADDRINUSE 失败（12.5 启动阻塞）。
        const one: c_int = 1;
        _ = std.os.linux.setsockopt(
            fd,
            std.os.linux.SOL.SOCKET,
            std.os.linux.SO.REUSEPORT,
            std.mem.asBytes(&one),
            @sizeOf(c_int),
        );
        // 内核 UDP GRO：接收合并的同一 flow 数据报由 worker ingestViews 按
        // gso_size 拆分，减少 epoll 唤醒与 recvmmsg 次数；不支持时内核忽略。
        _ = std.os.linux.setsockopt(
            fd,
            IPPROTO_UDP_OPT,
            UDP_GRO_OPT,
            std.mem.asBytes(&one),
            @sizeOf(c_int),
        );

        if (use_v6) {
            // IPV6_V6ONLY=0 → 双栈：v4 报文以 v4-mapped 形式在 sockaddr_in6 中呈现。
            const zero: c_int = 0;
            _ = std.os.linux.setsockopt(
                fd,
                std.os.linux.SOL.IPV6,
                0x21, // IPV6_V6ONLY（linux/in6.h）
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
        // 性能-2: 批量收包缓冲池
        if (self.recv_pool_ready) {
            for (self.recv_pool[0..RECV_BATCH]) |buf| self.allocator.free(buf);
            self.recv_pool_ready = false;
        }
    }

    /// 惰性分配批量收包缓冲池。任一条缓冲分配失败即整体回退（不留半初始化的池），
    /// 调用方把"拿不到池"当作"这轮只能单包收"处理。
    fn ensureRecvPool(self: *UdpTransport) bool {
        if (self.recv_pool_ready) return true;
        var filled: usize = 0;
        errdefer for (0..filled) |i| self.allocator.free(self.recv_pool[i]);
        while (filled < RECV_BATCH) : (filled += 1) {
            self.recv_pool[filled] = self.allocator.alloc(u8, RECV_BUF_SIZE) catch return false;
        }
        self.recv_pool_ready = true;
        return true;
    }

    /// 由内核回填的 sockaddr（SockRaw）构造 UdpDatagram 的地址部分。
    /// 双栈 socket 上 v4 报文以 v4-mapped (::ffff:a.b.c.d) 呈现，统一还原为 .ipv4；
    /// 地址按 UdpDatagram 约定给主机字节序（旧 v4 分支直接给了网络序，跨层不一致）。
    fn fillPeer(ss: *const SockRaw, local_port: u16, data: []const u8, gso_size: u16) ?UdpDatagramView {
        switch (ss.family()) {
            AF_INET_LOCAL => {
                const sa: *const std.posix.sockaddr.in = @ptrCast(ss);
                return .{
                    .data = data,
                    .remote_ip = std.mem.bigToNative(u32, sa.addr),
                    .remote_port = std.mem.bigToNative(u16, sa.port),
                    .local_port = local_port,
                    .gso_size = gso_size,
                    .remote_family = .ipv4,
                };
            },
            AF_INET6_LOCAL => {
                const sa6: *const std.posix.sockaddr.in6 = @ptrCast(ss);
                const bytes = sa6.addr;
                const port = std.mem.bigToNative(u16, sa6.port);
                const is_v4_mapped =
                    bytes[0] == 0 and bytes[1] == 0 and bytes[2] == 0 and bytes[3] == 0 and
                    bytes[4] == 0 and bytes[5] == 0 and bytes[6] == 0 and bytes[7] == 0 and
                    bytes[8] == 0 and bytes[9] == 0 and bytes[10] == 0xff and bytes[11] == 0xff;
                if (is_v4_mapped) {
                    const n: u32 = (@as(u32, bytes[12]) << 24) | (@as(u32, bytes[13]) << 16) |
                        (@as(u32, bytes[14]) << 8) | @as(u32, bytes[15]);
                    return .{
                        .data = data,
                        .remote_ip = n,
                        .remote_port = port,
                        .local_port = local_port,
                        .gso_size = gso_size,
                        .remote_family = .ipv4,
                    };
                }
                return .{
                    .data = data,
                    .remote_ip = 0,
                    .remote_port = port,
                    .local_port = local_port,
                    .gso_size = gso_size,
                    .remote_family = .ipv6,
                    .remote_ip6 = bytes,
                };
            },
            else => return null,
        }
    }

    fn fillSockaddr(dst: RemoteAddr, out: *SockRaw) ?std.posix.socklen_t {
        switch (dst.family) {
            .ipv4 => {
                const s4: *std.posix.sockaddr.in = @ptrCast(out);
                s4.* = .{
                    .family = std.posix.AF.INET,
                    .port = std.mem.nativeToBig(u16, dst.port),
                    .addr = std.mem.nativeToBig(u32, dst.ip),
                    .zero = [_]u8{0} ** 8,
                };
                return @sizeOf(std.posix.sockaddr.in);
            },
            .ipv6 => {
                const s6: *std.posix.sockaddr.in6 = @ptrCast(out);
                s6.* = .{
                    .family = std.posix.AF.INET6,
                    .port = std.mem.nativeToBig(u16, dst.port),
                    .flowinfo = 0,
                    .addr = dst.ip6,
                    .scope_id = 0,
                };
                return @sizeOf(std.posix.sockaddr.in6);
            },
        }
    }

    /// UDP GSO：把连续「同目标、等长」的 QUIC 数据报合并为一次
    /// UDP_SEGMENT sendmmsg，由内核分段并计算 UDP 校验和。
    fn trySendTransmitGso(fd: i32, dgrams: []const TransmitDatagram) ?usize {
        if (GsoState.disabled or dgrams.len < 2) return null;
        const seg_len = dgrams[0].len;
        if (seg_len == 0 or seg_len > 65535 or seg_len > dgrams[0].data.len) return null;
        const dst0 = dgrams[0].dst_addr;
        var n: usize = 1;
        while (n < dgrams.len and n < 64) : (n += 1) {
            const d = dgrams[n];
            if (d.len != seg_len or d.len > d.data.len or !dst0.eql(d.dst_addr)) break;
        }
        const max_segs = @as(usize, 65535) / seg_len;
        if (max_segs < 2) return null;
        if (n > max_segs) n = max_segs;

        var sa: SockRaw = .{};
        const namelen = fillSockaddr(dst0, &sa) orelse return null;
        var iovs: [64]std.posix.iovec = undefined;
        for (dgrams[0..n], 0..) |d, i| {
            iovs[i] = .{ .base = @constCast(d.data.ptr), .len = d.len };
        }
        const GsoCmsg = extern struct {
            hdr: std.os.linux.cmsghdr,
            seg: u16,
            pad: [6]u8 = [_]u8{0} ** 6,
        };
        var cmsg: GsoCmsg = .{
            .hdr = .{
                .len = @sizeOf(std.os.linux.cmsghdr) + @sizeOf(u16),
                .level = IPPROTO_UDP_OPT,
                .type = UDP_SEGMENT_OPT,
            },
            .seg = @intCast(seg_len),
        };
        var msg: Mmsghdr = .{
            .hdr = .{
                .name = @ptrCast(&sa),
                .namelen = namelen,
                .iov = @ptrCast(&iovs),
                .iovlen = n,
                .control = @ptrCast(&cmsg),
                .controllen = @sizeOf(GsoCmsg),
                .flags = 0,
            },
            .len = 0,
        };
        const rc = std.os.linux.sendmmsg(fd, @ptrCast(&msg), 1, std.os.linux.MSG.DONTWAIT | std.os.linux.MSG.NOSIGNAL);
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS) {
            if (err == .INVAL or err == .OPNOTSUPP or err == .NOPROTOOPT or err == .AFNOSUPPORT) GsoState.disabled = true;
            return null;
        }
        if (msg.len == 0) return null;
        const sent = @as(usize, msg.len) / seg_len;
        return if (sent == 0) null else @min(sent, n);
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
                if (err != .SUCCESS) try posixSendErrnoToError(err);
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
                if (err != .SUCCESS) try posixSendErrnoToError(err);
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

    /// Linux mmsghdr（sendmmsg / recvmmsg 参数）。直接用 std 定义：
    /// 自造结构体 + 手写 syscall 正是旧实现把 recvmmsg 的 vlen 传成 0 的根源。
    const Mmsghdr = std.os.linux.mmsghdr;

    /// 直接接收 TransmitDatagram 批量发送 — 零中转转换，直通底层 Provider 或 sendmmsg
    pub fn sendTransmitBatch(self: *UdpTransport, dgrams: []const TransmitDatagram) usize {
        if (self.provider) |p| {
            if (p.sendTransmitBatch(self.udp_handle, dgrams)) |sent| {
                return sent;
            }
            var sent: usize = 0;
            for (dgrams) |dgram| {
                if (dgram.len > dgram.data.len) break;
                const n = p.sendToAddr(self.udp_handle, dgram.dst_addr, dgram.data[0..dgram.len]) catch break;
                if (n != dgram.len) break;
                sent += 1;
            }
            return sent;
        }

        // 原生路径：先尝试 UDP GSO（同目标等长批），否则回退 sendmmsg。
        const fd: i32 = @intCast(self.udp_handle);
        var gso_sent: usize = 0;
        if (trySendTransmitGso(fd, dgrams)) |n| {
            gso_sent = n;
        }
        if (gso_sent >= dgrams.len or gso_sent >= 64) return gso_sent;
        const remaining = dgrams[gso_sent..];
        const batch_size = @min(remaining.len, 64);

        var mmsgs: [64]Mmsghdr = undefined;
        var iovecs: [64]std.posix.iovec_const = undefined;
        var sa_storage: [64]SockRaw = undefined;

        var valid: usize = 0;
        for (remaining[0..batch_size]) |d| {
            const sa = &sa_storage[valid];
            switch (d.dst_addr.family) {
                .ipv4 => {
                    const s4: *std.posix.sockaddr.in = @ptrCast(sa);
                    s4.* = .{
                        .family = std.posix.AF.INET,
                        .port = std.mem.nativeToBig(u16, d.dst_addr.port),
                        .addr = std.mem.nativeToBig(u32, d.dst_addr.ip),
                        .zero = [_]u8{0} ** 8,
                    };
                    iovecs[valid] = .{ .base = @constCast(d.data.ptr), .len = d.len };
                    mmsgs[valid] = .{
                        .hdr = .{
                            .name = @ptrCast(sa),
                            .namelen = @sizeOf(std.posix.sockaddr.in),
                            .iov = @ptrCast(&iovecs[valid]),
                            .iovlen = 1,
                            .control = null,
                            .controllen = 0,
                            .flags = 0,
                        },
                        .len = 0,
                    };
                },
                .ipv6 => {
                    const s6: *std.posix.sockaddr.in6 = @ptrCast(sa);
                    s6.* = .{
                        .family = std.posix.AF.INET6,
                        .port = std.mem.nativeToBig(u16, d.dst_addr.port),
                        .flowinfo = 0,
                        .addr = d.dst_addr.ip6,
                        .scope_id = 0,
                    };
                    iovecs[valid] = .{ .base = @constCast(d.data.ptr), .len = d.len };
                    mmsgs[valid] = .{
                        .hdr = .{
                            .name = @ptrCast(sa),
                            .namelen = @sizeOf(std.posix.sockaddr.in6),
                            .iov = @ptrCast(&iovecs[valid]),
                            .iovlen = 1,
                            .control = null,
                            .controllen = 0,
                            .flags = 0,
                        },
                        .len = 0,
                    };
                },
            }
            valid += 1;
        }

        if (valid == 0) return 0;

        const ret = std.os.linux.sendmmsg(fd, &mmsgs, @intCast(valid), std.os.linux.MSG.DONTWAIT | std.os.linux.MSG.NOSIGNAL);
        const err = std.os.linux.errno(ret);
        if (err != .SUCCESS) return gso_sent;
        return gso_sent + @as(usize, @intCast(ret));
    }

    /// UDP GSO 批量发送 — 使用 Linux sendmmsg 系统调用 (syscall 307)
    /// 将多个 UDP 数据报合并到一次系统调用中发送，显著降低 syscall 开销
    /// 返回成功发送的数据报数量
    pub fn sendmmsgBatch(self: *UdpTransport, msgs: []const BatchMsg) usize {
        if (self.provider) |p| {
            return p.sendBatch(self.udp_handle, msgs);
        }

        // 原生路径：使用 sendmmsg 系统调用批量发送
        const fd: i32 = @intCast(self.udp_handle);
        const batch_size = @min(msgs.len, 64); // 内核上限 UIO_MAXIOV=1024，实际 64 足够

        // 在栈上构建 mmsghdr 数组 + iov 数组 + sockaddr 数组
        var mmsgs: [64]Mmsghdr = undefined;
        var iovecs: [64]std.posix.iovec_const = undefined;
        var sa_storage: [64]SockRaw = undefined;

        var valid: usize = 0;
        for (msgs[0..batch_size]) |m| {
            const sa = &sa_storage[valid];
            switch (m.dst.family) {
                .ipv4 => {
                    const s4: *std.posix.sockaddr.in = @ptrCast(sa);
                    s4.* = .{
                        .family = std.posix.AF.INET,
                        .port = std.mem.nativeToBig(u16, m.dst.port),
                        .addr = std.mem.nativeToBig(u32, m.dst.ip),
                        .zero = [_]u8{0} ** 8,
                    };
                    iovecs[valid] = .{ .base = @constCast(m.data.ptr), .len = m.data.len };
                    mmsgs[valid] = .{
                        .hdr = .{
                            .name = @ptrCast(sa),
                            .namelen = @sizeOf(std.posix.sockaddr.in),
                            .iov = @ptrCast(&iovecs[valid]),
                            .iovlen = 1,
                            .control = null,
                            .controllen = 0,
                            .flags = 0,
                        },
                        .len = 0,
                    };
                },
                .ipv6 => {
                    const s6: *std.posix.sockaddr.in6 = @ptrCast(sa);
                    s6.* = .{
                        .family = std.posix.AF.INET6,
                        .port = std.mem.nativeToBig(u16, m.dst.port),
                        .flowinfo = 0,
                        .addr = m.dst.ip6,
                        .scope_id = 0,
                    };
                    s6.scope_id = 0;
                    iovecs[valid] = .{ .base = @constCast(m.data.ptr), .len = m.data.len };
                    mmsgs[valid] = .{
                        .hdr = .{
                            .name = @ptrCast(sa),
                            .namelen = @sizeOf(std.posix.sockaddr.in6),
                            .iov = @ptrCast(&iovecs[valid]),
                            .iovlen = 1,
                            .control = null,
                            .controllen = 0,
                            .flags = 0,
                        },
                        .len = 0,
                    };
                },
            }
            valid += 1;
        }
        if (valid == 0) return 0;

        // sendmmsg(fd, msgvec, vlen, flags)：旧实现走 syscall3 只给了 3 个参数，
        // flags 落在未初始化的寄存器上，等价于给内核传随机 flags。
        const rc = std.os.linux.sendmmsg(fd, &mmsgs, @intCast(valid), std.os.linux.MSG.NOSIGNAL);
        const err = std.os.linux.errno(rc);
        var sent: usize = if (err == .SUCCESS) @intCast(rc) else 0;
        // 整体失败或部分成功都逐个补发未确认的数据报：批量接口对调用方的契约是
        // "返回值即已投递数量"，静默丢弃剩余报文会在 TX 路径上留下空洞。
        if (sent < valid) {
            for (msgs[sent..batch_size]) |m| {
                _ = self.sendToAddr(m.dst, m.data) catch break;
                sent += 1;
            }
        }
        return sent;
    }

    /// 预分配 TX 缓冲区用于零拷贝发包
    pub fn acquireTxBuffer(self: *UdpTransport) ?[]u8 {
        if (self.provider) |p| {
            return p.acquireTxBuffer(self.udp_handle);
        }
        return null;
    }

    /// 释放未使用的预分配 TX 缓冲区
    pub fn releaseTxBuffer(self: *UdpTransport, buf: []u8) void {
        if (self.provider) |p| {
            p.releaseTxBuffer(self.udp_handle, buf);
        }
    }

    /// 批量接收 UDP 数据报 — 使用 Linux recvmmsg 系统调用 (syscall 299)
    /// 返回成功接收的数据报数量，填充 out_dgrams
    pub fn recvmmsgBatch(self: *UdpTransport, out_bufs: [][]u8, out_dgrams: []UdpDatagramView) !usize {
        const batch_size = @min(@min(out_bufs.len, out_dgrams.len), 64);
        if (batch_size == 0) return 0;

        if (self.provider) |p| {
            // provider 路径：逐个接收
            var received: usize = 0;
            for (out_bufs[0..batch_size]) |buf| {
                // P1-4: 填充 out_dgrams，否则调用方拿到空视图
                out_dgrams[received] = p.recv(self.udp_handle, buf) catch |err| switch (err) {
                    error.WouldBlock => break,
                    else => {
                        // 已有成果先交付，避免整批作废；一个都没收到才上报故障
                        if (received > 0) return received;
                        return err;
                    },
                };
                received += 1;
            }
            return received;
        }

        // 原生路径：使用 recvmmsg 系统调用批量接收
        const fd: i32 = @intCast(self.udp_handle);
        var mmsgs: [64]Mmsghdr = undefined;
        var iovecs: [64]std.posix.iovec = undefined;
        var sa_storage: [64]SockRaw = undefined;
        var addr_lens: [64]std.posix.socklen_t = undefined;
        var control: [64][64]u8 align(8) = undefined;

        for (out_bufs[0..batch_size], 0..) |buf, i| {
            addr_lens[i] = @sizeOf(SockRaw);
            iovecs[i] = .{ .base = buf.ptr, .len = buf.len };
            control[i] = [_]u8{0} ** 64;
            mmsgs[i] = .{
                .hdr = .{
                    .name = @ptrCast(&sa_storage[i]),
                    .namelen = addr_lens[i],
                    .iov = @ptrCast(&iovecs[i]),
                    .iovlen = 1,
                    .control = @ptrCast(&control[i]),
                    .controllen = control[i].len,
                    .flags = 0,
                },
                .len = 0,
            };
        }

        // recvmmsg(fd, msgvec, vlen, flags, timeout)：旧实现走 syscall3 且把 vlen 填成 0，
        // 内核按"收 0 个报文"处理 —— 批量收包恒返回 0。
        const rc = std.os.linux.recvmmsg(fd, &mmsgs, @intCast(batch_size), 0, null);
        const err = std.os.linux.errno(rc);
        // 与单包 recv() 同一约定：EAGAIN/EINTR 归一为 error.WouldBlock（调用方按"本轮收完"
        // 处理），其余 errno 原样上报 —— 硬故障不能和"队列里没数据"共用一个返回值 0。
        if (err != .SUCCESS) try posixSendErrnoToError(err);

        const received: usize = @intCast(rc);
        for (0..received) |i| {
            // 内核回填长度可能超过本缓冲区（截断），夹到可用长度再交付
            const clipped = @min(@as(usize, mmsgs[i].len), out_bufs[i].len);
            var gso_size: u16 = 0;
            if (mmsgs[i].hdr.controllen >= @sizeOf(std.os.linux.cmsghdr) + @sizeOf(u16)) {
                const c: *const std.os.linux.cmsghdr = @ptrCast(@alignCast(&control[i][0]));
                if (c.level == IPPROTO_UDP_OPT and c.type == UDP_GRO_OPT and c.len >= @sizeOf(std.os.linux.cmsghdr) + @sizeOf(u16)) {
                    const seg: *const u16 = @ptrCast(@alignCast(@as([*]const u8, @ptrCast(c)) + @sizeOf(std.os.linux.cmsghdr)));
                    gso_size = seg.*;
                }
            }
            out_dgrams[i] = fillPeer(&sa_storage[i], self.local_port, out_bufs[i][0..clipped], gso_size) orelse
                return i; // 未知地址族：只交付此前已解析的报文
        }
        return received;
    }

    /// 批量收包（性能-2）：一次最多交付 RECV_BATCH 个数据报，返回实际交付数。
    ///
    /// - 原生 socket：一次 recvmmsg，把每报文一次的 syscall 开销摊薄成 1/N；
    /// - 零拷贝 provider（XDP 等）：它的 recvDatagram 一次只取一个报文、且视图带租约，
    ///   这条路径没有 syscall 摊薄空间，批量还会一次性攥住 N 份租约，因此保持单包语义
    ///   （返回 0 或 1），调用方的循环写法不用区分两种后端；
    /// - 非零拷贝 provider：走批量接口，逐个 recv 到池中不同缓冲，视图互不覆盖。
    ///
    /// 返回值语义与 recvDatagram 对齐：error.WouldBlock 表示本轮无可读报文，
    /// 其余错误原样上报（不吞硬故障）；返回 0 只可能是 out 长度为 0。
    pub fn recvBatch(self: *UdpTransport, out: []UdpDatagramView) !usize {
        if (out.len == 0) return 0;
        if (self.provider) |p| {
            if (p.vtable.recvBatch) |rb| {
                const count = try rb(p.ptr, self.udp_handle, out);
                if (count > 0) return count;
                return error.WouldBlock;
            }
            if (p.vtable.recvDatagram) |rd| {
                out[0] = try rd(p.ptr, self.udp_handle);
                return 1;
            }
        }
        if (!self.ensureRecvPool()) return error.SystemResources;
        const cap = @min(out.len, RECV_BATCH);
        return self.recvmmsgBatch(self.recv_pool[0..cap], out[0..cap]);
    }
};

test "transport: transmit batch falls back to provider and stops at first failure" {
    const Mock = struct {
        calls: usize = 0,
        fn open(_: *anyopaque, _: u16) !UdpHandle {
            return 999999;
        }
        fn close(_: *anyopaque, _: UdpHandle) void {}
        fn send(ptr: *anyopaque, handle: UdpHandle, _: u32, _: u16, data: []const u8) !usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            try std.testing.expectEqual(@as(UdpHandle, 999999), handle);
            self.calls += 1;
            if (self.calls == 2) return error.WouldBlock;
            return data.len;
        }
        fn recv(_: *anyopaque, _: UdpHandle, _: []u8) !UdpDatagramView {
            return error.WouldBlock;
        }
        fn release(_: *anyopaque, _: *UdpDatagramView) void {}
        const vtable = TransportProvider.VTable{ .open = open, .close = close, .sendTo = send, .recv = recv, .release = release };
    };
    var mock = Mock{};
    var transport = try UdpTransport.initWithProvider(.{ .ptr = &mock, .vtable = &Mock.vtable }, 0);
    defer transport.deinit();
    var payload = [_]u8{ 1, 2, 3 };
    const addr: RemoteAddr = .{ .ip = 0x7f000001, .port = 443 };
    const packets = [_]TransmitDatagram{
        .{ .data = &payload, .len = 3, .dst_addr = addr },
        .{ .data = &payload, .len = 3, .dst_addr = addr },
        .{ .data = &payload, .len = 3, .dst_addr = addr },
    };
    try std.testing.expectEqual(@as(usize, 1), transport.sendTransmitBatch(&packets));
    try std.testing.expectEqual(@as(usize, 2), mock.calls);
}

test "transport: transmit batch reports short provider commit as a retryable prefix" {
    const Mock = struct {
        calls: usize = 0,
        short_once: bool = true,
        fn open(_: *anyopaque, _: u16) !UdpHandle {
            // 刻意不是 OS 描述符：提供者句柄是不透明的。
            return 999999;
        }
        fn close(_: *anyopaque, _: UdpHandle) void {}
        fn send(ptr: *anyopaque, handle: UdpHandle, _: u32, _: u16, data: []const u8) !usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            try std.testing.expectEqual(@as(UdpHandle, 999999), handle);
            self.calls += 1;
            if (self.short_once and self.calls == 2) {
                self.short_once = false;
                return data.len - 1;
            }
            return data.len;
        }
        fn recv(_: *anyopaque, _: UdpHandle, _: []u8) !UdpDatagramView {
            return error.WouldBlock;
        }
        fn release(_: *anyopaque, _: *UdpDatagramView) void {}
        const vtable = TransportProvider.VTable{ .open = open, .close = close, .sendTo = send, .recv = recv, .release = release };
    };
    var mock = Mock{};
    var transport = try UdpTransport.initWithProvider(.{ .ptr = &mock, .vtable = &Mock.vtable }, 0);
    defer transport.deinit();
    var payload = [_]u8{ 1, 2, 3 };
    const addr: RemoteAddr = .{ .ip = 0x7f000001, .port = 443 };
    const packets = [_]TransmitDatagram{
        .{ .data = &payload, .len = 3, .dst_addr = addr },
        .{ .data = &payload, .len = 3, .dst_addr = addr },
        .{ .data = &payload, .len = 3, .dst_addr = addr },
    };
    // 首个报文已提交；较短的第二个数据报不是已提交项。
    try std.testing.expectEqual(@as(usize, 1), transport.sendTransmitBatch(&packets));
    try std.testing.expectEqual(@as(usize, 2), mock.calls);
    // 调用方从返回的前缀重试，包括该短数据报。
    try std.testing.expectEqual(@as(usize, 2), transport.sendTransmitBatch(packets[1..]));
    try std.testing.expectEqual(@as(usize, 4), mock.calls);
}

test "transport: IPv4-mapped IPv6 peer preserves IPv4 address" {
    var raw: SockRaw = .{};
    const addr: *std.posix.sockaddr.in6 = @ptrCast(&raw);
    addr.* = .{
        .family = std.posix.AF.INET6,
        .port = std.mem.nativeToBig(u16, 12345),
        .flowinfo = 0,
        .addr = [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff, 127, 0, 0, 1 },
        .scope_id = 0,
    };
    const peer = UdpTransport.fillPeer(&raw, 443, "x", 0).?.toRemoteAddr();
    try std.testing.expectEqual(AddrFamily.ipv4, peer.family);
    try std.testing.expectEqual(@as(u32, 0x7f000001), peer.ip);
    try std.testing.expectEqual(@as(u16, 12345), peer.port);
}

// ============================================================================
// 单元测试：原生 syscall 批量收发路径
// 回归覆盖：旧实现手写 syscall3 导致 recvmmsg 的 vlen 被传成 0（批量收包恒 0）、
// sendmmsg 少传 flags（第 4 参落在随机寄存器）。
// ============================================================================

test "transport: errno 细分：可重试 / 报文不可发 / 路径不通 不再混为一谈" {
    // 稍后重试类
    try std.testing.expectError(error.WouldBlock, posixSendErrnoToError(.AGAIN));
    try std.testing.expectError(error.WouldBlock, posixSendErrnoToError(.INTR));
    try std.testing.expectError(error.WouldBlock, posixSendErrnoToError(.NOBUFS));
    // 报文本身发不出去
    try std.testing.expectError(error.MessageOversize, posixSendErrnoToError(.MSGSIZE));
    // 路径不通
    try std.testing.expectError(error.NetworkUnreachable, posixSendErrnoToError(.HOSTUNREACH));
    try std.testing.expectError(error.NetworkUnreachable, posixSendErrnoToError(.NETUNREACH));
    try std.testing.expectError(error.ConnectionRefused, posixSendErrnoToError(.CONNREFUSED));
    try std.testing.expectError(error.PermissionDenied, posixSendErrnoToError(.PERM));
    // 未知仍归到系统资源
    try std.testing.expectError(error.SystemResources, posixSendErrnoToError(.INVAL));
}

test "transport: recvBatch：一次带回多个报文，且地址族不被压平" {
    var rx = try UdpTransport.init(0); // port 0 → 内核分配临时端口
    defer rx.deinit();
    var tx = try UdpTransport.init(0);
    defer tx.deinit();

    var rx_ss: SockRaw = .{};
    var rx_len: std.posix.socklen_t = @sizeOf(SockRaw);
    const gs = std.os.linux.getsockname(@intCast(rx.udp_handle), @ptrCast(&rx_ss), &rx_len);
    if (std.os.linux.errno(gs) != .SUCCESS) return error.UnexpectedTestEnvironment;

    const dst: RemoteAddr = if (rx_ss.family() == AF_INET6_LOCAL) blk: {
        const sa6: *const std.posix.sockaddr.in6 = @ptrCast(&rx_ss);
        rx.local_port = std.mem.bigToNative(u16, sa6.port);
        break :blk .{
            .port = rx.local_port,
            .family = .ipv6,
            .ip6 = [_]u8{0} ** 15 ++ [_]u8{1}, // ::1
        };
    } else blk: {
        const sa: *const std.posix.sockaddr.in = @ptrCast(&rx_ss);
        rx.local_port = std.mem.bigToNative(u16, sa.port);
        break :blk .{ .ip = 0x7f000001, .port = rx.local_port, .family = .ipv4 };
    };

    // 取发包侧的真实端口：回包地址必须由收包视图还原，不能被默认值抹平
    var tx_ss: SockRaw = .{};
    var tx_len: std.posix.socklen_t = @sizeOf(SockRaw);
    _ = std.os.linux.getsockname(@intCast(tx.udp_handle), @ptrCast(&tx_ss), &tx_len);
    const tx_port = if (tx_ss.family() == AF_INET6_LOCAL)
        std.mem.bigToNative(u16, (@as(*const std.posix.sockaddr.in6, @ptrCast(&tx_ss))).port)
    else
        std.mem.bigToNative(u16, (@as(*const std.posix.sockaddr.in, @ptrCast(&tx_ss))).port);

    const payloads = [_][]const u8{ "one", "two!", "three7", "four" };
    for (payloads) |p| _ = try tx.sendToAddr(dst, p);

    var views: [payloads.len]UdpDatagramView = undefined;
    var got: usize = 0;
    var attempt: usize = 0;
    while (got < payloads.len and attempt < 20) : (attempt += 1) {
        got += rx.recvBatch(views[got..]) catch |err| drained: {
            if (err == error.WouldBlock) break :drained 0;
            return err;
        };
        if (got < payloads.len) {
            var pfd = [_]std.posix.pollfd{.{ .fd = @intCast(rx.udp_handle), .events = std.posix.POLL.IN, .revents = 0 }};
            _ = std.posix.poll(&pfd, 5) catch {
                swallowed.note(.poll);
            };
        }
    }
    try std.testing.expectEqual(payloads.len, got);

    for (payloads, 0..) |p, i| {
        try std.testing.expectEqualStrings(p, views[i].data);
        // worker 侧靠 toRemoteAddr 组装回包地址：family 被压成默认 .ipv4 时，
        // IPv6 客户端的回包会发往 ip=0.0.0.0 的 v4 地址（连接直接不可达）。
        const ra = views[i].toRemoteAddr();
        try std.testing.expectEqual(dst.family, ra.family);
        try std.testing.expectEqual(tx_port, ra.port);
        if (dst.family == .ipv4) try std.testing.expectEqual(@as(u32, 0x7f000001), ra.ip);
    }
}

test "transport: sendmmsgBatch/recvmmsgBatch 环回批量收发一致" {
    var rx = try UdpTransport.init(0); // port 0 → 内核分配临时端口
    defer rx.deinit();
    var tx = try UdpTransport.init(0);
    defer tx.deinit();

    // 取 rx 的实际地址：init(0) 时 local_port 仍为 0，且双栈失败时会回退成 v4-only socket
    var rx_ss: SockRaw = .{};
    var rx_len: std.posix.socklen_t = @sizeOf(SockRaw);
    const gs = std.os.linux.getsockname(@intCast(rx.udp_handle), @ptrCast(&rx_ss), &rx_len);
    if (std.os.linux.errno(gs) != .SUCCESS) return error.UnexpectedTestEnvironment;

    const dst: RemoteAddr = if (rx_ss.family() == AF_INET6_LOCAL) blk: {
        const sa6: *const std.posix.sockaddr.in6 = @ptrCast(&rx_ss);
        rx.local_port = std.mem.bigToNative(u16, sa6.port);
        break :blk .{
            .port = rx.local_port,
            .family = .ipv6,
            .ip6 = [_]u8{0} ** 15 ++ [_]u8{1}, // ::1
        };
    } else blk: {
        const sa: *const std.posix.sockaddr.in = @ptrCast(&rx_ss);
        rx.local_port = std.mem.bigToNative(u16, sa.port);
        break :blk .{ .ip = 0x7f000001, .port = rx.local_port, .family = .ipv4 };
    };

    const payloads = [_][]const u8{ "alpha", "bravo!", "charlie7" };
    var msgs: [payloads.len]UdpTransport.BatchMsg = undefined;
    for (payloads, 0..) |p, i| msgs[i] = .{ .data = p, .dst = dst };

    // 旧缺陷：vlen/flags 传错时这里会返回 0 或整批失败
    try std.testing.expectEqual(payloads.len, tx.sendmmsgBatch(&msgs));

    var storage: [payloads.len][32]u8 = undefined;
    var bufs: [payloads.len][]u8 = undefined;
    for (&storage, 0..) |*b, i| bufs[i] = b[0..];
    var views: [payloads.len]UdpDatagramView = undefined;

    // 非阻塞 socket：环回投递通常即时可见，给有界重试避免调度抖动造成 flaky
    var got: usize = 0;
    var attempt: usize = 0;
    while (got < payloads.len and attempt < 20) : (attempt += 1) {
        got += rx.recvmmsgBatch(bufs[got..], views[got..]) catch |err| drained: {
            if (err == error.WouldBlock) break :drained 0;
            return err;
        };
        if (got < payloads.len) {
            // 非阻塞 socket：等环回投递就绪，避免调度抖动把确定性用例变成 flaky
            var pfd = [_]std.posix.pollfd{.{ .fd = @intCast(rx.udp_handle), .events = std.posix.POLL.IN, .revents = 0 }};
            _ = std.posix.poll(&pfd, 5) catch {
                swallowed.note(.poll);
            };
        }
    }
    try std.testing.expectEqual(payloads.len, got);

    for (payloads, 0..) |p, i| {
        try std.testing.expectEqualStrings(p, views[i].data);
        try std.testing.expectEqual(rx.local_port, views[i].local_port);
        switch (dst.family) {
            .ipv4 => {
                try std.testing.expectEqual(AddrFamily.ipv4, views[i].remote_family);
                // remote_ip 约定为主机字节序（旧 v4 分支给的是网络序）
                try std.testing.expectEqual(@as(u32, 0x7f000001), views[i].remote_ip);
            },
            .ipv6 => try std.testing.expectEqual(AddrFamily.ipv6, views[i].remote_family),
        }
    }
}
