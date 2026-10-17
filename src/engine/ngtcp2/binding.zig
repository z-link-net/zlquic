// engine/ngtcp2/binding.zig
// ngtcp2 C 绑定 — 仅引入 ngtcp2 和系统 socket 头文件
//
// 加密边界：不引入 openssl/evp.h 和 openssl/ssl.h。
// 所有加密操作通过 CryptoProvider 接口由 zlcore 注入。

pub const c = @cImport({
    @cInclude("sys/epoll.h");
    @cInclude("sys/socket.h");
    @cInclude("netinet/in.h");
    @cInclude("arpa/inet.h");
    @cInclude("fcntl.h");
    @cInclude("unistd.h");
    @cInclude("errno.h");
    @cInclude("ngtcp2/ngtcp2.h");
    @cInclude("stdio.h");
    @cInclude("log_helper.h");
});
