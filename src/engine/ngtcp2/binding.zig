pub const c = @cImport({
    @cInclude("sys/socket.h");
    @cInclude("netinet/in.h");
    @cInclude("ngtcp2/ngtcp2.h");
    @cInclude("openssl/ssl.h");
    @cInclude("openssl/evp.h");
    @cInclude("openssl/rand.h");
});
