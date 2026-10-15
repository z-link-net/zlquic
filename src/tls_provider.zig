// tls_provider.zig
// QUIC TLS 握手提供者接口（TlsHandshakeProvider）
//
// 职责边界：
//   - 本接口由 zlquic 定义，zlcore 负责实现并注入（与 CryptoProvider 同构）
//   - zlquic 不实现 TLS 握手逻辑，所有握手消息构建/解析通过此接口分发
//   - QUIC TLS 1.3 握手消息承载于 CRYPTO 帧（无 TLS 记录层、无 ChangeCipherSpec），
//     ngtcp2 负责报文保护，本接口只需产出原始握手消息与密钥材料
//
// 依赖方向：
//   zlcore ──引用──▶ zlquic（zlcore 作为上层，注入 TlsHandshakeProvider 实现）
//   zlquic 不反向依赖 zlcore

const std = @import("std");

/// 一次握手的结果：ServerHello（INITIAL 级）+ 握手飞行（HANDSHAKE 级）+ 密钥材料
pub const ServerFlight = struct {
    /// ServerHello 原始握手消息（0x02 ...），提交到 INITIAL 级 CRYPTO 流
    server_hello: []const u8,
    /// EE + Cert + CV + Finished 原始握手消息拼接，提交到 HANDSHAKE 级 CRYPTO 流
    handshake_flight: []const u8,

    /// 服务端握手流量密钥（s hs traffic）→ "quic key"/"quic iv"/"quic hp"
    hs_tx_key: [16]u8 = [_]u8{0} ** 16,
    hs_tx_iv: [12]u8 = [_]u8{0} ** 12,
    hs_tx_hp: [16]u8 = [_]u8{0} ** 16,
    /// 客户端握手流量密钥（c hs traffic）
    hs_rx_key: [16]u8 = [_]u8{0} ** 16,
    hs_rx_iv: [12]u8 = [_]u8{0} ** 12,
    hs_rx_hp: [16]u8 = [_]u8{0} ** 16,

    /// 携带握手状态的句柄（由 processClientFinished 消费，freeFlight 释放）
    state: ?*anyopaque = null,

    /// 客户端 QUIC 传输参数（来自 ClientHello 的 quic_transport_parameters 扩展 0x0039）
    client_transport_params: ?[]const u8 = null,
};

/// 客户端 Finished 验证通过后的 1-RTT 密钥材料
pub const AppSecrets = struct {
    /// 服务端应用流量密钥（s ap traffic）
    app_tx_key: [16]u8 = [_]u8{0} ** 16,
    app_tx_iv: [12]u8 = [_]u8{0} ** 12,
    app_tx_hp: [16]u8 = [_]u8{0} ** 16,
    app_tx_secret: [32]u8 = [_]u8{0} ** 32,
    /// 客户端应用流量密钥（c ap traffic）
    app_rx_key: [16]u8 = [_]u8{0} ** 16,
    app_rx_iv: [12]u8 = [_]u8{0} ** 12,
    app_rx_hp: [16]u8 = [_]u8{0} ** 16,
    app_rx_secret: [32]u8 = [_]u8{0} ** 32,
};

/// TLS 握手提供者 — 通过 VTable 实现运行时多态
pub const TlsHandshakeProvider = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// 处理 ClientHello，产出 ServerFlight。
        /// `ch_data` 为 CRYPTO 帧中的原始 ClientHello 握手消息（无 TLS 记录层）。
        /// `transport_params` 为服务端 QUIC 传输参数编码（RFC 9000 §18.2），
        /// 需放入 EncryptedExtensions 的 quic_transport_parameters 扩展（0x0039）。
        /// 成功后需将 server_hello 提交到 INITIAL、handshake_flight 提交到 HANDSHAKE，
        /// 并安装握手密钥。
        processClientHello: *const fn (*anyopaque, allocator: std.mem.Allocator, ch_data: []const u8, transport_params: []const u8) anyerror!ServerFlight,

        /// 处理客户端 Finished（HANDSHAKE 级 CRYPTO 数据），验证后产出 1-RTT 密钥。
        /// `finished_data` 为原始 Finished 握手消息（0x14 ...）。
        /// `state` 为 processClientHello 返回的握手状态句柄。
        processClientFinished: *const fn (*anyopaque, allocator: std.mem.Allocator, state: *anyopaque, finished_data: []const u8) anyerror!AppSecrets,

        /// 释放一次握手产生的缓冲区与状态
        freeFlight: *const fn (*anyopaque, allocator: std.mem.Allocator, flight: *ServerFlight) void,
        /// 释放 1-RTT 密钥缓冲区
        freeSecrets: *const fn (*anyopaque, allocator: std.mem.Allocator, secrets: *AppSecrets) void,
    };

    // === 便捷方法 ===

    pub fn processClientHello(self: TlsHandshakeProvider, allocator: std.mem.Allocator, ch_data: []const u8, transport_params: []const u8) !ServerFlight {
        return self.vtable.processClientHello(self.ptr, allocator, ch_data, transport_params);
    }

    pub fn processClientFinished(self: TlsHandshakeProvider, allocator: std.mem.Allocator, state: *anyopaque, finished_data: []const u8) !AppSecrets {
        return self.vtable.processClientFinished(self.ptr, allocator, state, finished_data);
    }

    pub fn freeFlight(self: TlsHandshakeProvider, allocator: std.mem.Allocator, flight: *ServerFlight) void {
        self.vtable.freeFlight(self.ptr, allocator, flight);
    }

    pub fn freeSecrets(self: TlsHandshakeProvider, allocator: std.mem.Allocator, secrets: *AppSecrets) void {
        self.vtable.freeSecrets(self.ptr, allocator, secrets);
    }
};
