//! Native QUIC 连接的 Initial 包处理与 TLS ClientHello 应答。
//!
//! 从 connection.zig 迁出（握手内聚）。函数以 `self: anytype` 接收连接，
//! 只访问字段与公开方法，避免与 connection.zig 形成 import 环。

const std = @import("std");
const conn_types = @import("connection_types.zig");
const Header = conn_types.Header;
const MAX_CLIENT_HELLO_BYTES = conn_types.MAX_CLIENT_HELLO_BYTES;
const FrameIterator = conn_types.FrameIterator;
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const transport_params = @import("transport_params.zig");
const key_update = @import("key_update.zig");
const MAX_SERVER_HANDSHAKE_FLIGHT_BYTES = conn_types.MAX_SERVER_HANDSHAKE_FLIGHT_BYTES;
const MAX_CLIENT_FINISHED_BYTES = conn_types.MAX_CLIENT_FINISHED_BYTES;
const short_packet = @import("short_packet.zig");

/// 扫描客户端握手 CRYPTO 流，返回直到 Finished(0x14) 完整消息的切片；未收齐返回 null。
/// 无 mTLS 时首条即 Finished；mTLS 时为 Certificate + CertificateVerify + Finished。
fn completeClientHandshakeFlight(data: []const u8) ?[]const u8 {
    var pos: usize = 0;
    while (pos + 4 <= data.len) {
        const msg_type = data[pos];
        const body_len = (@as(usize, data[pos + 1]) << 16) | (@as(usize, data[pos + 2]) << 8) | data[pos + 3];
        if (pos + 4 + body_len > data.len) return null;
        pos += 4 + body_len;
        if (msg_type == 0x14) return data[0..pos];
    }
    return null;
}

pub fn handleInitialPacket(self: anytype, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
    // 解除 Initial 保护
    const unprotect_res = try crypto.unprotectPacket(
        self.crypto_prov,
        &self.initial_space.crypto_keys,
        raw_pkt,
        self.initial_space.largest_rx_pn orelse 0,
        self.scid.len,
        &self.plaintext_scratch,
    );
    self.last_activity_ts = self.rx_datagram_ts;

    // 记下对端 SCID（对端在此包后指定自己的 SCID 作为后续发包的 DCID）
    if (self.is_server) {
        if (self.first_client_scid) |first| {
            if (!first.eql(lh.scid)) return error.InvalidInitialSourceConnectionId;
        } else self.first_client_scid = lh.scid;
    }
    if (lh.scid.len > 0) self.dcid = lh.scid;

    const pn = unprotect_res.packet_number;
    if (self.initial_space.largest_rx_pn == null or pn > self.initial_space.largest_rx_pn.?) {
        self.initial_space.largest_rx_pn = pn;
        self.initial_space.largest_rx_ts = self.last_activity_ts;
    }
    self.initial_space.rx_pns.insert(pn);
    self.initial_space.ack_needed = true;

    var client_hello_data: ?[]const u8 = null;
    var server_hello_data: ?[]const u8 = null;

    // 遍历载荷帧
    var iter = FrameIterator.init(unprotect_res.payload);
    while (try iter.next()) |f| {
        switch (f) {
            .ack => |af| {
                try self.onAck(&self.initial_space, &self.initial_sent, af);
            },
            .crypto => |cf| {
                if (!self.is_server) {
                    if (try self.initial_crypto_rx.append(self.allocator, cf.offset, cf.data, 0x02, MAX_CLIENT_HELLO_BYTES)) |complete| {
                        server_hello_data = complete;
                    }
                } else if (self.tls_prov != null) {
                    if (try self.initial_crypto_rx.append(self.allocator, cf.offset, cf.data, 0x01, MAX_CLIENT_HELLO_BYTES)) |complete| {
                        client_hello_data = complete;
                    }
                } else if (self.gate.state == .initial) {
                    // 既有合成测试刻意使用非 TLS 的 CHLO 标记。
                    client_hello_data = cf.data;
                }
            },
            .ping, .padding => {},
            .connection_close => {
                self.onPeerClose();
                return unprotect_res.consumed_bytes;
            },
            .new_connection_id, .retire_connection_id => return error.InvalidFrameForPacketType,
            else => {},
        }
    }

    if (!self.is_server) {
        if (server_hello_data) |sh| {
            if (self.client_callbacks) |cb| {
                if (cb.on_crypto_data) |f| try f(cb.ctx, self, .initial, sh);
            }
        }
        return unprotect_res.consumed_bytes;
    }

    // 若收到了 ClientHello，推进握手
    if (client_hello_data) |ch| if (self.gate.state == .initial) {
        try processClientHelloAndReply(self, ch);
    };
    return unprotect_res.consumed_bytes;
}

pub fn handleZeroRttPacket(self: anytype, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
    const packet_len = blk: {
        const total = lh.header_len + @as(usize, @intCast(lh.payload_length));
        break :blk if (total > 0 and total <= raw_pkt.len) total else raw_pkt.len;
    };
    // 未接受 early data、非服务端或握手状态不符：按 RFC 9001 §5.6 丢弃 0-RTT 包。
    if (!self.is_server or !self.early_data_accepted or self.zero_rtt_rx.rx_aead == null) return packet_len;
    if (self.gate.state != .handshaking) return packet_len;
    const unprotect_res = crypto.unprotectPacket(
        self.crypto_prov,
        &self.zero_rtt_rx,
        raw_pkt,
        self.app_space.largest_rx_pn orelse 0,
        self.scid.len,
        &self.plaintext_scratch,
    ) catch return packet_len;
    self.last_activity_ts = self.rx_datagram_ts;
    const pn = unprotect_res.packet_number;
    const prev_largest = self.app_space.largest_rx_pn;
    const is_reordering = if (prev_largest) |lpn| pn < lpn or pn > lpn + 1 else false;
    if (self.app_space.largest_rx_pn == null or pn > self.app_space.largest_rx_pn.?) {
        self.app_space.largest_rx_pn = pn;
        self.app_space.largest_rx_ts = self.last_activity_ts;
    }
    self.app_space.rx_pns.insert(pn);
    // 0-RTT 与 1-RTT 共用应用数据 PN 空间；ACK 在 1-RTT 密钥就绪后随下一包发出。
    self.app_space.ack_needed = true;
    try short_packet.processAppPayload(self, unprotect_res.payload, true, is_reordering);
    return unprotect_res.consumed_bytes;
}

pub fn processClientHelloAndReply(self: anytype, ch: []const u8) !void {
    if (self.tls_flight != null) return error.UnexpectedClientHello;
    errdefer self.close(0x01, "TLS flight failure");
    // 如果注入了 TLS Provider，通过 Provider 进行标准 TLS 1.3 握手
    var server_hello: []const u8 = &.{};
    var handshake_flight: []const u8 = &.{};

    if (self.tls_prov) |t_prov| {
        var params_buf: [256]u8 = undefined;
        const server_params = try transport_params.encodeServer(&params_buf, self.config, self.original_dcid, self.scid, null);
        var flight = try t_prov.processClientHello(self.allocator, ch, server_params);
        errdefer if (self.tls_flight == null) t_prov.freeFlight(self.allocator, &flight);
        const client_params = try transport_params.decodeClient(self.allocator, flight.client_transport_params orelse return error.MissingTransportParameters, self.first_client_scid orelse return error.MissingInitialSourceConnectionId);
        self.peer_idle_timeout_ms = client_params.max_idle_timeout;
        // P0-opt: 存下对端 ack_delay 解码参数（decode 已校验 exponent<=20、ms<=16383）
        self.peer_ack_delay_exponent = @intCast(client_params.ack_delay_exponent);
        self.peer_max_ack_delay_ns = client_params.max_ack_delay *% std.time.ns_per_ms;
        self.max_data_remote = client_params.initial_max_data;
        self.max_stream_data_remote_bidi_local = client_params.initial_max_stream_data_bidi_local;
        self.max_stream_data_remote_bidi_remote = client_params.initial_max_stream_data_bidi_remote;
        self.max_stream_data_remote_uni = client_params.initial_max_stream_data_uni;
        self.max_streams_remote_bidi = client_params.initial_max_streams_bidi;
        self.max_streams_remote_uni = client_params.initial_max_streams_uni;
        server_hello = flight.server_hello;
        handshake_flight = flight.handshake_flight;

        // 安装 Handshake 密钥
        self.handshake_space.crypto_keys.rx_aead = try self.crypto_prov.aeadCreate(
            flight.cipher_suite.aeadAlgorithm(),
            flight.hs_rx_key[0..flight.cipher_suite.keyLen()],
            flight.hs_rx_iv[0..12],
        );
        self.handshake_space.crypto_keys.tx_aead = try self.crypto_prov.aeadCreate(
            flight.cipher_suite.aeadAlgorithm(),
            flight.hs_tx_key[0..flight.cipher_suite.keyLen()],
            flight.hs_tx_iv[0..12],
        );
        self.handshake_space.crypto_keys.rx_hp = try self.crypto_prov.hpCreate(flight.hs_rx_hp[0..flight.cipher_suite.hpKeyLen()]);
        self.handshake_space.crypto_keys.tx_hp = try self.crypto_prov.hpCreate(flight.hs_tx_hp[0..flight.cipher_suite.hpKeyLen()]);
        @memcpy(&self.handshake_space.crypto_keys.rx_iv, flight.hs_rx_iv[0..12]);
        @memcpy(&self.handshake_space.crypto_keys.tx_iv, flight.hs_tx_iv[0..12]);
        // 0-RTT：PSK early_data 被接受时安装 0-RTT 接收密钥（必须在 secureClear 前复制）。
        if (flight.early_data_accepted) {
            self.zero_rtt_rx.rx_aead = try self.crypto_prov.aeadCreate(
                flight.cipher_suite.aeadAlgorithm(),
                flight.early_rx_key[0..flight.cipher_suite.keyLen()],
                flight.early_rx_iv[0..12],
            );
            self.zero_rtt_rx.rx_hp = try self.crypto_prov.hpCreate(flight.early_rx_hp[0..flight.cipher_suite.hpKeyLen()]);
            @memcpy(&self.zero_rtt_rx.rx_iv, flight.early_rx_iv[0..12]);
            self.early_data_accepted = true;
        }
        self.tls_state = flight.state;
        self.tls_flight = flight;
        if (self.tls_flight) |*owned| owned.secureClear();
        flight.secureClear();
    } else {
        // 测试模式轻量握手
        server_hello = "SHLO_TEST_OK";
        handshake_flight = "HS_FLIGHT_TEST_OK";
    }

    // 在提供者的 flight 被释放前接管 TLS 输出。若数据报
    // 队列暂时已满，账本仍保持就绪。
    errdefer {
        self.retransmit_ledger.discardSpace(.initial);
        self.retransmit_ledger.discardSpace(.handshake);
    }
    var offset: usize = 0;
    while (offset < server_hello.len) {
        const end = @min(offset + 1000, server_hello.len);
        _ = try self.retransmit_ledger.add(.{ .crypto = {} }, .initial, self.initial_space.crypto_tx_offset + offset, server_hello[offset..end]);
        offset = end;
    }
    if (self.handshake_space.crypto_keys.tx_aead != null) {
        offset = 0;
        while (offset < handshake_flight.len) {
            const end = @min(offset + 1000, handshake_flight.len);
            _ = try self.retransmit_ledger.add(.{ .crypto = {} }, .handshake, self.handshake_space.crypto_tx_offset + offset, handshake_flight[offset..end]);
            offset = end;
        }
        self.handshake_space.crypto_tx_offset += handshake_flight.len;
    }
    self.initial_space.crypto_tx_offset += server_hello.len;
    self.gate.state = .handshaking;
    self.flushCrypto();
}

pub fn handleHandshakePacket(self: anytype, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
    _ = lh;
    if (self.handshake_space.crypto_keys.rx_aead == null) return error.KeyNotAvailable;

    const unprotect_res = try crypto.unprotectPacket(
        self.crypto_prov,
        &self.handshake_space.crypto_keys,
        raw_pkt,
        self.handshake_space.largest_rx_pn orelse 0,
        self.scid.len,
        &self.plaintext_scratch,
    );
    self.last_activity_ts = self.rx_datagram_ts;
    self.gate.address_validated = true;

    const pn = unprotect_res.packet_number;
    if (self.handshake_space.largest_rx_pn == null or pn > self.handshake_space.largest_rx_pn.?) {
        self.handshake_space.largest_rx_pn = pn;
        self.handshake_space.largest_rx_ts = self.last_activity_ts;
    }
    self.handshake_space.rx_pns.insert(pn);
    self.handshake_space.ack_needed = true;

    var client_finished_data: ?[]const u8 = null;
    var server_flight_data: ?[]const u8 = null;

    var iter = FrameIterator.init(unprotect_res.payload);
    while (try iter.next()) |f| {
        switch (f) {
            .ack => |af| {
                try self.onAck(&self.handshake_space, &self.handshake_sent, af);
            },
            .crypto => |cf| {
                if (!self.is_server) {
                    server_flight_data = try self.client_handshake_rx.append(self.allocator, cf.offset, cf.data, MAX_SERVER_HANDSHAKE_FLIGHT_BYTES);
                } else if (self.tls_prov != null) {
                    const contiguous = try self.handshake_crypto_rx.append(self.allocator, cf.offset, cf.data, conn_types.MAX_CLIENT_HANDSHAKE_BYTES);
                    if (completeClientHandshakeFlight(contiguous)) |complete| {
                        client_finished_data = complete;
                    }
                } else if (self.gate.state != .established) {
                    client_finished_data = cf.data;
                }
            },
            .connection_close => {
                self.onPeerClose();
                return unprotect_res.consumed_bytes;
            },
            .new_connection_id, .retire_connection_id => return error.InvalidFrameForPacketType,
            else => {},
        }
    }

    if (self.handshake_space.ack_needed) try self.queueHandshakeAck();

    if (!self.is_server) {
        if (server_flight_data) |flight| {
            if (flight.len > 0 and self.gate.state != .established) {
                if (self.client_callbacks) |cb| {
                    if (cb.on_crypto_data) |f| try f(cb.ctx, self, .handshake, flight);
                }
            }
        }
        return unprotect_res.consumed_bytes;
    }

    // 处理客户端 Finished
    if (client_finished_data) |cf_data| {
        if (self.gate.state == .established) return unprotect_res.consumed_bytes;
        if (self.tls_prov) |t_prov| {
            if (self.tls_state) |st| {
                var app_sec = try t_prov.processClientFinished(self.allocator, st, cf_data);
                defer {
                    app_sec.secureClear();
                    t_prov.freeSecrets(self.allocator, &app_sec);
                }

                // 握手完成后签发的 NewSessionTicket 经 1-RTT CRYPTO 流发送（RFC 8446 §4.6.1）。
                if (app_sec.new_session_ticket.len > 0) {
                    self.queuePostHandshakeCrypto(app_sec.new_session_ticket) catch |err| {
                        std.log.warn("[QUIC] queue NewSessionTicket failed: {}", .{err});
                    };
                }
                self.app_key_update = try key_update.KeyUpdate.init(self.crypto_prov, &app_sec);
            }
        }
        self.gate.state = .established;

        // 握手完成：发送 HANDSHAKE_DONE (RFC 9000 §19.20)
        if (self.appKeysReady()) {
            self.handshake_done_pending = true;
            self.h3_control_pending = true;
            try self.queueHandshakeAck();
            self.flushRetransmissions();
            self.flushEarlyPackets();
        }
        self.discardEarlyDataKeys();
    }
    return unprotect_res.consumed_bytes;
}
