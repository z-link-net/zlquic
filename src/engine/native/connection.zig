// engine/native/connection.zig
// Native QUIC 单连接状态机与报文处理引擎（纯 Zig 实现，零 C 依赖）
//
// 架构职责：
//   - 维护单条 Native QUIC 连接的全生命周期状态（六态：initial, handshaking, established, closing, draining, closed）
//   - 管理三大独立包号空间（Initial, Handshake, Application 1-RTT，RFC 9000 §12.3）
//   - 密钥管理与安装：Initial 密钥派生、Handshake 密钥安装、1-RTT 应用流量密钥安装
//   - 帧解析分发与响应组装（ACK, CRYPTO, STREAM, PING, CONNECTION_CLOSE）
//   - TLS 1.3 握手驱动（对接 TlsHandshakeProvider 虚表，或优雅处理轻量测试模式）
//   - 零堆分配报文就绪队列（PendingTxQueue），实现微秒级出站轮询

const std = @import("std");
const trait = @import("../trait.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const cp = @import("../../crypto_provider.zig");
const tp = @import("../../tls_provider.zig");
const stream_mod = @import("../../quic/stream.zig");
const conn_mod = @import("../../quic/connection.zig");
const http3_server = @import("../../http3/server.zig");
const h3_adapter = @import("h3_adapter.zig");
pub const recovery = @import("recovery.zig");
pub const congestion = @import("congestion.zig");

pub const ConnectionId = trait.ConnectionId;
pub const RemoteAddr = trait.RemoteAddr;
pub const Header = packet.Header;
pub const PacketType = packet.PacketType;
pub const Frame = frame.Frame;
pub const FrameWriter = frame.FrameWriter;
pub const FrameIterator = frame.FrameIterator;
pub const LevelCrypto = crypto.LevelCrypto;
pub const Stream = stream_mod.Stream;
pub const StreamMap = conn_mod.StreamMap;

pub const Http3Dispatcher = struct {
    ctx: ?*anyopaque = null,
    dispatch_fn: *const fn (ctx: ?*anyopaque, req: *const http3_server.Request, resp: *http3_server.Response, allocator: std.mem.Allocator) anyerror!void,
};

pub const ConnectionState = enum {
    initial,
    handshaking,
    established,
    closing,
    draining,
    closed,
};

pub const PnSpace = struct {
    crypto_keys: LevelCrypto = .{},
    next_tx_pn: u64 = 0,
    largest_rx_pn: ?u64 = null,
    largest_acked_pn: ?u64 = null,
    ack_needed: bool = false,
    crypto_tx_offset: u64 = 0,
    crypto_rx_offset: u64 = 0,

    pub fn deinit(self: *PnSpace, prov: cp.CryptoProvider) void {
        self.crypto_keys.deinit(prov);
        self.* = .{};
    }
};

pub const PendingTxPacket = struct {
    len: usize = 0,
    data: [1500]u8 = undefined,

    pub fn slice(self: *const PendingTxPacket) []const u8 {
        return self.data[0..self.len];
    }
};

pub const MAX_PENDING_TX: usize = 8;

pub const NativeConnection = struct {
    allocator: std.mem.Allocator,
    crypto_prov: cp.CryptoProvider,
    tls_prov: ?tp.TlsHandshakeProvider = null,

    // 连接标识
    scid: ConnectionId,
    dcid: ConnectionId,
    original_dcid: ConnectionId,
    remote_addr: RemoteAddr,
    state: ConnectionState = .initial,

    // 三大包号空间
    initial_space: PnSpace = .{},
    handshake_space: PnSpace = .{},
    app_space: PnSpace = .{},

    // RFC 9002 丢包恢复与拥塞控制
    rtt: recovery.RttEstimator = .{},
    sent_tracker: recovery.SentPacketTracker = .{},
    congestion_ctrl: congestion.NewReno = congestion.NewReno.init(1200),

    // 流量控制 (RFC 9000 §4)
    max_data_local: u64 = 16 * 1024 * 1024, // 16MB 初始接收窗口
    max_data_remote: u64 = 16 * 1024 * 1024,
    data_received: u64 = 0,
    data_sent: u64 = 0,

    // 流管理（集成已有的 StreamMap）
    streams: StreamMap = .{},

    // 统计与时间
    created_at_ts: u64,
    last_activity_ts: u64,
    bytes_received: u64 = 0,
    bytes_sent: u64 = 0,
    pto_deadline: ?u64 = null,

    // TLS 握手状态句柄（用于 processClientFinished）
    tls_state: ?*anyopaque = null,

    // HTTP/3 派发器
    http3_dispatcher: ?Http3Dispatcher = null,

    // 零堆分配固定循环出站队列
    pending_tx: [MAX_PENDING_TX]PendingTxPacket = undefined,
    tx_head: usize = 0,
    tx_tail: usize = 0,
    tx_count: usize = 0,
    in_tx_pending: bool = false,
    pto_count: u32 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        scid: ConnectionId,
        dcid: ConnectionId,
        addr: RemoteAddr,
        crypto_prov: cp.CryptoProvider,
        tls_prov: ?tp.TlsHandshakeProvider,
        http3_dispatcher: ?Http3Dispatcher,
        now_ts: u64,
    ) !*NativeConnection {
        const self = try allocator.create(NativeConnection);
        self.* = .{
            .allocator = allocator,
            .crypto_prov = crypto_prov,
            .tls_prov = tls_prov,
            .http3_dispatcher = http3_dispatcher,
            .scid = scid,
            .dcid = dcid,
            .original_dcid = dcid,
            .remote_addr = addr,
            .created_at_ts = now_ts,
            .last_activity_ts = now_ts,
            .tx_head = 0,
            .tx_tail = 0,
            .tx_count = 0,
        };

        // 默认基于 original_dcid 立即派生 Initial Secrets 并装配服务端密钥
        var sec = try crypto.deriveInitialKeys(crypto_prov, dcid);
        defer sec.secureClear();
        self.initial_space.crypto_keys = try LevelCrypto.initServerInitial(crypto_prov, &sec);

        return self;
    }

    pub fn deinit(self: *NativeConnection) void {
        self.initial_space.deinit(self.crypto_prov);
        self.handshake_space.deinit(self.crypto_prov);
        self.app_space.deinit(self.crypto_prov);

        if (self.tls_state != null and self.tls_prov != null) {
            // 如有握手状态在析构时由 provider 清理
            self.tls_state = null;
        }

        self.streams.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    /// 弹出一个就绪待发送数据报
    pub fn popPendingTx(self: *NativeConnection) ?PendingTxPacket {
        if (self.tx_count == 0) return null;
        const pkt = self.pending_tx[self.tx_head];
        self.tx_head = (self.tx_head + 1) % MAX_PENDING_TX;
        self.tx_count -= 1;
        self.bytes_sent += pkt.len;
        return pkt;
    }

    /// 入队一个待发数据报（环满则丢弃最早未发包并记录指标）
    pub fn pushPendingTx(self: *NativeConnection, pkt: PendingTxPacket) void {
        if (self.tx_count == MAX_PENDING_TX) {
            // 环满：覆盖队头
            self.tx_head = (self.tx_head + 1) % MAX_PENDING_TX;
            self.tx_count -= 1;
        }
        self.pending_tx[self.tx_tail] = pkt;
        self.tx_tail = (self.tx_tail + 1) % MAX_PENDING_TX;
        self.tx_count += 1;
    }

    /// 超时处理与 PTO 退避
    pub fn handleTimeout(self: *NativeConnection, now_ts: u64) void {
        self.pto_count +|= 1;
        if (self.state == .handshaking) {
            const pto_dur = self.rtt.computePto(self.pto_count);
            self.pto_deadline = now_ts + pto_dur;
        }
    }

    /// 接收并处理入站 UDP 报文
    pub fn ingestDatagram(self: *NativeConnection, raw_pkt: []u8, now_ts: u64) !void {
        self.last_activity_ts = now_ts;
        self.bytes_received += raw_pkt.len;
        if (raw_pkt.len == 0) return;

        const is_long = Header.isLongHeader(raw_pkt[0]);

        if (is_long) {
            const raw_hdr = try Header.parseRaw(raw_pkt, self.scid.len);
            const lh = raw_hdr.long_header;

            switch (lh.packet_type) {
                .initial => try self.handleInitialPacket(raw_pkt, lh),
                .handshake => try self.handleHandshakePacket(raw_pkt, lh),
                .zero_rtt => {}, // 暂未启用 0-RTT
                .retry => {},
                .version_negotiation => {},
                .one_rtt => unreachable,
            }
        } else {
            // Short Header (1-RTT)
            try self.handleShortPacket(raw_pkt);
        }
    }

    fn handleInitialPacket(self: *NativeConnection, raw_pkt: []u8, lh: Header.LongHeader) !void {
        var plaintext_buf: [1500]u8 = undefined;

        // 解除 Initial 保护
        const unprotect_res = try crypto.unprotectPacket(
            self.crypto_prov,
            &self.initial_space.crypto_keys,
            raw_pkt,
            self.initial_space.largest_acked_pn orelse 0,
            self.scid.len,
            &plaintext_buf,
        );

        // 记下客户端 SCID（对端在此包后指定自己的 SCID 作为后续发包的 DCID）
        if (lh.scid.len > 0) {
            self.dcid = lh.scid;
        }

        const pn = unprotect_res.packet_number;
        if (self.initial_space.largest_rx_pn == null or pn > self.initial_space.largest_rx_pn.?) {
            self.initial_space.largest_rx_pn = pn;
        }
        self.initial_space.ack_needed = true;

        var client_hello_data: ?[]const u8 = null;

        // 遍历载荷帧
        var iter = FrameIterator.init(unprotect_res.payload);
        while (try iter.next()) |f| {
            switch (f) {
                .ack => |af| {
                    self.initial_space.largest_acked_pn = af.largest_acknowledged;
                    const ack_res = self.sent_tracker.onAckReceived(
                        af.largest_acknowledged,
                        af.first_ack_range,
                        0,
                        self.last_activity_ts,
                        self.rtt.smoothed_rtt,
                    );
                    if (ack_res.rtt_sample) |s| self.rtt.update(s, 0);
                    if (ack_res.acked_bytes > 0) self.congestion_ctrl.onPacketAcked(ack_res.acked_bytes);
                    self.pto_deadline = self.last_activity_ts + self.rtt.computePto(0);
                },
                .crypto => |cf| {
                    // 记录 ClientHello 切片
                    client_hello_data = cf.data;
                },
                .ping, .padding => {},
                .connection_close => {
                    self.state = .draining;
                    return;
                },
                else => {},
            }
        }

        // 若收到了 ClientHello，推进握手
        if (client_hello_data) |ch| {
            try self.processClientHelloAndReply(ch);
        }
    }

    fn processClientHelloAndReply(self: *NativeConnection, ch: []const u8) !void {
        // 如果注入了 TLS Provider，通过 Provider 进行标准 TLS 1.3 握手
        var server_hello: []const u8 = &.{};
        var handshake_flight: []const u8 = &.{};

        if (self.tls_prov) |t_prov| {
            // 服务端 QUIC 传输参数编码（空或默认）
            var flight = try t_prov.processClientHello(self.allocator, ch, &.{});
            server_hello = flight.server_hello;
            handshake_flight = flight.handshake_flight;
            self.tls_state = flight.state;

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
        } else {
            // 测试模式轻量握手
            server_hello = "SHLO_TEST_OK";
            handshake_flight = "HS_FLIGHT_TEST_OK";
        }

        self.state = .handshaking;

        // 1. 组装 Server Initial 响应报文：包含 ACK + CRYPTO(ServerHello)
        var initial_payload: [1200]u8 = undefined;
        var ppos: usize = 0;

        if (self.initial_space.largest_rx_pn) |lrx| {
            ppos += try FrameWriter.writeAck(initial_payload[ppos..], lrx, 0, 0);
            self.initial_space.ack_needed = false;
        }

        ppos += try FrameWriter.writeCrypto(initial_payload[ppos..], self.initial_space.crypto_tx_offset, server_hello);
        self.initial_space.crypto_tx_offset += server_hello.len;

        // 填充 PADDING 帧保证初始数据报健壮性
        if (ppos < 128) {
            ppos += try FrameWriter.writePadding(initial_payload[ppos..], 128 - ppos);
        }

        var server_initial_pkt = PendingTxPacket{};
        const tx_pn = self.initial_space.next_tx_pn;
        self.initial_space.next_tx_pn += 1;

        server_initial_pkt.len = try crypto.protectLongPacket(
            self.crypto_prov,
            &self.initial_space.crypto_keys,
            .initial,
            packet.QUIC_VERSION_V1,
            self.dcid,
            self.scid,
            &.{},
            tx_pn,
            2,
            initial_payload[0..ppos],
            &server_initial_pkt.data,
        );
        self.sent_tracker.onPacketSent(.{
            .packet_number = tx_pn,
            .time_sent_ns = self.last_activity_ts,
            .bytes_sent = server_initial_pkt.len,
            .in_flight = true,
        });
        self.pushPendingTx(server_initial_pkt);

        // 2. 如果已安装 Handshake 密钥且有握手飞行数据，组装 Handshake 报文
        if (self.handshake_space.crypto_keys.tx_aead != null and handshake_flight.len > 0) {
            var hs_payload: [1200]u8 = undefined;
            var hspos: usize = 0;
            hspos += try FrameWriter.writeCrypto(hs_payload[hspos..], self.handshake_space.crypto_tx_offset, handshake_flight);
            self.handshake_space.crypto_tx_offset += handshake_flight.len;

            var server_hs_pkt = PendingTxPacket{};
            const hs_tx_pn = self.handshake_space.next_tx_pn;
            self.handshake_space.next_tx_pn += 1;

            server_hs_pkt.len = try crypto.protectLongPacket(
                self.crypto_prov,
                &self.handshake_space.crypto_keys,
                .handshake,
                packet.QUIC_VERSION_V1,
                self.dcid,
                self.scid,
                &.{},
                hs_tx_pn,
                2,
                hs_payload[0..hspos],
                &server_hs_pkt.data,
            );
            self.sent_tracker.onPacketSent(.{
                .packet_number = hs_tx_pn,
                .time_sent_ns = self.last_activity_ts,
                .bytes_sent = server_hs_pkt.len,
                .in_flight = true,
            });
            self.pushPendingTx(server_hs_pkt);
        }
    }

    fn handleHandshakePacket(self: *NativeConnection, raw_pkt: []u8, lh: Header.LongHeader) !void {
        _ = lh;
        if (self.handshake_space.crypto_keys.rx_aead == null) return error.KeyNotAvailable;

        var plaintext_buf: [1500]u8 = undefined;
        const unprotect_res = try crypto.unprotectPacket(
            self.crypto_prov,
            &self.handshake_space.crypto_keys,
            raw_pkt,
            self.handshake_space.largest_acked_pn orelse 0,
            self.scid.len,
            &plaintext_buf,
        );

        const pn = unprotect_res.packet_number;
        if (self.handshake_space.largest_rx_pn == null or pn > self.handshake_space.largest_rx_pn.?) {
            self.handshake_space.largest_rx_pn = pn;
        }
        self.handshake_space.ack_needed = true;

        var client_finished_data: ?[]const u8 = null;

        var iter = FrameIterator.init(unprotect_res.payload);
        while (try iter.next()) |f| {
            switch (f) {
                .ack => |af| {
                    self.handshake_space.largest_acked_pn = af.largest_acknowledged;
                },
                .crypto => |cf| {
                    client_finished_data = cf.data;
                },
                .connection_close => {
                    self.state = .draining;
                    return;
                },
                else => {},
            }
        }

        // 处理客户端 Finished
        if (client_finished_data) |cf_data| {
            if (self.tls_prov) |t_prov| {
                if (self.tls_state) |st| {
                    var app_sec = try t_prov.processClientFinished(self.allocator, st, cf_data);
                    defer app_sec.secureClear();

                    // 安装 1-RTT 应用层密钥
                    self.app_space.crypto_keys.rx_aead = try self.crypto_prov.aeadCreate(
                        app_sec.cipher_suite.aeadAlgorithm(),
                        app_sec.app_rx_key[0..app_sec.cipher_suite.keyLen()],
                        app_sec.app_rx_iv[0..12],
                    );
                    self.app_space.crypto_keys.tx_aead = try self.crypto_prov.aeadCreate(
                        app_sec.cipher_suite.aeadAlgorithm(),
                        app_sec.app_tx_key[0..app_sec.cipher_suite.keyLen()],
                        app_sec.app_tx_iv[0..12],
                    );
                    self.app_space.crypto_keys.rx_hp = try self.crypto_prov.hpCreate(app_sec.app_rx_hp[0..app_sec.cipher_suite.hpKeyLen()]);
                    self.app_space.crypto_keys.tx_hp = try self.crypto_prov.hpCreate(app_sec.app_tx_hp[0..app_sec.cipher_suite.hpKeyLen()]);
                    @memcpy(&self.app_space.crypto_keys.rx_iv, app_sec.app_rx_iv[0..12]);
                    @memcpy(&self.app_space.crypto_keys.tx_iv, app_sec.app_tx_iv[0..12]);
                }
            }
            self.state = .established;

            // 握手完成：发送 HANDSHAKE_DONE (RFC 9000 §19.20)
            if (self.app_space.crypto_keys.tx_aead != null) {
                var done_payload: [32]u8 = undefined;
                var dpos: usize = 0;
                if (self.handshake_space.ack_needed and self.handshake_space.largest_rx_pn != null) {
                    dpos += try FrameWriter.writeAck(done_payload[dpos..], self.handshake_space.largest_rx_pn.?, 0, 0);
                    self.handshake_space.ack_needed = false;
                }
                dpos += try FrameWriter.writeHandshakeDone(done_payload[dpos..]);

                var done_pkt = PendingTxPacket{};
                const tx_pn = self.app_space.next_tx_pn;
                self.app_space.next_tx_pn += 1;

                done_pkt.len = try crypto.protectShortPacket(
                    self.crypto_prov,
                    &self.app_space.crypto_keys,
                    self.dcid,
                    tx_pn,
                    2,
                    done_payload[0..dpos],
                    &done_pkt.data,
                );
                self.pushPendingTx(done_pkt);
            }
        }
    }

    /// 发送 1-RTT 流数据报文
    pub fn sendStreamData(self: *NativeConnection, stream_id: i64, data: []const u8, fin: bool) !void {
        if (self.app_space.crypto_keys.tx_aead == null) return error.KeyNotAvailable;

        var st = self.streams.get(stream_id);
        if (st == null) {
            const new_stream = try Stream.init(self.allocator, stream_id);
            try self.streams.put(self.allocator, stream_id, new_stream);
            st = new_stream;
        }

        var payload: [1400]u8 = undefined;
        var pos: usize = 0;

        if (self.app_space.ack_needed and self.app_space.largest_rx_pn != null) {
            pos += try FrameWriter.writeAck(payload[pos..], self.app_space.largest_rx_pn.?, 0, 0);
            self.app_space.ack_needed = false;
        }

        const stream_off: u64 = @intCast(st.?.tx_sent_offset);
        pos += try FrameWriter.writeStream(payload[pos..], stream_id, stream_off, data, fin);
        _ = try st.?.write(data);
        st.?.consumePendingTx(data.len);

        var pkt = PendingTxPacket{};
        const tx_pn = self.app_space.next_tx_pn;
        self.app_space.next_tx_pn += 1;

        pkt.len = try crypto.protectShortPacket(
            self.crypto_prov,
            &self.app_space.crypto_keys,
            self.dcid,
            tx_pn,
            2,
            payload[0..pos],
            &pkt.data,
        );

        self.sent_tracker.onPacketSent(.{
            .packet_number = tx_pn,
            .time_sent_ns = self.last_activity_ts,
            .bytes_sent = pkt.len,
            .in_flight = true,
        });

        self.pushPendingTx(pkt);
    }

    fn handleShortPacket(self: *NativeConnection, raw_pkt: []u8) !void {
        if (self.app_space.crypto_keys.rx_aead == null) return error.KeyNotAvailable;

        var plaintext_buf: [1500]u8 = undefined;
        const unprotect_res = try crypto.unprotectPacket(
            self.crypto_prov,
            &self.app_space.crypto_keys,
            raw_pkt,
            self.app_space.largest_acked_pn orelse 0,
            self.scid.len,
            &plaintext_buf,
        );

        const pn = unprotect_res.packet_number;
        if (self.app_space.largest_rx_pn == null or pn > self.app_space.largest_rx_pn.?) {
            self.app_space.largest_rx_pn = pn;
        }
        self.app_space.ack_needed = true;

        var iter = FrameIterator.init(unprotect_res.payload);
        while (try iter.next()) |f| {
            switch (f) {
                .ack => |af| {
                    self.app_space.largest_acked_pn = af.largest_acknowledged;
                },
                .stream => |sf| {
                    var st = self.streams.get(sf.stream_id);
                    if (st == null) {
                        const new_stream = try Stream.init(self.allocator, sf.stream_id);
                        try self.streams.put(self.allocator, sf.stream_id, new_stream);
                        st = new_stream;
                    }
                    _ = try st.?.ingestRxDataAtOffset(sf.offset, sf.data, sf.fin);

                    // HTTP/3 业务请求解析与自动响应派发
                    if (st.?.fin_received or st.?.getRxData().len > 0) {
                        var h3_h = h3_adapter.NativeH3Handler.init(self.allocator);
                        if (h3_h.tryProcessRequest(st.?) catch null) |req_val| {
                            var req = req_val;
                            defer req.deinit(self.allocator);

                            var resp_status: u16 = 200;
                            var resp_body: []const u8 = "Hello Native QUIC HTTP/3!";
                            var default_headers = [_]http3_server.Header{
                                .{ .name = ":status", .value = "200" },
                                .{ .name = "server", .value = "zlquic-native" },
                                .{ .name = "content-type", .value = "text/plain" },
                            };
                            var resp_headers: []const http3_server.Header = &default_headers;

                            if (self.http3_dispatcher) |disp| {
                                var resp = http3_server.Response{};
                                if (disp.dispatch_fn(disp.ctx, &req, &resp, self.allocator)) {
                                    resp_status = resp.status;
                                    resp_body = resp.body;
                                    if (resp.headers.len > 0) resp_headers = resp.headers;
                                } else |_| {
                                    resp_status = 500;
                                    resp_body = "Internal Server Error";
                                }
                            }

                            var resp_arr = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                            defer resp_arr.deinit(self.allocator);
                            const h3_res = http3_server.Response{
                                .status = resp_status,
                                .headers = resp_headers,
                                .body = resp_body,
                            };
                            try http3_server.encodeResponse(h3_res, &resp_arr, self.allocator);
                            try self.sendStreamData(sf.stream_id, resp_arr.items, true);
                        }
                    }
                },
                .connection_close => {
                    self.state = .draining;
                    return;
                },
                else => {},
            }
        }
    }
};

// ============================================================================
// 单元测试：首包握手闭环与状态推进
// ============================================================================

test "NativeConnection Client Initial ingestion produces Server Initial response" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const client_dcid = ConnectionId.init(&[_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 });
    const client_scid = ConnectionId.init(&[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd });
    const server_scid = ConnectionId.init(&[_]u8{ 0x99, 0x88, 0x77, 0x66 });
    const addr = RemoteAddr{ .ip = 0x7f000001, .port = 12345 };

    // 创建服务端 NativeConnection
    var conn = try NativeConnection.init(
        testing.allocator,
        server_scid,
        client_dcid,
        addr,
        prov,
        null, // 测试模式
        null, // 无需额外 dispatcher
        1000,
    );
    defer conn.deinit();

    try testing.expectEqual(ConnectionState.initial, conn.state);

    // 客户端生成包含 CRYPTO 帧的 Client Initial 数据报
    var client_sec = try crypto.deriveInitialKeys(prov, client_dcid);
    defer client_sec.secureClear();
    var client_keys = try LevelCrypto.initClientInitial(prov, &client_sec);
    defer client_keys.deinit(prov);

    var client_payload: [256]u8 = undefined;
    var cpos: usize = 0;
    cpos += try FrameWriter.writeCrypto(client_payload[cpos..], 0, "CLIENT_HELLO_DATA");
    // PADDING 填充
    cpos += try FrameWriter.writePadding(client_payload[cpos..], 120 - cpos);

    var wire_pkt: [1200]u8 = undefined;
    const wire_len = try crypto.protectLongPacket(
        prov,
        &client_keys,
        .initial,
        packet.QUIC_VERSION_V1,
        client_dcid,
        client_scid,
        &.{},
        0, // PN = 0
        2, // 2-byte PN
        client_payload[0..cpos],
        &wire_pkt,
    );

    // 服务端接收数据报
    try conn.ingestDatagram(wire_pkt[0..wire_len], 1001);

    // 验证状态推进至 handshaking
    try testing.expectEqual(ConnectionState.handshaking, conn.state);

    // 验证待发送队列中已生成 Server Initial 响应报文
    const resp_pkt = conn.popPendingTx();
    try testing.expect(resp_pkt != null);
    const server_pkt_bytes = resp_pkt.?.slice();
    try testing.expect(server_pkt_bytes.len > 0);

    // 客户端解密服务端 Initial 报文
    var client_rx_buf: [1500]u8 = undefined;
    var server_pkt_copy: [1500]u8 = undefined;
    @memcpy(server_pkt_copy[0..server_pkt_bytes.len], server_pkt_bytes);

    const client_unprotect = try crypto.unprotectPacket(
        prov,
        &client_keys,
        server_pkt_copy[0..server_pkt_bytes.len],
        0,
        server_scid.len,
        &client_rx_buf,
    );

    try testing.expectEqual(@as(u64, 0), client_unprotect.packet_number);

    // 验证有效载荷中包含确认客户端 PN=0 的 ACK 帧与包含 "SHLO_TEST_OK" 的 CRYPTO 帧
    var resp_iter = FrameIterator.init(client_unprotect.payload);
    const f_ack = (try resp_iter.next()).?;
    switch (f_ack) {
        .ack => |af| {
            try testing.expectEqual(@as(u64, 0), af.largest_acknowledged);
        },
        else => unreachable,
    }

    const f_crypto = (try resp_iter.next()).?;
    switch (f_crypto) {
        .crypto => |cf| {
            try testing.expectEqualSlices(u8, "SHLO_TEST_OK", cf.data);
        },
        else => unreachable,
    }
}
