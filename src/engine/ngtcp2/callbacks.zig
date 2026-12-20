//! ngtcp2 C 回调与文件级辅助函数。
// ngtcp2 C 回调与文件级辅助函数；从 engine.zig 逐字迁出，仅调整可见性与模块别名。
const std = @import("std");
const trait = @import("../trait.zig");
const binding = @import("binding.zig");
const c = binding.c;
const crypto = @import("crypto.zig");
const cp = @import("../../crypto_provider.zig");
const conn_mod = @import("../../quic/connection.zig");
const Connection = conn_mod.Connection;
const stream_mod = @import("../../quic/stream.zig");
const Stream = stream_mod.Stream;
const http3_server = @import("../../http3/server.zig");
const Config = @import("../../config.zig").QuicConfig;
const engine_mod = @import("engine.zig");
const ConnectionContext = engine_mod.ConnectionContext;
const Ngtcp2Engine = engine_mod.Ngtcp2Engine;
const h3_support = @import("h3_support.zig");

/// PMTUD 探测载荷尺寸表（ngtcp2_settings.pmtud_probes）。必须是文件级常量：
/// ngtcp2 只在 settings 里保存指针，生命周期短于 conn 的栈数组会悬垂。
/// 实际探测上限另由本端/对端的 max_udp_payload_size 约束。
pub const PMTUD_PROBE_SIZES = [_]u16{ 1252, 1452, 1972, 4096, 8192 };

/// 单轮 TX 打包上界：一次 sendmmsg 最多带走的报文数（与底层 SHM 批量契约 64 对齐）。
pub const TX_PKT_BATCH = 64;
/// 单个 QUIC 数据报缓冲上限（沿用既有实现：每槽 1500 字节）。
pub const TX_PKT_SIZE = 1500;

/// 把攒好的一批报文一次性发出，返回实际发出数。
///
/// - sender 有批量接口（生产路径的 UdpTransport）→ 一次 sendmmsg；批量接口的契约是
///   "返回值即已投递数量"，未投递的部分由调用方当作 socket 不可写处理；
/// - 老 sender 只有 sendToAddr/sendTo → 逐个发送并保留错误语义：WouldBlock 收敛为
///   "短返回"（调用方判 blocked），其余错误原样上抛（调用方记账并把连接留在队列里）。
pub fn flushTxPackets(sender: anytype, dst: trait.RemoteAddr, bufs: []const []const u8) !usize {
    const SenderT = @TypeOf(sender);
    const SenderStruct = if (@typeInfo(SenderT) == .pointer) @typeInfo(SenderT).pointer.child else SenderT;
    if (comptime @hasDecl(SenderStruct, "sendmmsgBatch")) {
        var msgs: [TX_PKT_BATCH]SenderStruct.BatchMsg = undefined;
        for (bufs, 0..) |b, i| msgs[i] = .{ .data = b, .dst = dst };
        return sender.sendmmsgBatch(msgs[0..bufs.len]);
    }
    var sent: usize = 0;
    for (bufs) |b| {
        const res = if (@hasDecl(SenderStruct, "sendToAddr"))
            sender.sendToAddr(dst, b)
        else
            sender.sendTo(dst.ip, dst.port, b);
        _ = res catch |err| {
            if (err == error.WouldBlock) return sent;
            return err;
        };
        sent += 1;
    }
    return sent;
}

/// GOAWAY 里宣告的标识符（RFC 9114 §5.2）：已受理的最大客户端请求流 ID + 4，也就是
/// "下一个还没受理的客户端双向流"。一个都没受理过时宣告 0（规范明确允许），表示本连接
/// 没处理过任何请求，客户端可以放心把全部请求重试到别的连接。
pub fn goawayAdvertisedId(max_seen: i64) i64 {
    if (max_seen < 0) return 0;
    return max_seen + 4;
}

/// 解析失败分两类处置，混为一谈会造成误判：
///   - 数据还没收全（帧被分包切断、或 FIN 未到而 body 短于 content-length）
///     必须等下一轮 —— 新字节到达会重新标记该流，提前回 400 等于把合法请求打死；
///   - 流已 FIN 仍解析失败，或帧序/超限/伪头部缺失等结构性违例 —— 确定畸形，
///     立刻给终态，不能让对端干等到空闲超时。
/// 本函数不触碰引擎状态，故留在文件作用域（与同文件的 C 回调辅助函数一致）。
pub fn parseErrorIsIncomplete(err: anyerror, fin_received: bool) bool {
    if (fin_received) return false;
    return switch (err) {
        error.IncompleteFrame, error.UnexpectedEof, error.ContentLengthMismatch => true,
        else => false,
    };
}

// ============================================================================
// C 回调实现
// ============================================================================

/// 编码服务端 QUIC 传输参数（RFC 9000 §18.2）。
/// 每个参数为 ID varint + Length varint + Value bytes；参数 ID 与
/// original_dcid/initial_scid 等均由 ngtcp2 库端点编码器处理，避免手工编码错误。
fn encodeTransportParams(conn: *c.ngtcp2_conn, out: []u8) !usize {
    const n = c.ngtcp2_conn_encode_local_transport_params(conn, out.ptr, out.len);
    if (n < 0) return error.EncodeFailed;
    return @intCast(n);
}

fn extractClientTransportParams(ch_data: []const u8) ?[]const u8 {
    if (ch_data.len < 4) return null;
    if (ch_data[0] != 0x01) return null; // ClientHello
    var pos: usize = 4;
    if (ch_data.len < pos + 2 + 32 + 1) return null;
    pos += 2 + 32; // 跳过 legacy_version + random
    const sid_len = ch_data[pos];
    pos += 1 + sid_len;
    if (ch_data.len < pos + 2) return null;
    const cs_len = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
    pos += 2 + cs_len;
    if (ch_data.len < pos + 1) return null;
    const comp_len = ch_data[pos];
    pos += 1 + comp_len;
    if (ch_data.len < pos + 2) return null;
    const ext_total_len = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
    pos += 2;
    const ext_end = @min(ch_data.len, pos + ext_total_len);
    while (pos + 4 <= ext_end) {
        const ext_type = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, ch_data[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > ext_end) break;
        if (ext_type == 0x0039 or ext_type == 0xffa5) {
            return ch_data[pos .. pos + ext_len];
        }
        pos += ext_len;
    }
    return null;
}

const MAX_CLIENT_HELLO_BYTES = 16 * 1024;
const MAX_CLIENT_HANDSHAKE_BYTES = 16 * 1024;

const CryptoAppend = enum { appended, duplicate };

fn appendCryptoChunk(
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    max_bytes: usize,
    offset: u64,
    data: []const u8,
) (error{ InvalidCryptoOffset, CryptoBufferTooLarge } || std.mem.Allocator.Error)!CryptoAppend {
    const cur_len = buf.items.len;
    if (cur_len > max_bytes) return error.CryptoBufferTooLarge;
    const off = std.math.cast(usize, offset) orelse return error.InvalidCryptoOffset;
    if (off > cur_len) return error.InvalidCryptoOffset;
    var start: usize = 0;
    if (off < cur_len) {
        const overlap = cur_len - off;
        if (overlap >= data.len) return .duplicate;
        start = overlap;
    }
    const add = data[start..];
    if (add.len > max_bytes - cur_len) return error.CryptoBufferTooLarge;
    try buf.appendSlice(allocator, add);
    return .appended;
}

fn mapCryptoAppendError(err: anyerror) c_int {
    return switch (err) {
        error.InvalidCryptoOffset => c.NGTCP2_ERR_PROTO,
        error.CryptoBufferTooLarge => c.NGTCP2_ERR_CRYPTO,
        error.OutOfMemory => c.NGTCP2_ERR_NOMEM,
        else => c.NGTCP2_ERR_CRYPTO,
    };
}

/// recvCryptoDataCallback: 处理 TLS 握手加密数据
///
/// QUIC TLS 1.3 握手流程（RFC 9001 §4.2 + RFC 8446）：
///   1. INITIAL 级收到 ClientHello → 调用 TlsHandshakeProvider.processClientHello
///      产出 ServerFlight；提交 ServerHello 到 INITIAL、EE+Cert+CV+Finished 到 HANDSHAKE，
///      安装握手密钥。
///   2. HANDSHAKE 级收到客户端 Finished → 调用 processClientFinished 产出 1-RTT 密钥，
///      安装应用密钥并标记握手完成。
pub fn recvCryptoDataCallback(
    conn: ?*c.ngtcp2_conn,
    encryption_level: c.ngtcp2_encryption_level,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (conn == null or data == null or datalen == 0) return c.NGTCP2_ERR_CRYPTO;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CRYPTO));
    const engine = ctx.engine;
    const provider = engine.tls_handshake_provider orelse {
        engine.peer_log.h3_no_tls_provider.log(.err, "[H3_HANDSHAKE] recv_crypto_data: no tls provider (level={} len={})", .{ @as(u32, encryption_level), datalen });
        return c.NGTCP2_ERR_CRYPTO;
    };
    std.log.debug("[H3_HANDSHAKE] recv_crypto_data level={} offset={} len={}", .{ @as(u32, encryption_level), offset, datalen });

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_INITIAL) {
        // 缓冲 ClientHello（按 offset 拼接）
        if (ctx.ch_received) return 0;
        _ = appendCryptoChunk(&ctx.ch_buf, engine.allocator, MAX_CLIENT_HELLO_BYTES, offset, data[0..datalen]) catch |err| return mapCryptoAppendError(err);
        const ch_data = ctx.ch_buf.items;
        if (ch_data.len < 4) return 0;
        const ch_len = (@as(usize, ch_data[1]) << 16) | (@as(usize, ch_data[2]) << 8) | ch_data[3];
        if (ch_len > MAX_CLIENT_HELLO_BYTES - 4) return c.NGTCP2_ERR_CRYPTO;
        if (ch_data.len < 4 + ch_len) return 0; // 等待完整 ClientHello

        ctx.ch_received = true;

        // RFC 9000: 必须在 encodeTransportParams 之前将客户端传输参数传给 ngtcp2，
        // 以便 ngtcp2 确定协商版本 (chosen_version) 并正确设置本端传输参数中的版本协商信息。
        if (extractClientTransportParams(ch_data[0 .. 4 + ch_len])) |ctp| {
            const dec_rv = c.ngtcp2_conn_decode_and_set_remote_transport_params(conn.?, ctp.ptr, ctp.len);
            if (dec_rv != 0) {
                engine.peer_log.h3_tp_decode.log(.err, "[H3_HANDSHAKE] pre-decode client_transport_params failed: {}", .{dec_rv});
            }
        }

        // 确保本端传输参数包含 initial_scid（RFC 9000 §18.2）
        const local_params_ptr = c.ngtcp2_conn_get_local_transport_params2(conn.?);
        var cur_params = local_params_ptr.*;
        cur_params.initial_scid.datalen = ctx.server_scid.len;
        @memcpy(cur_params.initial_scid.data[0..ctx.server_scid.len], ctx.server_scid.data[0..ctx.server_scid.len]);
        cur_params.initial_scid_present = 1;
        const set_tp_rv = c.ngtcp2_conn_set_local_transport_params(conn.?, &cur_params);
        if (set_tp_rv != 0) {
            engine.peer_log.h3_set_local_tp.log(.err, "[H3_HANDSHAKE] set_local_transport_params failed: {}", .{set_tp_rv});
        }

        // 编码服务端 QUIC 传输参数（RFC 9000 §18.2）
        var tp_buf: [256]u8 = undefined;
        const tp_len = encodeTransportParams(conn.?, &tp_buf) catch {
            engine.peer_log.h3_encode_tp.log(.err, "[H3_HANDSHAKE] encodeTransportParams failed", .{});
            return c.NGTCP2_ERR_CRYPTO;
        };

        // 调用提供者构建 ServerFlight
        var flight = provider.processClientHello(engine.allocator, ch_data[0 .. 4 + ch_len], tp_buf[0..tp_len]) catch {
            engine.peer_log.h3_client_hello.log(.err, "[H3_HANDSHAKE] processClientHello failed", .{});
            return c.NGTCP2_ERR_CRYPTO;
        };
        std.log.debug("[H3_HANDSHAKE] server_hello len={} hex={any}", .{ flight.server_hello.len, flight.server_hello });
        std.log.debug("[H3_HANDSHAKE] flight len={} hex_head={any}", .{ flight.handshake_flight.len, flight.handshake_flight[0..@min(flight.handshake_flight.len, 40)] });
        defer provider.freeFlight(engine.allocator, &flight);
        ctx.handshake_state = flight.state;
        flight.state = null; // 将所有权转移给 ctx.handshake_state，避免 defer freeFlight 提前释放

        // 若前置未匹配到，再次尝试从 flight 解码客户端传输参数
        if (flight.client_transport_params) |ctp| {
            _ = c.ngtcp2_conn_decode_and_set_remote_transport_params(conn.?, ctp.ptr, ctp.len);
        }

        // 提交 ServerHello 到 INITIAL 级 CRYPTO 流
        if (flight.server_hello.len > 0) {
            const rv = c.ngtcp2_conn_submit_crypto_data(
                conn.?,
                c.NGTCP2_ENCRYPTION_LEVEL_INITIAL,
                flight.server_hello.ptr,
                flight.server_hello.len,
            );
            if (rv != 0) return rv;
        }

        // 安装握手密钥（rx=客户端方向 c hs traffic，tx=服务端方向 s hs traffic）
        // 按 flight.cipher_suite 分派 AEAD 算法与密钥/HP 有效长度；数组容量固定 32B，
        // 有效字节数由套件决定（AES-128 → 16B，AES-256/ChaCha20 → 32B）。
        const hs_key_len = flight.cipher_suite.keyLen();
        const hs_hp_len = flight.cipher_suite.hpKeyLen();
        const hs_algo = flight.cipher_suite.aeadAlgorithm();
        const rx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, flight.hs_rx_key[0..hs_key_len], false, hs_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const rx_hp = crypto.createHpCtx(engine.crypto_provider, flight.hs_rx_hp[0..hs_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, flight.hs_tx_key[0..hs_key_len], true, hs_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_hp = crypto.createHpCtx(engine.crypto_provider, flight.hs_tx_hp[0..hs_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        ctx.cipher_suite = flight.cipher_suite;

        const rv1 = c.ngtcp2_conn_install_rx_handshake_key(conn.?, &rx_aead, &flight.hs_rx_iv, flight.hs_rx_iv.len, &rx_hp);
        if (rv1 != 0) return rv1;
        const rv2 = c.ngtcp2_conn_install_tx_handshake_key(conn.?, &tx_aead, &flight.hs_tx_iv, flight.hs_tx_iv.len, &tx_hp);
        if (rv2 != 0) return rv2;
        ctx.handshake_keys_installed = true;

        // 0-RTT：TLS 提供者接受早期数据时安装 0-RTT 接收密钥，ngtcp2 才能解密
        // 后续 0-RTT 长头报文并回调 recv_stream_data（RFC 9001 §4.6）。
        if (flight.early_data_accepted) {
            const early_algo = flight.cipher_suite.aeadAlgorithm();
            const early_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, flight.early_rx_key[0..flight.cipher_suite.keyLen()], false, early_algo) orelse return c.NGTCP2_ERR_CRYPTO;
            const early_hp = crypto.createHpCtx(engine.crypto_provider, flight.early_rx_hp[0..flight.cipher_suite.hpKeyLen()]) orelse return c.NGTCP2_ERR_CRYPTO;
            c.ngtcp2_conn_set_0rtt_crypto_ctx(conn.?, &engine_mod.global_initial_crypto_ctx);
            const early_rv = c.ngtcp2_conn_install_0rtt_key(conn.?, &early_aead, &flight.early_rx_iv, flight.early_rx_iv.len, &early_hp);
            if (early_rv != 0) return early_rv;
            ctx.early_data_accepted = true;
        }
        flight.secureClear(); // 密钥已安装到 ngtcp2，清零本地副本防止泄露

        // 提交 EE + Cert + CV + Finished 到 HANDSHAKE 级 CRYPTO 流
        if (flight.handshake_flight.len > 0) {
            const rv = c.ngtcp2_conn_submit_crypto_data(
                conn.?,
                c.NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE,
                flight.handshake_flight.ptr,
                flight.handshake_flight.len,
            );
            std.log.debug("[H3_HANDSHAKE] install keys rv1={} rv2={}, submit handshake flight len={} rv={}", .{ rv1, rv2, flight.handshake_flight.len, rv });
            if (rv != 0) return rv;
        }
        // ClientHello 已完全消费并派生握手密钥，释放缓冲节省内存
        ctx.ch_buf.deinit(engine.allocator);
        ctx.ch_buf = .{ .items = &.{}, .capacity = 0 };
        return 0;
    }

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE) {
        if (ctx.handshake_complete) return 0;
        // 缓冲客户端 Finished（应包含完整 0x14 消息）
        _ = appendCryptoChunk(&ctx.client_finished_buf, engine.allocator, MAX_CLIENT_HANDSHAKE_BYTES, offset, data[0..datalen]) catch |err| return mapCryptoAppendError(err);
        const fin = ctx.client_finished_buf.items;
        if (fin.len < 4) return 0;
        const fin_len = (@as(usize, fin[1]) << 16) | (@as(usize, fin[2]) << 8) | fin[3];
        if (fin_len > MAX_CLIENT_HANDSHAKE_BYTES - 4) return c.NGTCP2_ERR_CRYPTO;
        if (fin.len < 4 + fin_len) return 0; // 等待完整 Finished

        const state = ctx.handshake_state orelse return c.NGTCP2_ERR_CRYPTO;
        var secrets = provider.processClientFinished(engine.allocator, state, fin[0 .. 4 + fin_len]) catch return c.NGTCP2_ERR_CRYPTO;
        defer provider.freeSecrets(engine.allocator, &secrets);

        // 安装 1-RTT 应用密钥（按 secrets.cipher_suite 分派；数组容量 32B，有效长度按套件切）
        const ap_key_len = secrets.cipher_suite.keyLen();
        const ap_hp_len = secrets.cipher_suite.hpKeyLen();
        const ap_algo = secrets.cipher_suite.aeadAlgorithm();
        const ap_sec_len = secrets.cipher_suite.secretLen();
        const rx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, secrets.app_rx_key[0..ap_key_len], false, ap_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const rx_hp = crypto.createHpCtx(engine.crypto_provider, secrets.app_rx_hp[0..ap_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_aead = crypto.createAeadCtxAlgo(engine.crypto_provider, secrets.app_tx_key[0..ap_key_len], true, ap_algo) orelse return c.NGTCP2_ERR_CRYPTO;
        const tx_hp = crypto.createHpCtx(engine.crypto_provider, secrets.app_tx_hp[0..ap_hp_len]) orelse return c.NGTCP2_ERR_CRYPTO;
        ctx.cipher_suite = secrets.cipher_suite;

        const rv1 = c.ngtcp2_conn_install_rx_key(conn.?, &secrets.app_rx_secret, ap_sec_len, &rx_aead, &secrets.app_rx_iv, secrets.app_rx_iv.len, &rx_hp);
        if (rv1 != 0) return rv1;
        const rv2 = c.ngtcp2_conn_install_tx_key(conn.?, &secrets.app_tx_secret, ap_sec_len, &tx_aead, &secrets.app_tx_iv, secrets.app_tx_iv.len, &tx_hp);
        if (rv2 != 0) return rv2;

        if (secrets.new_session_ticket.len > 0) {
            const trv = c.ngtcp2_conn_submit_crypto_data(
                conn.?,
                c.NGTCP2_ENCRYPTION_LEVEL_1RTT,
                secrets.new_session_ticket.ptr,
                secrets.new_session_ticket.len,
            );
            if (trv != 0) return trv;
        }
        secrets.secureClear(); // 密钥已安装到 ngtcp2，清零本地副本防止泄露

        ctx.handshake_complete = true;
        if (ctx.quic_conn) |qc| {
            qc.state = .established;
        }
        c.ngtcp2_conn_tls_handshake_completed(conn.?);
        // 客户端 Finished 已消费，握手全部完成，释放 Finished 缓冲节省内存
        ctx.client_finished_buf.deinit(engine.allocator);
        ctx.client_finished_buf = .{ .items = &.{}, .capacity = 0 };
        return 0;
    }

    if (encryption_level == c.NGTCP2_ENCRYPTION_LEVEL_1RTT) {
        return c.NGTCP2_ERR_CRYPTO;
    }

    return 0;
}

pub fn streamOpenCallback(conn: ?*c.ngtcp2_conn, stream_id: i64, user_data: ?*anyopaque) callconv(.c) c_int {
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        const s = qc.getOrCreateStream(stream_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        if (conn) |c_conn| {
            _ = c.ngtcp2_conn_set_stream_user_data(c_conn, stream_id, s);
        }
    }
    return 0;
}

pub fn streamResetCallback(
    conn: ?*c.ngtcp2_conn,
    stream_id: i64,
    final_size: u64,
    app_error_code: u64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = final_size;
    _ = app_error_code;
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.peer_ctrl_stream_id != null and ctx.peer_ctrl_stream_id.? == stream_id) {
        ctx.h3_control_error = true;
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (ctx.quic_conn) |qc| {
        const s: ?*Stream = if (stream_user_data) |sud|
            @ptrCast(@alignCast(sud))
        else
            qc.getStream(stream_id);
        if (s) |st| {
            st.reset_received = true;
            st.state = .reset;
            if (st.h3_tunnel) {
                st.h3_tunnel = false;
                st.h3_tun_ended = true;
                h3_support.notifyTunnelReset(ctx, stream_id);
            }
        }
    }
    return 0;
}

pub fn streamCloseCallback(
    conn: ?*c.ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    app_error_code: u64,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = flags;
    _ = app_error_code;
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    _ = ctx.stream_priorities.remove(stream_id);
    while (true) {
        var stale_push_id: ?u64 = null;
        var push_it = ctx.push_stream_ids.iterator();
        while (push_it.next()) |entry| {
            if (entry.value_ptr.* == stream_id) {
                stale_push_id = entry.key_ptr.*;
                break;
            }
        }
        const pid = stale_push_id orelse break;
        _ = ctx.push_stream_ids.remove(pid);
        _ = ctx.push_priorities.remove(pid);
    }
    if (ctx.quic_conn) |qc| {
        const s: ?*Stream = if (stream_user_data) |sud|
            @ptrCast(@alignCast(sud))
        else
            qc.getStream(stream_id);
        if (s) |st| {
            st.state = .closed;
            qc.markStreamClosed(stream_id);
        }
    }
    if (conn) |c_conn| {
        if ((stream_id & 0x03) == 0) {
            c.ngtcp2_conn_extend_max_streams_bidi(c_conn, 1);
        } else if ((stream_id & 0x03) == 0x02) {
            c.ngtcp2_conn_extend_max_streams_uni(c_conn, 1);
        }
    }
    return 0;
}

/// 打开一条本端单向流并写入 H3 流类型字节；失败返回 false（调用方下轮重试）。
pub fn openUniStreamWithType(qc: *Connection, ctx: *ConnectionContext, type_byte: u8) bool {
    var stream_id: i64 = 0;
    if (c.ngtcp2_conn_open_uni_stream(ctx.conn, &stream_id, null) != 0) return false;
    const s = qc.getOrCreateStream(stream_id) catch return false;
    _ = c.ngtcp2_conn_set_stream_user_data(ctx.conn, stream_id, s);
    // 本端发起的流不会被本端接收，标记仅为语义一致
    s.h3_uni_type = type_byte;
    s.h3_drop_rx = true;
    _ = s.write(&[_]u8{type_byte}) catch return false;
    qc.markStreamTxPending(stream_id);
    return true;
}

/// 回补流控额度：本端已消费（含主动丢弃）datalen 字节，允许对端继续发送。
/// 丢弃协议类单向流载荷时必须调用，否则对端会被本端 MAX_STREAM_DATA/MAX_DATA 卡住。
inline fn creditRxFlowControl(conn: ?*c.ngtcp2_conn, datalen: usize, stream_id: i64) void {
    if (conn) |c_conn| {
        c.ngtcp2_conn_extend_max_offset(c_conn, datalen);
        _ = c.ngtcp2_conn_extend_max_stream_offset(c_conn, stream_id, datalen);
    }
}

pub fn recvStreamDataCallback(
    conn: ?*c.ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    offset: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (user_data == null) return 0;
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data));
    if (ctx.quic_conn) |qc| {
        const stream: *Stream = if (stream_user_data) |sud|
            @ptrCast(@alignCast(sud))
        else blk: {
            const s = qc.getOrCreateStream(stream_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            if (conn) |c_conn| {
                _ = c.ngtcp2_conn_set_stream_user_data(c_conn, stream_id, s);
            }
            break :blk s;
        };
        const fin = (flags & c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
        if (data != null and datalen > 0) {
            const slice = data[0..datalen];
            // RFC 9114 §7.2.7：单向流首字节是流类型，其载荷都属于协议内部而非应用层。
            // 旧实现把 0x02 判成 QPACK 编码器流后建了一张没有任何解码器引用的动态表
            // （本端已宣告 capacity=0，对端也不会发插入指令），其余单向流数据则一律
            // 进重组缓冲 —— 纯内存滞留且无人消费。现按类型裁决：
            //   0x00 对端控制流 → 只吃到 SETTINGS，解析完成即释放缓冲并停止缓存
            //   0x01/0x02/0x03 及未知类型 → 直接丢弃（仍回补流控，避免对端被卡死）
            if ((stream_id & 0x02) != 0) {
                if (stream.h3_uni_type == 0xFF) {
                    if (offset != 0) {
                        // 类型字节（offset 0）未到：不缓存后序数据，等重传补齐
                        creditRxFlowControl(conn, datalen, stream_id);
                        return 0;
                    }
                    stream.h3_uni_type = slice[0];
                    if (slice[0] == 0x00) {
                        if (ctx.peer_ctrl_stream_id == null) {
                            ctx.peer_ctrl_stream_id = stream_id;
                        } else if (ctx.peer_ctrl_stream_id.? != stream_id) {
                            stream.h3_drop_rx = true;
                            ctx.h3_control_error = true;
                        }
                    } else {
                        stream.h3_drop_rx = true;
                    }
                }
                if (stream.h3_drop_rx) {
                    creditRxFlowControl(conn, datalen, stream_id);
                    if (ctx.h3_control_error) return c.NGTCP2_ERR_CALLBACK_FAILURE;
                    return 0;
                }
                stream.ingestRxDataAtOffset(offset, slice, fin) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
                creditRxFlowControl(conn, datalen, stream_id);
                if (stream.h3_uni_type == 0x00) {
                    h3_support.consumeControlStream(ctx, stream_id, stream);
                    if (ctx.h3_control_error) return c.NGTCP2_ERR_CALLBACK_FAILURE;
                    if (fin) {
                        ctx.h3_control_error = true;
                        return c.NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                }
                return 0;
            }
            stream.ingestRxDataAtOffset(offset, slice, fin) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            creditRxFlowControl(conn, datalen, stream_id);
        } else if (fin) {
            stream.ingestRxDataAtOffset(offset, &[_]u8{}, true) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            // RFC 9114 §7.2.7：纯 FIN（无载荷）关闭控制流同样是 H3_CLOSED_CRITICAL_STREAM。
            if ((stream_id & 0x02) != 0 and
                (stream.h3_uni_type == 0x00 or (ctx.peer_ctrl_stream_id != null and ctx.peer_ctrl_stream_id.? == stream_id)))
            {
                ctx.h3_control_error = true;
                return c.NGTCP2_ERR_CALLBACK_FAILURE;
            }
        }
        // L-4: 标记特定流有待解析的 H3 请求数据，避免 processConnectionHttp3Streams 全量遍历
        // 仅对客户端发起的双向流 (stream_id & 0x03 == 0) 标记，过滤控制流/QPACK 流
        if ((stream_id & 0x03) == 0) {
            if (stream_id > ctx.max_client_request_id) ctx.max_client_request_id = stream_id;
            qc.markH3StreamPending(stream_id);
        }
        // 连接级不需要再排一次 H3 队列：onPacketIngest 在收下这个报文后立刻
        // processConnectionHttp3Streams(ctx)，流级 h3_pending_streams 已足够。
    }
    return 0;
}

pub fn randCallback(
    dest: [*c]u8,
    destlen: usize,
    rand_ctx: [*c]const c.ngtcp2_rand_ctx,
) callconv(.c) void {
    _ = rand_ctx;
    _ = cp.fillRandomBestEffort(dest[0..destlen]);
}

pub fn getNewConnectionIdCallback(
    conn: ?*c.ngtcp2_conn,
    cid: ?*c.ngtcp2_cid,
    token: [*c]u8,
    cidlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    if (cid) |c_cid| {
        // 发放 CID 的长度上限由 QuicConfig.max_connection_id_length 决定
        // （RFC 9000 §5.1.1 允许 1..=20；validate 已保证区间）。此前此处硬编码 8，
        // 配置字段完全无人读取。
        const cap: usize = if (user_data) |ud| blk: {
            const cctx: *ConnectionContext = @ptrCast(@alignCast(ud));
            break :blk @as(usize, cctx.engine.config.max_connection_id_length);
        } else 8;
        const actual_len = @min(@min(cidlen, cap), 20);
        c_cid.datalen = @intCast(actual_len);
        cp.fillRandom(c_cid.data[0..actual_len]) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        if (actual_len > 0 and user_data != null) {
            const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data.?));
            c_cid.data[0] = ctx.engine.config.worker_id;
        }
        if (user_data) |ud| {
            const ctx: *ConnectionContext = @ptrCast(@alignCast(ud));
            const new_conn_id = trait.ConnectionId.init(c_cid.data[0..actual_len]);
            ctx.engine.connections.put(new_conn_id, ctx) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            ctx.secondary_cids.append(ctx.engine.allocator, new_conn_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    cp.fillRandom(token[0..c.NGTCP2_STATELESS_RESET_TOKENLEN]) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

pub fn getPathChallengeDataCallback(
    conn: ?*c.ngtcp2_conn,
    data: [*c]u8,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = user_data;
    cp.fillRandom(data[0..c.NGTCP2_PATH_CHALLENGE_DATALEN]) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

// 熵读取统一收敛到 cp.fillRandom / cp.fillRandomBestEffort：
// 可返回错误码的回调（get_new_connection_id / get_path_challenge_data）用前者并按
// NGTCP2_ERR_CALLBACK_FAILURE 处理；rand 回调签名是 void，只能用后者（降级 + 记日志）。
// 旧实现在这里 @panic —— panic 穿过 ngtcp2 的 C 栈帧会直接 abort 整个进程。

/// ngtcp2 协议层日志开关：仅在显式设置环境变量 ZLQUIC_NGTCP2_LOG 时打开。
/// 结果只算一次（首次调用 getenv 后即缓存），热路径不重复读环境。
var ngtcp2_log_enabled_cached: ?bool = null;

fn ngtcp2LogEnabled() bool {
    if (ngtcp2_log_enabled_cached) |v| return v;
    const v = std.c.getenv("ZLQUIC_NGTCP2_LOG") != null;
    ngtcp2_log_enabled_cached = v;
    return v;
}

/// 通过泛型 sender 尽力发送一个数据报：优先 sendToAddr（v4/v6 通用），
/// 老 sender 回退 v4 sendTo。返回 false 表示未发出（含 WouldBlock）。
pub fn senderSendTo(sender: anytype, addr: trait.RemoteAddr, data: []const u8) bool {
    const SenderT = @TypeOf(sender);
    const SenderStruct = if (@typeInfo(SenderT) == .pointer) @typeInfo(SenderT).pointer.child else SenderT;
    const has_addr = @hasDecl(SenderStruct, "sendToAddr");
    const res = if (has_addr)
        sender.sendToAddr(addr, data)
    else
        sender.sendTo(addr.ip, addr.port, data);
    if (res) |_| {
        return true;
    } else |err| {
        std.log.debug("[QUIC_SEND_FAIL] ip=0x{x} port={} len={d}: {any}", .{ addr.ip, addr.port, data.len, err });
        return false;
    }
}

/// 把 QuicConfig 映射到 ngtcp2 settings / transport_params。
///
/// 服务端与客户端共用同一份映射，消除历史上"两条路径各写一遍、字段漂移"
/// （例如客户端从未设置 ack_thresh）。仅接收需要按对端/按连接覆盖的字段之外
/// 的全部配置，可被单元测试直接断言，不需要建立真实连接。
///
/// - `reset_token`：本端发放的 Stateless Reset token（RFC 9000 §10.3 / §18.2）；
///   传 null 表示不宣告（enable_stateless_reset=false）。
pub fn applyConfig(
    cfg: Config,
    settings: *c.ngtcp2_settings,
    params: *c.ngtcp2_transport_params,
    reset_token: ?[c.NGTCP2_STATELESS_RESET_TOKENLEN]u8,
) void {
    // ============================================================================
    // settings（本端协议栈行为）
    // ============================================================================
    // 协议层日志默认关闭（ngtcp2 每个事件都打一行，压测路径下会淹没日志），
    // 需要时设 ZLQUIC_NGTCP2_LOG=1 打开——联调期定位帧序/错误码的关键手段。
    settings.log_printf = if (ngtcp2LogEnabled()) c.zlquic_ngtcp2_log_printf else null;
    settings.handshake_timeout = cfg.handshake_timeout_ms * std.time.ns_per_ms;
    settings.initial_rtt = cfg.initial_rtt_ms * std.time.ns_per_ms;
    settings.ack_thresh = cfg.ack_frequency;
    // 接收侧流控窗口自动收敛上限（ngtcp2 语义：max_window 是流控窗口而非拥塞窗口）
    settings.max_window = cfg.initial_max_data;
    settings.max_stream_window = cfg.initial_max_stream_data_bidi_remote;
    settings.max_tx_udp_payload_size = cfg.initial_ptu;
    settings.cc_algo = switch (cfg.congestion_control) {
        .cubic => c.NGTCP2_CC_ALGO_CUBIC,
        .reno => c.NGTCP2_CC_ALGO_RENO,
        // ngtcp2 库仅内置 BBRv1；bbr2/bbr3 是 native 引擎独有实现，
        // hybrid 引擎下回退 BBRv1（与 TCP 侧 zlink BBR2 的独立实现相对应）。
        .bbr, .bbr2, .bbr3 => c.NGTCP2_CC_ALGO_BBR,
    };
    // PMTUD：ngtcp2 需要显式探测列表，关闭时把 no_pmtud 显式置 1，
    // 避免"默认开启但没有探测表"这一语义含糊的中间态。
    if (cfg.enable_pmtud) {
        settings.no_pmtud = 0;
        settings.pmtud_probes = &PMTUD_PROBE_SIZES;
        settings.pmtud_probeslen = PMTUD_PROBE_SIZES.len;
    } else {
        settings.no_pmtud = 1;
        settings.pmtud_probes = null;
        settings.pmtud_probeslen = 0;
    }

    // ============================================================================
    // transport parameters（宣告给对端）
    // ============================================================================
    params.initial_max_streams_bidi = cfg.max_streams_bidi;
    params.initial_max_streams_uni = cfg.max_streams_uni;
    params.initial_max_stream_data_bidi_local = cfg.initial_max_stream_data_bidi_local;
    params.initial_max_stream_data_bidi_remote = cfg.initial_max_stream_data_bidi_remote;
    params.initial_max_stream_data_uni = cfg.initial_max_stream_data_uni;
    params.initial_max_data = cfg.initial_max_data;
    params.max_idle_timeout = cfg.idle_timeout_ms * std.time.ns_per_ms;
    // RFC 9000 §18.2：active_connection_id_limit 最小 2（validate 已保证）
    params.active_connection_id_limit = cfg.active_connection_id_limit;
    params.max_ack_delay = cfg.max_ack_delay_ms * std.time.ns_per_ms;
    params.ack_delay_exponent = cfg.ack_delay_exponent;
    // 本端愿意接收的 UDP 载荷上限用 max_ptu（此前误用 initial_ptu，等于主动
    // 要求对端永不分片到 Jumbo）；发送上限仍由 settings.max_tx_udp_payload_size 决定。
    params.max_udp_payload_size = cfg.max_ptu;
    // RFC 9000 §9：不允许主动迁移时在 TP 中置 disable_active_migration。
    params.disable_active_migration = if (cfg.enable_connection_migration) 0 else 1;
    if (reset_token) |t| {
        params.stateless_reset_token = t;
        params.stateless_reset_token_present = 1;
    } else {
        params.stateless_reset_token_present = 0;
    }
    // 注意：不宣告 max_datagram_frame_size。RFC 9221 DATAGRAM 需要
    // recv_datagram/send_datagram 回调与写接口，本引擎全部未实现；宣告能力大于
    // 实现能力会让对端合法地发出我们无法处理的帧。
}

pub fn nanoTimestamp() c.ngtcp2_tstamp {
    var ts: std.c.timespec = undefined;
    if (std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts) == 0) {
        return @intCast(@as(i64, ts.sec) * 1_000_000_000 + ts.nsec);
    }
    return 0;
}

/// updateKeyCallback: 处理 1-RTT 密钥轮换（RFC 9001 §6）
pub fn updateKeyCallback(
    conn: ?*c.ngtcp2_conn,
    rx_secret: [*c]u8,
    tx_secret: [*c]u8,
    rx_aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    rx_iv: [*c]u8,
    tx_aead_ctx: [*c]c.ngtcp2_crypto_aead_ctx,
    tx_iv: [*c]u8,
    current_rx_secret: [*c]const u8,
    current_tx_secret: [*c]const u8,
    secretlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    // 通过 user_data 获取 engine 实例的 crypto_provider，避免依赖全局变量
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CALLBACK_FAILURE));
    const provider = ctx.engine.crypto_provider;
    // secretlen 允许 {32, 48}：SHA-256 套件（AES-128-GCM/ChaCha20-Poly1305）= 32，SHA-384 套件（AES-256-GCM）= 48。
    // 数组容量按最大长度 48B 预留；实际使用切片 [0..secretlen] 与 ctx.cipher_suite.secretLen() 对齐。
    if (rx_secret == null or tx_secret == null or current_rx_secret == null or current_tx_secret == null) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (secretlen != 32 and secretlen != 48) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (secretlen != ctx.cipher_suite.secretLen()) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    const suite = ctx.cipher_suite;
    const hash = suite.hashAlgorithm();
    const key_len = suite.keyLen();

    const cur_rx_sec = current_rx_secret[0..secretlen];
    const cur_tx_sec = current_tx_secret[0..secretlen];
    const new_rx_sec = rx_secret[0..secretlen];
    const new_tx_sec = tx_secret[0..secretlen];

    // RFC 9001 §6.1：Next Secrets = HKDF-Expand-Label(secret, "quic ku", "", Hash.length)
    cp.hkdfExpandLabelWithHash(provider, new_rx_sec, cur_rx_sec, "quic ku", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    cp.hkdfExpandLabelWithHash(provider, new_tx_sec, cur_tx_sec, "quic ku", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 派生新的 Key 与 IV（数组容量 32B 覆盖最长 key；实际按 key_len 切片写入）
    var new_rx_key: [32]u8 = undefined;
    var new_tx_key: [32]u8 = undefined;
    cp.hkdfExpandLabelWithHash(provider, new_rx_key[0..key_len], new_rx_sec, "quic key", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    cp.hkdfExpandLabelWithHash(provider, new_tx_key[0..key_len], new_tx_sec, "quic key", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;

    if (rx_iv != null) {
        cp.hkdfExpandLabelWithHash(provider, rx_iv[0..cp.IV_LEN], new_rx_sec, "quic iv", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (tx_iv != null) {
        cp.hkdfExpandLabelWithHash(provider, tx_iv[0..cp.IV_LEN], new_tx_sec, "quic iv", "", hash) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }

    var new_rx_wrap: ?c.ngtcp2_crypto_aead_ctx = null;
    if (rx_aead_ctx != null) {
        new_rx_wrap = crypto.createAeadCtxAlgo(provider, new_rx_key[0..key_len], false, suite.aeadAlgorithm()) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    var new_tx_wrap: ?c.ngtcp2_crypto_aead_ctx = null;
    if (tx_aead_ctx != null) {
        new_tx_wrap = crypto.createAeadCtxAlgo(provider, new_tx_key[0..key_len], true, suite.aeadAlgorithm()) orelse {
            if (new_rx_wrap) |*wrap| {
                crypto.deleteCryptoAeadCtxCallback(null, wrap, null);
            }
            return c.NGTCP2_ERR_CALLBACK_FAILURE;
        };
    }

    if (rx_aead_ctx != null and new_rx_wrap != null) {
        rx_aead_ctx.* = new_rx_wrap.?;
    }
    if (tx_aead_ctx != null and new_tx_wrap != null) {
        tx_aead_ctx.* = new_tx_wrap.?;
    }

    // P2-4: 安全清零栈上的密钥材料，防止内存残留泄露
    @memset(&new_rx_key, 0);
    @memset(&new_tx_key, 0);

    return 0;
}

/// version_negotiation：ngtcp2 要求本回调为协商出的新版本安装新的 Initial 密钥
/// （ngtcp2_conn_install_vneg_initial_key）。本引擎只以 NGTCP2_PROTO_VER_V1 建连、
/// 也未宣告 available_versions，不存在合法触发路径；一旦真的触发，说明对端在要求
/// 版本协商，而我们无法提供对应密钥——继续返回 0 会带着错误密钥跑下去（连接静默损坏）。
/// 因此这里 fail-closed：把错误抛回 ngtcp2，由 read_pkt 的错误分类销毁连接。
pub fn versionNegotiationCallback(
    conn: ?*c.ngtcp2_conn,
    version: u32,
    client_dcid: [*c]const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = client_dcid;
    // user_data 恒为 createConnectionCtx 交给 ngtcp2_conn_server_new 的 ConnectionContext；
    // 为 null 时（本引擎不可能出现）只丢日志，返回值仍与既有一致。
    const eng: ?*Ngtcp2Engine = if (user_data) |ud| @as(*ConnectionContext, @ptrCast(@alignCast(ud))).engine else null;
    if (eng) |e| e.peer_log.version_unsupported.log(.warn, "[QUIC_VERSION_NEGOTIATION_UNSUPPORTED] 对端请求版本 0x{x}，本引擎只支持 v1，拒绝并终止该连接", .{version});
    return c.NGTCP2_ERR_CALLBACK_FAILURE;
}

/// handshake_completed：握手完成的权威时点。
/// 状态跃迁原本只写在 TLS flight 处理路径里（recv_crypto_data 内），客户端/异常路径
/// 容易漏；这里以 ngtcp2 的判定为准再兜一次，保证 quic_conn.state 一定进入 established。
pub fn handshakeCompletedCallback(conn: ?*c.ngtcp2_conn, user_data: ?*anyopaque) callconv(.c) c_int {
    _ = conn;
    if (user_data) |ud| {
        const ctx: *ConnectionContext = @ptrCast(@alignCast(ud));
        if (ctx.quic_conn) |qc| {
            if (qc.state != .established and qc.state != .closing and qc.state != .draining and qc.state != .closed) {
                qc.state = .established;
            }
        }
        ctx.handshake_complete = true;
    }
    return 0;
}

/// recv_stateless_reset：本端在已登记的连接上收到对端发来的 Stateless Reset
/// （token 与 ngtcp2 记录的发放值匹配）。这是一次"对端已丢弃该连接"的确定信号，
/// 必须显式失败让上层销毁连接，而不是继续 PTO 重传。
pub fn recvStatelessResetCallback(
    conn: ?*c.ngtcp2_conn,
    sr: [*c]const c.ngtcp2_pkt_stateless_reset,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    _ = sr;
    if (user_data) |ud| {
        const ctx: *ConnectionContext = @ptrCast(@alignCast(ud));
        ctx.engine.counters.stateless_reset_recv +|= 1;
        ctx.engine.peer_log.stateless_reset_recv.log(.warn, "[QUIC_RECV_STATELESS_RESET] 对端已复位本连接 cid={any}", .{ctx.cid});
    }
    return c.NGTCP2_ERR_CALLBACK_FAILURE;
}

pub fn removeConnectionIdCallback(
    conn: ?*c.ngtcp2_conn,
    cid: [*c]const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    _ = conn;
    if (cid != null and user_data != null) {
        const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data.?));
        const rem_cid = trait.ConnectionId.init(cid.*.data[0..cid.*.datalen]);
        _ = ctx.engine.connections.remove(rem_cid);
    }
    return 0;
}

/// recvClientInitialCallback: 处理 Client Initial 报文
///
/// 通过 CryptoProvider 接口派生 Initial Secrets 并安装到 ngtcp2。
pub fn recvClientInitialCallback(
    conn: ?*c.ngtcp2_conn,
    dcid: ?*const c.ngtcp2_cid,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    std.log.debug("[RECV_INITIAL_CALLBACK] enter conn={any} dcid={any}", .{ conn != null, dcid != null });
    if (conn == null or dcid == null) return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 通过 user_data 获取 engine 实例的 crypto_provider，避免依赖全局变量
    const ctx: *ConnectionContext = @ptrCast(@alignCast(user_data orelse return c.NGTCP2_ERR_CALLBACK_FAILURE));
    const provider = ctx.engine.crypto_provider;
    const cid_ptr = dcid.?;
    const cid_slice = cid_ptr.*.data[0..cid_ptr.*.datalen];

    // 通过 CryptoProvider 派生 Initial Secrets
    var sec = cp.deriveInitialSecrets(provider, cid_slice) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    // P1-7: InitialSecrets 含敏感密钥材料，使用后安全清零防止栈残留
    defer sec.secureClear();

    // 通过 CryptoProvider 创建 AEAD 和 HP 上下文
    const rx_aead_wrap = crypto.createAeadCtx(provider, sec.client_key[0..], false) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const tx_aead_wrap = crypto.createAeadCtx(provider, sec.server_key[0..], true) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const rx_hp_wrap = crypto.createHpCtx(provider, sec.client_hp[0..]) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
    const tx_hp_wrap = crypto.createHpCtx(provider, sec.server_hp[0..]) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;

    // 必须设置 initial 和 handshake crypto ctx，提供 AEAD max_overhead (16 字节)，避免断言失败
    c.ngtcp2_conn_set_initial_crypto_ctx(conn.?, &engine_mod.global_initial_crypto_ctx);
    c.ngtcp2_conn_set_crypto_ctx(conn.?, &engine_mod.global_initial_crypto_ctx);

    const rv = c.ngtcp2_conn_install_initial_key(
        conn.?,
        &rx_aead_wrap,
        &sec.client_iv,
        &rx_hp_wrap,
        &tx_aead_wrap,
        &sec.server_iv,
        &tx_hp_wrap,
        cp.IV_LEN,
    );
    std.log.debug("[RECV_INITIAL] install_initial_key rv={}", .{rv});
    return rv;
}

test "ngtcp2 callbacks: crypto chunk append handles overlap, gaps and caps" {
    const testing = std.testing;
    const a = testing.allocator;
    var buf: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer buf.deinit(a);

    try testing.expectEqual(CryptoAppend.appended, try appendCryptoChunk(&buf, a, 8, 0, "abc"));
    try testing.expectEqual(CryptoAppend.appended, try appendCryptoChunk(&buf, a, 8, 1, "bcXY"));
    try testing.expectEqualStrings("abcXY", buf.items);
    try testing.expectEqual(CryptoAppend.duplicate, try appendCryptoChunk(&buf, a, 8, 0, "ab"));
    try testing.expectError(error.InvalidCryptoOffset, appendCryptoChunk(&buf, a, 8, 6, "z"));
    try testing.expectEqual(CryptoAppend.appended, try appendCryptoChunk(&buf, a, 8, 5, "123"));
    try testing.expectError(error.CryptoBufferTooLarge, appendCryptoChunk(&buf, a, 8, 8, "4"));
    try testing.expectEqualStrings("abcXY123", buf.items);
}

/// C 侧 zlquic_ngtcp2_log_printf 展开 varargs 后回调进来的整行日志。
/// 保留在本文件以确保 hybrid/both 构建的非测试产物仍导出该 C 符号。
pub export fn zlquic_ngtcp2_log_sink(line: [*c]const u8) callconv(.c) void {
    if (line == null) return;
    std.log.debug("[NGTCP2] {s}", .{std.mem.span(line)});
}
