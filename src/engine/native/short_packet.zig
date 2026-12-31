//! 短头报文解析、ACK 处理与帧分派。
const std = @import("std");
const trait = @import("../trait.zig");
const cp = @import("../../crypto_provider.zig");
const stream_mod = @import("../../quic/stream.zig");
const conn_mod = @import("../../quic/connection.zig");
const http3_server = @import("../../http3/server.zig");
const trans_p = @import("../../transport_provider.zig");
const congestion = @import("congestion.zig");
const QuicConfig = @import("../../config.zig").QuicConfig;
const swallowed = @import("../../swallowed.zig");
const conn_types = @import("connection_types.zig");
const RemoteAddr = conn_types.RemoteAddr;
const MAX_RETAINED_STREAMS = conn_types.MAX_RETAINED_STREAMS;
const MAX_PENDING_RESPONSE_BYTES = conn_types.MAX_PENDING_RESPONSE_BYTES;
const MAX_CLIENT_HELLO_BYTES = conn_types.MAX_CLIENT_HELLO_BYTES;
const MAX_CLIENT_FINISHED_BYTES = conn_types.MAX_CLIENT_FINISHED_BYTES;
const MAX_SERVER_HANDSHAKE_FLIGHT_BYTES = conn_types.MAX_SERVER_HANDSHAKE_FLIGHT_BYTES;
const MAX_PENDING_TX = conn_types.MAX_PENDING_TX;
const CryptoLevel = conn_types.CryptoLevel;
const CryptoMessage = conn_types.CryptoMessage;
const CryptoStreamBuffer = conn_types.CryptoStreamBuffer;
const TxSpace = conn_types.TxSpace;
const ConnectionState = conn_types.ConnectionState;
const PendingTxPacket = conn_types.PendingTxPacket;
const PendingResponse = conn_types.PendingResponse;
const PeerConnectionId = conn_types.PeerConnectionId;
const PendingResponses = conn_types.PendingResponses;
const InlineStreamSet = conn_types.InlineStreamSet;
const StreamPool = conn_types.StreamPool;
const TxFastGate = conn_types.TxFastGate;

const packet = @import("packet.zig");
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const retransmit = @import("retransmit.zig");
const recovery = @import("recovery.zig");
const tp = @import("../../tls_provider.zig");
const transport_params = @import("transport_params.zig");
const key_update = @import("key_update.zig");
const h3_adapter = @import("h3_adapter.zig");
const h3_tunnel = @import("h3_tunnel.zig");
const qpack_mod = @import("../../http3/qpack.zig");
const connection_flow = @import("connection_flow.zig");
const connection_migration = @import("connection_migration.zig");
const connection_response = @import("connection_response.zig");
const connection_stream = @import("connection_stream.zig");
const FrameIterator = frame.FrameIterator;
const Frame = frame.Frame;
const FrameWriter = frame.FrameWriter;
const Stream = conn_types.Stream;

/// 处理应用数据包载荷（1-RTT 短头或 0-RTT 长头解密后的明文帧序列）。
/// `early=true` 时按 RFC 9000 §12.4 忽略 0-RTT 中不允许的帧。
pub fn processAppPayload(self: anytype, payload: []const u8, early: bool, is_reordering: bool) !void {
    var iter = FrameIterator.init(payload);
    var packet_ack_counted = false;
    const ack_frequency: u8 = @max(self.config.ack_frequency, 1);
    while (try iter.next()) |f| {
        var is_ack_eliciting = false;
        var immediate_ack = false;
        switch (f) {
            .ack, .padding, .connection_close => {},
            .ping, .path_challenge => {
                is_ack_eliciting = true;
                immediate_ack = true;
            },
            .handshake_done => {
                is_ack_eliciting = true;
                immediate_ack = true;
                if (early) continue;
                if (!self.is_server and !self.handshake_confirmed) {
                    self.handshake_confirmed = true;
                    if (self.client_callbacks) |cb| {
                        if (cb.on_handshake_done) |cb_fn| cb_fn(cb.ctx, self);
                    }
                }
            },
            .stream => |sf| {
                is_ack_eliciting = true;
                if (sf.fin) immediate_ack = true;
            },
            else => is_ack_eliciting = true,
        }
        if (is_ack_eliciting) {
            if (!packet_ack_counted) {
                packet_ack_counted = true;
                self.app_space.ack_eliciting_rx_count +|= 1;
            }
            // ACK Decimation (RFC 9002 §2.1): 乱序/空洞/PING/FIN 立即确认；稳态连续报文按
            // config.ack_frequency（默认 2）每 N 包回复一次。
            if (is_reordering or immediate_ack or self.app_space.ack_eliciting_rx_count >= ack_frequency) {
                self.app_space.ack_needed = true;
            }
        }
        // 迁移候选路径：只处理路径校验帧，其余帧丢弃（RFC 9000 §9.3）。
        if (self.validation_only) {
            switch (f) {
                .path_challenge => |data| try self.queuePathResponse(data),
                .path_response => |data| {
                    _ = self.onPathResponse(data);
                },
                else => {},
            }
            continue;
        }
        switch (f) {
            .ack => |af| {
                if (early) continue;
                try self.onAck(&self.app_space, &self.app_sent, af);
            },
            .max_data => |limit| self.max_data_remote = @max(self.max_data_remote, limit),
            .max_stream_data => |credit| {
                try self.validatePeerStreamCredit(credit.stream_id);
                if (self.stream_tx_finished.contains(credit.stream_id) or self.reclaimed_streams.get(credit.stream_id) != null) continue;
                const old = self.stream_tx_limits.get(credit.stream_id) orelse switch (stream_mod.StreamType.fromId(credit.stream_id)) {
                    .client_bidi => self.max_stream_data_remote_bidi_local,
                    .server_bidi => self.max_stream_data_remote_bidi_remote,
                    .server_uni => self.max_stream_data_remote_uni,
                    .client_uni => 0,
                };
                if (credit.max_data > old) {
                    if (!self.stream_tx_limits.contains(credit.stream_id) and self.stream_tx_limits.count() >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
                    try self.stream_tx_limits.put(self.allocator, credit.stream_id, credit.max_data);
                }
            },
            .max_streams => |credit| {
                if (credit.is_bidi) self.max_streams_remote_bidi = @max(self.max_streams_remote_bidi, credit.max_streams) else self.max_streams_remote_uni = @max(self.max_streams_remote_uni, credit.max_streams);
            },
            .new_connection_id => |cid| {
                if (early) continue;
                try self.onNewConnectionId(cid);
            },
            .retire_connection_id => {
                if (early) continue;
                return error.ConnectionIdRetirementUnsupported;
            },
            .stream => |sf| {
                try self.validatePeerSendStream(sf.stream_id);
                var st = self.streams.get(sf.stream_id);
                if (st == null) {
                    if (try self.validateReclaimedStream(sf.stream_id, sf.offset, sf.data.len, sf.fin)) continue;
                    if (self.streams.count() + self.reclaimed_streams.range_count >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
                    const new_stream = try connection_stream.acquireStream(self, sf.stream_id);
                    errdefer self.releaseStream(new_stream);
                    try new_stream.configureRxFlowControl(transport_params.native_initial_max_stream_data, transport_params.native_initial_max_stream_data);
                    try self.streams.put(self.allocator, sf.stream_id, new_stream);
                    st = new_stream;
                }
                const delta = try st.?.previewRxFlowControlDelta(sf.offset, sf.data.len, sf.fin);
                if (delta > self.max_data_local -| self.data_received) return error.FlowControlViolation;
                if (st.?.reset_received) continue;
                _ = try st.?.ingestRxDataAtOffset(sf.offset, sf.data, sf.fin);
                self.data_received += delta;

                // 流类型分派 (RFC 9000 §2.1 & RFC 9114 §6.2)
                if (!self.is_server) {
                    const stream_state = st.?;
                    const consumed = stream_state.rx_bytes_consumed;
                    const rx_all = stream_state.getRxData();
                    const total_contiguous = consumed + rx_all.len;
                    const prev_delivered = self.stream_rx_delivered.get(sf.stream_id) orelse 0;
                    const new_bytes = if (total_contiguous > prev_delivered and prev_delivered >= consumed)
                        rx_all[prev_delivered - consumed ..]
                    else
                        &.{};
                    var delivered = false;
                    if (new_bytes.len > 0 or sf.fin) {
                        if (new_bytes.len > 0) {
                            try self.stream_rx_delivered.put(self.allocator, sf.stream_id, total_contiguous);
                        }
                        if (self.client_callbacks) |cb| {
                            if (cb.on_stream_data) |cb_fn| {
                                try cb_fn(cb.ctx, self, sf.stream_id, new_bytes, sf.fin);
                                delivered = true;
                                // 增量消费并归还流控额度；否则大响应在 initial window
                                // 用尽后停滞（客户端永远等不到 FIN）。
                                if (new_bytes.len > 0) try self.consumeStreamData(sf.stream_id, new_bytes.len);
                            }
                        }
                    }
                    if (delivered and st.?.fin_received) try connection_flow.finishClientStream(self, sf.stream_id);
                    continue;
                }
                const is_uni = (sf.stream_id & 0x02) != 0;
                if (is_uni) {
                    try self.processPeerUniStream(sf.stream_id, st.?);
                    if (self.gate.state == .closing) return;
                } else {
                    if (self.raw_stream_sink) |sink| {
                        const rx_all = st.?.getRxData();
                        const prev_delivered = self.stream_rx_delivered.get(sf.stream_id) orelse 0;
                        const new_bytes = if (rx_all.len > prev_delivered) rx_all[prev_delivered..] else &.{};
                        if (new_bytes.len > 0 or sf.fin) {
                            if (new_bytes.len > 0) {
                                try self.stream_rx_delivered.put(self.allocator, sf.stream_id, rx_all.len);
                            }
                            try sink.on_bidi_data(sink.ctx, self, sf.stream_id, new_bytes, sf.fin);
                        }
                        if (sf.fin) {
                            _ = self.stream_rx_delivered.remove(sf.stream_id);
                            try self.consumeStreamData(sf.stream_id, rx_all.len);
                        }
                        continue;
                    }
                    // RFC 9220 扩展 CONNECT 隧道流：HEADERS 已派发，后续 STREAM 字节
                    // 按 HTTP/3 DATA 帧增量交付业务层，并即时归还流控额度。
                    if (st.?.h3_tunnel) {
                        const rx_data = st.?.getRxData();
                        if (rx_data.len > 0) h3_tunnel.feed(self, sf.stream_id, st.?, rx_data);
                        if (st.?.fin_received) {
                            h3_tunnel.notifyEnd(self, sf.stream_id, st.?);
                            if (self.stream_tx_finished.contains(sf.stream_id)) {
                                self.pending_stream_reclaim.put(self.allocator, sf.stream_id, {}) catch {
                                    swallowed.note(.deinit_put);
                                };
                            }
                        }
                        const consumed = st.?.getRxData().len;
                        if (consumed > 0) try self.consumeStreamData(sf.stream_id, consumed);
                        continue;
                    }
                    // 客户端发起的双向业务请求流 (stream_id = 0, 4, 8...)
                    if (!st.?.response_sent and (st.?.fin_received or st.?.getRxData().len > 0)) {
                        var fba = std.heap.FixedBufferAllocator.init(&self.h3_scratch);
                        const scratch_allocator = fba.allocator();
                        var h3_h = h3_adapter.NativeH3Handler.init(scratch_allocator);
                        var is_scratch = true;
                        var dispatched = false;
                        var req_res = h3_h.tryProcessRequest(st.?);
                        if (req_res) |_| {} else |err| {
                            if (err == error.OutOfMemory) {
                                is_scratch = false;
                                var fallback_h = h3_adapter.NativeH3Handler.init(self.allocator);
                                req_res = fallback_h.tryProcessRequest(st.?);
                            }
                        }
                        if (req_res) |req_val| {
                            if (req_val) |r| {
                                var req = r;
                                req.conn_cid = self.scid.data;
                                req.conn_cid_len = self.scid.len;
                                req.stream_id = sf.stream_id;
                                // 对端身份（IPv4 主机序转网络序；IPv6 原样 16 字节网络序）。
                                if (self.remote_addr.family == .ipv4 and self.remote_addr.ip != 0) {
                                    req.peer_ip4 = self.remote_addr.ipv4NetOrder();
                                    req.peer_known = true;
                                } else if (self.remote_addr.family == .ipv6) {
                                    req.peer_ip6 = self.remote_addr.ip6;
                                    req.peer_is_v6 = true;
                                    req.peer_known = true;
                                }
                                const req_allocator = if (is_scratch) scratch_allocator else self.allocator;
                                defer req.deinit(req_allocator);

                                var resp_status: u16 = 200;
                                var resp_body: []const u8 = "Hello Native QUIC HTTP/3!";
                                var resp_stable = false;
                                var resp_deferred = false;
                                var resp_tunnel = false;
                                var default_headers = [_]http3_server.Header{
                                    .{ .name = ":status", .value = "200" },
                                    .{ .name = "server", .value = "zlquic-native" },
                                    .{ .name = "content-type", .value = "text/plain" },
                                };
                                var resp_headers: []const http3_server.Header = &default_headers;

                                var resp_arena = std.heap.ArenaAllocator.init(self.allocator);
                                defer resp_arena.deinit();
                                if (self.http3_dispatcher) |disp| {
                                    var resp = http3_server.Response{};
                                    if (disp.dispatch_fn(disp.ctx, &req, &resp, resp_arena.allocator())) {
                                        resp_status = resp.status;
                                        resp_body = resp.body;
                                        resp_stable = resp.body_stable;
                                        resp_deferred = resp.deferred;
                                        resp_tunnel = resp.tunnel;
                                        if (resp.headers.len > 0) resp_headers = resp.headers;
                                    } else |_| {
                                        resp_status = 500;
                                        resp_body = "Internal Server Error";
                                    }
                                }

                                if (resp_deferred) {
                                    // 业务层异步写回响应（H3 流级代理）：标记已派发并消费入站流数据，
                                    // 不排响应；稍后由引擎 http3Respond 写入最终 H3 响应字节。
                                    st.?.response_sent = true;
                                    if (resp_tunnel) {
                                        // RFC 9220 双向隧道：此后 STREAM 字节按 DATA 帧增量交付。
                                        st.?.h3_tunnel = true;
                                        const rx_data = st.?.getRxData();
                                        const head_end = @min(req.head_len, rx_data.len);
                                        if (rx_data.len > head_end) h3_tunnel.feed(self, sf.stream_id, st.?, rx_data[head_end..]);
                                        if (st.?.fin_received) h3_tunnel.notifyEnd(self, sf.stream_id, st.?);
                                    }
                                    dispatched = true;
                                } else {
                                    // 服务器推送（RFC 9114 §4.4 + RFC 9218）：仅当对端
                                    // 通过 MAX_PUSH_ID 授权且响应带 Link: rel=preload 时触发。
                                    var push_paths: [max_h3_pushes_per_response][256]u8 = undefined;
                                    var push_lens: [max_h3_pushes_per_response]usize = [_]usize{0} ** max_h3_pushes_per_response;
                                    const push_allowed = self.peer_max_push_id != null and
                                        self.next_push_id <= self.peer_max_push_id.?;
                                    const push_count = if (push_allowed)
                                        collectH3PushPaths(resp_headers, &push_paths, &push_lens)
                                    else
                                        0;
                                    if (push_count > 0) {
                                        var base: std.ArrayListUnmanaged(u8) = .empty;
                                        defer base.deinit(self.allocator);
                                        const orig_resp = http3_server.Response{
                                            .status = resp_status,
                                            .headers = resp_headers,
                                            .body = if (resp_stable and resp_body.len > 0) &.{} else resp_body,
                                        };
                                        try http3_server.encodeResponse(orig_resp, &base, self.allocator);
                                        var promises: std.ArrayListUnmanaged(u8) = .empty;
                                        defer promises.deinit(self.allocator);
                                        executeH3PushPromises(self, &req, &push_paths, &push_lens, push_count, &promises);
                                        var combined: std.ArrayListUnmanaged(u8) = .empty;
                                        defer combined.deinit(self.allocator);
                                        try combined.appendSlice(self.allocator, promises.items);
                                        try combined.appendSlice(self.allocator, base.items);
                                        if (resp_stable and resp_body.len > 0) {
                                            const hdr_owned = try combined.toOwnedSlice(self.allocator);
                                            try connection_response.queueResponseBorrowed(self, sf.stream_id, hdr_owned, resp_body);
                                        } else {
                                            const owned = try combined.toOwnedSlice(self.allocator);
                                            try self.queueResponseOwned(sf.stream_id, owned);
                                        }
                                        st.?.response_sent = true;
                                        dispatched = true;
                                    } else {
                                        // P0-opt: 端口感知预编码响应模板快路径（零分配、零压缩、零拷贝）
                                        const matched_template: ?[]const u8 = if (self.h3_tpl) |tpl|
                                            tpl.get(resp_status, resp_headers, resp_body)
                                        else
                                            http3_server.getResponseTemplate(resp_status, resp_headers, resp_body);

                                        if (matched_template) |tmpl| {
                                            try connection_response.queueResponseStatic(self, sf.stream_id, tmpl);
                                            st.?.response_sent = true;
                                            dispatched = true;
                                        } else if (resp_stable and resp_body.len > 0) {
                                            // 大静态文件：只编码 HEADERS，body 借用 mmap 由 flushResponses
                                            // 按流控分片发送，避免把整文件 encode 进单块堆缓冲。
                                            var hdr_arr = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                                            defer hdr_arr.deinit(self.allocator);
                                            const h3_hdr = http3_server.Response{
                                                .status = resp_status,
                                                .headers = resp_headers,
                                                .body = &.{},
                                            };
                                            try http3_server.encodeResponse(h3_hdr, &hdr_arr, self.allocator);
                                            const hdr_owned = try hdr_arr.toOwnedSlice(self.allocator);
                                            try connection_response.queueResponseBorrowed(self, sf.stream_id, hdr_owned, resp_body);
                                            st.?.response_sent = true;
                                            dispatched = true;
                                        } else {
                                            var resp_arr = std.ArrayListUnmanaged(u8){ .items = &.{}, .capacity = 0 };
                                            defer resp_arr.deinit(self.allocator);
                                            const h3_res = http3_server.Response{
                                                .status = resp_status,
                                                .headers = resp_headers,
                                                .body = resp_body,
                                            };
                                            try http3_server.encodeResponse(h3_res, &resp_arr, self.allocator);
                                            // P1-opt: 直接把编码缓冲的所有权移交入队，省去一次 dupe。
                                            const owned = try resp_arr.toOwnedSlice(self.allocator);
                                            try self.queueResponseOwned(sf.stream_id, owned);
                                            st.?.response_sent = true;
                                            dispatched = true;
                                        }
                                    }
                                }
                            }
                        } else |err| {
                            switch (err) {
                                error.IncompleteFrame => self.closeWithKind(true, 0x106, "incomplete HTTP/3 frame"),
                                error.FrameUnexpected, error.BodyBeforeHeaders, error.TooManyHeadersFrames => self.closeWithKind(true, 0x105, "unexpected HTTP/3 frame"),
                                error.QpackDecompressionFailed => self.closeWithKind(true, 0x200, "QPACK decompression failed"),
                                error.MissingPseudoHeaderMethod, error.MissingPseudoHeaderPath, error.MissingPseudoHeaderScheme, error.InvalidContentLength, error.ContentLengthMismatch, error.InvalidMessage => {
                                    try self.pending_message_resets.put(self.allocator, sf.stream_id, {});
                                    errdefer _ = self.pending_message_resets.remove(sf.stream_id);
                                    if (!self.stream_tx_finished.contains(sf.stream_id) and self.stream_tx_finished.count() >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
                                    try self.stream_tx_finished.put(self.allocator, sf.stream_id, {});
                                    st.?.response_sent = true;
                                    try self.consumeStreamData(sf.stream_id, st.?.getRxData().len);
                                    continue;
                                },
                                else => return err,
                            }
                            return;
                        }
                        // 解析后的请求与编码后的响应可能
                        // 借用接收缓冲区。只有在它们的
                        // 作用域与 defer 完成后才能消费。
                        if (dispatched) {
                            try self.consumeStreamData(sf.stream_id, st.?.getRxData().len);
                        }
                    }
                }
            },
            .reset_stream => |reset| {
                if ((self.peer_control_stream_id != null and self.peer_control_stream_id.? == reset.stream_id) or
                    (self.peer_qpack_encoder_id != null and self.peer_qpack_encoder_id.? == reset.stream_id) or
                    (self.peer_qpack_decoder_id != null and self.peer_qpack_decoder_id.? == reset.stream_id))
                {
                    self.closeWithKind(true, 0x104, "control stream reset");
                    return;
                }
                if (self.raw_stream_sink) |sink| {
                    if (sink.on_reset) |cb| cb(sink.ctx, self, reset.stream_id, reset.app_error_code);
                }
                try self.onResetStream(reset);
                if (self.streams.get(reset.stream_id)) |rst| {
                    if (rst.h3_tunnel) {
                        h3_tunnel.notifyReset(self, reset.stream_id);
                        rst.h3_tunnel = false;
                    }
                }
                if (!self.is_server and
                    (self.stream_tx_finished.contains(reset.stream_id) or self.stream_tx_reset.contains(reset.stream_id)))
                {
                    try connection_flow.finishClientStream(self, reset.stream_id);
                }
            },
            .connection_close => {
                self.onPeerClose();
                return;
            },
            .path_challenge => |data| {
                if (early) continue;
                try self.queuePathResponse(data);
            },
            .path_response => |data| {
                if (early) continue;
                _ = self.onPathResponse(data);
            },
            .crypto => |cf| {
                if (early) continue;
                if (!self.is_server) {
                    const before = self.app_crypto_rx.contiguous;
                    const contiguous = try self.app_crypto_rx.append(
                        self.allocator,
                        cf.offset,
                        cf.data,
                        conn_types.MAX_APP_CRYPTO_BYTES,
                    );
                    if (contiguous.len > before) {
                        if (self.client_callbacks) |cb| {
                            if (cb.on_crypto_data) |cb_fn| try cb_fn(cb.ctx, self, .application, contiguous[before..]);
                        }
                    }
                }
            },
            else => {},
        }
    }
}

const max_h3_pushes_per_response: usize = 2;
const max_h3_push_body_bytes: usize = 64 * 1024;

/// 从响应头 `Link: <path>; rel=preload` 收集推送路径（最多 2 条）。
fn collectH3PushPaths(
    headers: []const http3_server.Header,
    paths: *[max_h3_pushes_per_response][256]u8,
    lens: *[max_h3_pushes_per_response]usize,
) usize {
    var n: usize = 0;
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "link")) continue;
        if (n >= max_h3_pushes_per_response) break;
        const value = h.value;
        var has_preload = false;
        var idx: usize = 0;
        while (idx + 4 <= value.len) : (idx += 1) {
            if (std.ascii.eqlIgnoreCase(value[idx .. idx + 4], "rel=")) {
                var pos = idx + 4;
                if (pos < value.len and value[pos] == '"') pos += 1;
                if (pos + 7 <= value.len and std.ascii.eqlIgnoreCase(value[pos .. pos + 7], "preload")) {
                    has_preload = true;
                    break;
                }
            }
        }
        if (!has_preload) continue;
        const lt = std.mem.indexOfScalar(u8, value, '<') orelse continue;
        const gt = std.mem.indexOfScalarPos(u8, value, lt + 1, '>') orelse continue;
        const ppath = std.mem.trim(u8, value[lt + 1 .. gt], " \t");
        if (ppath.len == 0 or ppath.len > paths[n].len or ppath[0] != '/') continue;
        if (std.mem.indexOf(u8, ppath, "://") != null) continue;
        @memcpy(paths[n][0..ppath.len], ppath);
        lens[n] = ppath.len;
        n += 1;
    }
    return n;
}

/// 为 Link: rel=preload 响应生成 H3 服务器推送：在请求流写 PUSH_PROMISE（追加到
/// promise_frames），并为每个推送资源开一条 server uni 推送流（StreamType.PUSH）。
pub fn executeH3PushPromises(
    self: anytype,
    req: *const http3_server.Request,
    paths: *const [max_h3_pushes_per_response][256]u8,
    lens: *const [max_h3_pushes_per_response]usize,
    count: usize,
    promise_frames: *std.ArrayListUnmanaged(u8),
) void {
    const disp = self.http3_dispatcher orelse return;
    const max_push = self.peer_max_push_id orelse return;
    for (0..count) |pi| {
        if (self.next_push_id > max_push) return;
        if (self.next_server_uni_id > (1 << 62) - 1) return;
        if (@as(u64, @intCast(@divTrunc(self.next_server_uni_id, 4))) >= self.max_streams_remote_uni) return;
        const ppath = paths[pi][0..lens[pi]];
        var preq = http3_server.Request{
            .method = "GET",
            .path = ppath,
            .scheme = if (req.scheme.len > 0) req.scheme else "https",
            .authority = req.authority,
            .peer_ip4 = req.peer_ip4,
            .peer_known = req.peer_known,
            .peer_ip6 = req.peer_ip6,
            .peer_is_v6 = req.peer_is_v6,
        };
        var pres_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer pres_arena.deinit();
        var pres = http3_server.Response{};
        if (disp.dispatch_fn(disp.ctx, &preq, &pres, pres_arena.allocator())) |_| {} else |_| continue;
        if (pres.deferred or pres.tunnel or pres.status != 200) continue;
        if (pres.body.len > max_h3_push_body_bytes) continue;
        const push_id = self.next_push_id;
        const push_stream_id = self.next_server_uni_id;
        if (self.push_stream_ids.get(push_id) != null or self.push_stream_ids.count() < http3_server.max_priority_entries) {
            self.push_stream_ids.put(self.allocator, push_id, push_stream_id) catch return;
            if (self.push_priorities.get(push_id)) |pf| {
                if (self.stream_priorities.get(push_stream_id) != null or self.stream_priorities.count() < http3_server.max_priority_entries) {
                    self.stream_priorities.put(self.allocator, push_stream_id, pf) catch return;
                }
            }
        }

        // 1) 推送流字节：StreamType.PUSH + push_id + 响应 HEADERS/DATA。
        var sbuf: std.ArrayListUnmanaged(u8) = .empty;
        defer sbuf.deinit(self.allocator);
        http3_server.encodeVarInt(http3_server.StreamType.PUSH, &sbuf, self.allocator) catch continue;
        http3_server.encodeVarInt(push_id, &sbuf, self.allocator) catch continue;
        http3_server.encodeResponse(.{
            .status = pres.status,
            .headers = pres.headers,
            .body = pres.body,
        }, &sbuf, self.allocator) catch continue;

        // 2) PUSH_PROMISE 帧负载：push_id + QPACK 推送请求头块。
        var qblock: std.ArrayListUnmanaged(u8) = .empty;
        defer qblock.deinit(self.allocator);
        const authority = if (req.authority.len > 0) req.authority else "localhost";
        const scheme = if (req.scheme.len > 0) req.scheme else "https";
        const fields = [_]qpack_mod.Header{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = scheme },
            .{ .name = ":authority", .value = authority },
            .{ .name = ":path", .value = ppath },
        };
        qpack_mod.encodeHeaders(fields[0..], &qblock, self.allocator) catch continue;
        var payload: std.ArrayListUnmanaged(u8) = .empty;
        defer payload.deinit(self.allocator);
        http3_server.encodeVarInt(push_id, &payload, self.allocator) catch continue;
        payload.appendSlice(self.allocator, qblock.items) catch continue;
        var frame_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer frame_buf.deinit(self.allocator);
        http3_server.encodeFrame(http3_server.FrameType.PUSH_PROMISE, payload.items, &frame_buf, self.allocator) catch continue;

        const stream_owned = sbuf.toOwnedSlice(self.allocator) catch continue;
        const prev_promises = promise_frames.items.len;
        promise_frames.appendSlice(self.allocator, frame_buf.items) catch {
            self.allocator.free(stream_owned);
            continue;
        };
        self.queueResponseOwned(push_stream_id, stream_owned) catch {
            self.allocator.free(stream_owned);
            promise_frames.items.len = prev_promises;
            continue;
        };
        self.next_push_id += 1;
        self.next_server_uni_id += 4;
    }
}

pub fn handleShortPacket(self: anytype, raw_pkt: []const u8) !usize {
    if (self.app_key_update == null and self.app_space.crypto_keys.rx_aead == null) return error.KeyNotAvailable;
    const old_phase = if (self.app_key_update) |*ku| ku.rx_phase else false;

    const unprotect_res = if (self.app_key_update) |*ku|
        try ku.unprotect(raw_pkt, self.app_space.largest_rx_pn orelse 0, self.scid.len, &self.plaintext_scratch)
    else
        try crypto.unprotectPacket(self.crypto_prov, &self.app_space.crypto_keys, raw_pkt, self.app_space.largest_rx_pn orelse 0, self.scid.len, &self.plaintext_scratch);
    self.last_activity_ts = self.rx_datagram_ts;
    if (self.app_key_update) |*ku| {
        if (ku.rx_phase != old_phase) self.old_key_deadline = self.last_activity_ts +| (3 *| self.rtt.computePto(0, true));
    }

    const pn = unprotect_res.packet_number;
    const prev_largest = self.app_space.largest_rx_pn;
    const is_reordering = if (prev_largest) |lpn| pn < lpn or pn > lpn + 1 else false;
    if (self.app_space.largest_rx_pn == null or pn > self.app_space.largest_rx_pn.?) {
        self.app_space.largest_rx_pn = pn;
        self.app_space.largest_rx_ts = self.last_activity_ts;
    }
    self.app_space.rx_pns.insert(pn);
    try self.processAppPayload(unprotect_res.payload, false, is_reordering);
    return unprotect_res.consumed_bytes;
}

/// RFC 9000 §8.2.2：对收到的 PATH_CHALLENGE 原样回送 PATH_RESPONSE。
/// 响应报文按普通 1-RTT 报文入队，不占用重传账本（对端可重发挑战）。
pub fn queuePathResponse(self: anytype, data: [8]u8) !void {
    if (!self.appKeysReady()) return;
    if (self.gate.state != .established and self.gate.state != .closing) return;
    const dst: ?RemoteAddr = if (self.validation_only) (self.validation_addr orelse self.candidate_addr) else null;
    if (dst != null and !connection_migration.candidateAllows(self, 64)) return;
    var payload: [9]u8 = undefined;
    const len = try FrameWriter.writePathResponse(&payload, data);
    const slot = try self.reserveSpaceFor(.app, false);
    const tx_pn = self.app_space.next_tx_pn;
    slot.len = self.protectApp(tx_pn, payload[0..len], slot.data[0..]) catch |err| {
        self.rollbackPendingTxSlot();
        return err;
    };
    slot.pn = tx_pn;
    slot.tracked = true;
    slot.pto_probe = false;
    slot.space = .app;
    // 候选路径上的挑战必须在同一路径回送，不能回落到旧路径。
    slot.dst_addr = dst;
    if (dst) |d| connection_migration.noteCandidateBytesSent(self, d, slot.len);
    self.app_space.next_tx_pn += 1;
}

/// RFC 9000 §8.2.1：主动发起一次路径校验，记录待匹配的 8 字节 token。
/// 主路径同一时刻只保留一个 outstanding challenge。
pub fn probePath(self: anytype, data: [8]u8) !void {
    return probePathTo(self, data, null);
}

/// 向指定地址发起路径校验（连接迁移用）；dst=null 表示沿用当前 remote_addr。
pub fn probePathTo(self: anytype, data: [8]u8, dst: ?RemoteAddr) !void {
    if (self.path_challenge != null) return error.PathChallengePending;
    try sendPathChallenge(self, data, dst);
    self.path_challenge = data;
}

/// 向并发候选发起路径校验（各候选独立 token）。
pub fn probeExtraPathTo(self: anytype, data: [8]u8, idx: usize) !void {
    const slot = &self.extra_candidates[idx];
    if (slot.*) |*extra| {
        if (extra.challenge != null) return error.PathChallengePending;
        try sendPathChallenge(self, data, extra.addr);
        extra.challenge = data;
    } else return error.NoSuchCandidate;
}

/// 构造并向 dst 发送一个 PATH_CHALLENGE 报文（不含 token 记账）。
fn sendPathChallenge(self: anytype, data: [8]u8, dst: ?RemoteAddr) !void {
    if (!self.appKeysReady()) return error.KeyNotAvailable;
    if (self.gate.state != .established) return error.InvalidState;
    if (dst) |d| if (!self.candidateAllowsFor(d, 64)) return error.AmplificationLimit;
    var payload: [9]u8 = undefined;
    const len = try FrameWriter.writePathChallenge(&payload, data);
    const slot = try self.reserveSpaceFor(.app, false);
    const tx_pn = self.app_space.next_tx_pn;
    slot.len = self.protectApp(tx_pn, payload[0..len], slot.data[0..]) catch |err| {
        self.rollbackPendingTxSlot();
        return err;
    };
    slot.pn = tx_pn;
    slot.tracked = true;
    slot.pto_probe = false;
    slot.space = .app;
    slot.dst_addr = dst;
    if (dst) |d| connection_migration.noteCandidateBytesSent(self, d, slot.len);
    self.app_space.next_tx_pn += 1;
}

/// 校验 PATH_RESPONSE 是否匹配任一 outstanding PATH_CHALLENGE（主路径或并发候选）。
/// 返回 true 表示本次路径校验成功；匹配的候选晋升为首选路径。
pub fn onPathResponse(self: anytype, data: [8]u8) bool {
    if (self.path_challenge) |expected| {
        if (std.mem.eql(u8, &expected, &data)) {
            if (self.candidate_addr) |candidate| {
                connection_migration.promoteCandidate(self, candidate);
            } else {
                self.path_challenge = null;
                self.path_validated = true;
            }
            return true;
        }
    }
    for (self.extra_candidates) |slot| {
        if (slot) |extra| {
            if (extra.challenge) |expected| {
                if (std.mem.eql(u8, &expected, &data)) {
                    connection_migration.promoteCandidate(self, extra.addr);
                    return true;
                }
            }
        }
    }
    return false;
}

pub fn processPeerUniStream(self: anytype, id: i64, stream: *Stream) !void {
    var kind = self.peer_uni_types.get(id);
    if (kind == null) {
        const ty = http3_server.decodeVarInt(stream.getRxData()) catch return;
        const slot: ?*?i64 = switch (ty.val) {
            http3_server.StreamType.CONTROL => &self.peer_control_stream_id,
            http3_server.StreamType.QPACK_ENCODER => &self.peer_qpack_encoder_id,
            http3_server.StreamType.QPACK_DECODER => &self.peer_qpack_decoder_id,
            else => null,
        };
        if (slot) |critical| {
            if (critical.* != null and critical.*.? != id) {
                self.closeWithKind(true, 0x103, "duplicate critical stream");
                return;
            }
            critical.* = id;
        }
        try self.peer_uni_types.put(self.allocator, id, ty.val);
        kind = ty.val;
        // SETTINGS 解析器期望控制流类型前缀。
        if (ty.val != http3_server.StreamType.CONTROL) try self.consumeStreamData(id, ty.len);
    }
    const critical = kind.? == http3_server.StreamType.CONTROL or kind.? == http3_server.StreamType.QPACK_ENCODER or kind.? == http3_server.StreamType.QPACK_DECODER;
    if (critical and stream.fin_received) {
        self.closeWithKind(true, 0x104, "critical stream closed");
        return;
    }
    if (kind.? == http3_server.StreamType.QPACK_ENCODER) {
        const bytes = stream.getRxData();
        // 容量为 0 时唯一合法的指令是 Set Capacity=0，
        // 编码为单字节 0x20。其他指令要么
        // 超出我们通告的容量，要么引用/插入条目。
        for (bytes) |byte| {
            if (byte != 0x20) {
                self.closeWithKind(true, 0x201, "invalid QPACK encoder instruction");
                return;
            }
        }
        try self.consumeStreamData(id, bytes.len);
        return;
    }
    if (kind.? == http3_server.StreamType.QPACK_DECODER) {
        while (true) {
            const bytes = stream.getRxData();
            if (bytes.len == 0) return;
            // Section Acknowledgment 与 Insert Count Increment 无效：
            // 该编码器从不发送动态引用或插入。
            if (bytes[0] & 0xc0 != 0x40) {
                self.closeWithKind(true, 0x202, "invalid QPACK decoder instruction");
                return;
            }
            // 即使没有动态引用，Stream Cancellation 也合法。
            // 将其前缀整数限制在 QUIC 的 62 位流 ID 范围内。
            var length: usize = 1;
            if (bytes[0] & 0x3f == 0x3f) {
                var value: u128 = 63;
                var shift: u7 = 0;
                while (true) {
                    if (length >= bytes.len) return;
                    if (length > 9) {
                        self.closeWithKind(true, 0x202, "QPACK integer too long");
                        return;
                    }
                    const byte = bytes[length];
                    value += @as(u128, byte & 0x7f) << shift;
                    length += 1;
                    if (value > (1 << 62) - 1) {
                        self.closeWithKind(true, 0x202, "QPACK stream ID too large");
                        return;
                    }
                    if (byte & 0x80 == 0) break;
                    shift += 7;
                }
            }
            try self.consumeStreamData(id, length);
        }
    }
    if (kind.? != http3_server.StreamType.CONTROL) {
        try self.consumeStreamData(id, stream.getRxData().len);
        return;
    }
    if (!self.peer_settings.parsed) {
        const bytes = stream.getRxData();
        const ty = http3_server.decodeVarInt(bytes) catch return;
        const frame_type = http3_server.decodeVarInt(bytes[ty.len..]) catch return;
        if (frame_type.val != http3_server.FrameType.SETTINGS) {
            self.closeWithKind(true, 0x10a, "missing settings");
            return;
        }
        const frame_len = http3_server.decodeVarInt(bytes[ty.len + frame_type.len ..]) catch return;
        // 在缓冲载荷前限制不完整的 SETTINGS 帧。
        if (frame_len.val > 4096) {
            self.closeWithKind(true, 0x107, "settings too large");
            return;
        }
        switch (http3_server.parsePeerControlStream(bytes, &self.peer_settings)) {
            .incomplete => return,
            .parsed => {},
            .malformed, .missing_settings, .settings_error, .excessive_load => |err| {
                const code: u64 = switch (err) {
                    .malformed => 0x106,
                    .missing_settings => 0x10a,
                    .settings_error => 0x109,
                    .excessive_load => 0x107,
                    else => unreachable,
                };
                self.closeWithKind(true, code, "invalid control settings");
                return;
            },
        }
        try self.consumeStreamData(id, ty.len + frame_type.len + frame_len.len + @as(usize, @intCast(frame_len.val)));
    }
    while (true) {
        const bytes = stream.getRxData();
        if (self.peer_control_payload_len != 0) {
            const remain: usize = @intCast(self.peer_control_payload_len - self.peer_control_payload_got);
            const n = @min(bytes.len, remain);
            if (n == 0) return;
            @memcpy(self.peer_control_payload_buf[self.peer_control_payload_got..][0..n], bytes[0..n]);
            self.peer_control_payload_got += n;
            try self.consumeStreamData(id, n);
            if (self.peer_control_payload_got < @as(usize, @intCast(self.peer_control_payload_len))) continue;
            const payload = self.peer_control_payload_buf[0..self.peer_control_payload_got];
            finishPeerControlFrame(self, self.peer_control_frame_type, payload);
            if (self.gate.state == .closing) return;
            self.peer_control_payload_len = 0;
            self.peer_control_payload_got = 0;
            continue;
        }
        if (self.peer_control_skip != 0) {
            const n: usize = @intCast(@min(self.peer_control_skip, bytes.len));
            if (n == 0) return;
            self.peer_control_skip -= n;
            try self.consumeStreamData(id, n);
            continue;
        }
        const frame_type = http3_server.decodeVarInt(bytes) catch return;
        if (frame_type.val == http3_server.FrameType.SETTINGS or frame_type.val == http3_server.FrameType.DATA or frame_type.val == http3_server.FrameType.HEADERS) {
            self.closeWithKind(true, 0x105, "unexpected control frame");
            return;
        }
        const frame_len = http3_server.decodeVarInt(bytes[frame_type.len..]) catch return;
        if (frame_len.val > http3_server.MAX_FRAME_PAYLOAD) {
            self.closeWithKind(true, 0x106, "control frame too large");
            return;
        }
        try self.consumeStreamData(id, frame_type.len + frame_len.len);
        const known = frame_type.val == http3_server.FrameType.MAX_PUSH_ID or
            frame_type.val == http3_server.FrameType.PRIORITY_UPDATE_REQUEST or
            frame_type.val == http3_server.FrameType.PRIORITY_UPDATE_PUSH;
        if (known and frame_len.val <= self.peer_control_payload_buf.len) {
            self.peer_control_frame_type = frame_type.val;
            self.peer_control_payload_len = frame_len.val;
            self.peer_control_payload_got = 0;
            if (frame_len.val == 0) {
                finishPeerControlFrame(self, self.peer_control_frame_type, &.{});
                if (self.gate.state == .closing) return;
                self.peer_control_payload_len = 0;
            }
            continue;
        }
        self.peer_control_skip = frame_len.val;
    }
}

/// 处理控制流上已收齐的扩展帧：MAX_PUSH_ID 与 RFC 9218 PRIORITY_UPDATE。
fn finishPeerControlFrame(self: anytype, frame_type: u64, payload: []const u8) void {
    if (frame_type == http3_server.FrameType.MAX_PUSH_ID) {
        const id_res = http3_server.decodeVarInt(payload) catch {
            self.closeWithKind(true, 0x108, "invalid max push id");
            return;
        };
        if (id_res.len != payload.len) {
            self.closeWithKind(true, 0x108, "invalid max push id");
            return;
        }
        if (self.peer_max_push_id) |prev| {
            if (id_res.val < prev) {
                self.closeWithKind(true, 0x108, "decreasing max push id");
                return;
            }
        }
        self.peer_max_push_id = id_res.val;
        return;
    }
    if (frame_type == http3_server.FrameType.PRIORITY_UPDATE_REQUEST) {
        const pf = http3_server.parsePriorityUpdate(payload) catch return;
        if (pf.element_id > std.math.maxInt(i64)) return;
        const sid: i64 = @intCast(pf.element_id);
        if ((sid & 3) != 0) return; // 仅客户端双向请求流
        if (self.stream_priorities.get(sid) == null and self.stream_priorities.count() >= http3_server.max_priority_entries) {
            self.stream_priorities.clearAndFree(self.allocator);
        }
        self.stream_priorities.put(self.allocator, sid, pf) catch return;
        return;
    }
    if (frame_type == http3_server.FrameType.PRIORITY_UPDATE_PUSH) {
        // RFC 9218：push_id 维度优先级；已创建推送流时同步到发送调度键。
        const pf = http3_server.parsePriorityUpdate(payload) catch return;
        if (self.push_priorities.get(pf.element_id) == null and self.push_priorities.count() >= http3_server.max_priority_entries) {
            self.push_priorities.clearAndFree(self.allocator);
        }
        self.push_priorities.put(self.allocator, pf.element_id, pf) catch return;
        if (self.push_stream_ids.get(pf.element_id)) |sid| {
            if (self.stream_priorities.get(sid) == null and self.stream_priorities.count() >= http3_server.max_priority_entries) {
                self.stream_priorities.clearAndFree(self.allocator);
            }
            self.stream_priorities.put(self.allocator, sid, pf) catch return;
        }
    }
}

pub fn handleTimeout(self: anytype, now_ts: u64) void {
    if (self.old_key_deadline) |deadline| {
        if (now_ts >= deadline) {
            if (self.app_key_update) |*ku| ku.retireOld();
            self.old_key_deadline = null;
        }
    }
    if (self.gate.state == .closing or self.gate.state == .draining or self.gate.state == .closed) return;
    if (self.lossDeadline()) |deadline| {
        if (deadline > now_ts) return;
        self.processLoss(.initial, self.initial_sent.detectLost(now_ts, self.rtt.smoothed_rtt, self.rtt.latest_rtt), now_ts);
        self.processLoss(.handshake, self.handshake_sent.detectLost(now_ts, self.rtt.smoothed_rtt, self.rtt.latest_rtt), now_ts);
        self.processLoss(.application, self.app_sent.detectLost(now_ts, self.rtt.smoothed_rtt, self.rtt.latest_rtt), now_ts);
        self.flushRetransmissions();
        if (self.initial_sent.bytes_in_flight == 0 and self.handshake_sent.bytes_in_flight == 0 and self.app_sent.bytes_in_flight == 0) self.pto_deadline = null;
        return;
    }
    self.pto_count +|= 1;
    const pto_dur = self.rtt.computePto(self.pto_count, self.ptoIncludesMaxAckDelay());
    self.pto_deadline = now_ts +| pto_dur;

    for ([_]TxSpace{ .initial, .handshake, .app }) |space| {
        const tracker = switch (space) {
            .initial => &self.initial_sent,
            .handshake => &self.handshake_sent,
            .app => &self.app_sent,
        };
        if (tracker.retireProbe()) |pn| self.retransmit_ledger.retireProbe(switch (space) {
            .initial => .initial,
            .handshake => .handshake,
            .app => .application,
        }, pn);
    }
    if (self.queueCrypto(.initial, true) catch {
        self.close(0x01, "CRYPTO retransmission failure");
        return;
    }) return;
    if (self.queueCrypto(.handshake, true) catch {
        self.close(0x01, "CRYPTO retransmission failure");
        return;
    }) return;
    if (self.queueStream(true) catch {
        self.close(0x01, "STREAM retransmission failure");
        return;
    }) return;

    // 若处于 established 状态且已就绪 1-RTT，按 RFC 9002 §6.2.4 发送 PING 探针驱动 ACK 与丢包检测
    if (self.gate.state == .established and self.appKeysReady()) {
        var ping_payload: [8]u8 = undefined;
        const ping_len = FrameWriter.writePing(&ping_payload) catch 0;
        if (ping_len > 0) {
            const slot = self.reserveSpaceFor(.app, true) catch return;
            const tx_pn = self.app_space.next_tx_pn;
            self.app_space.next_tx_pn += 1;
            slot.len = self.protectApp(tx_pn, ping_payload[0..ping_len], &slot.data) catch 0;
            if (slot.len > 0) {
                slot.pn = tx_pn;
                slot.tracked = true;
                slot.pto_probe = true;
                slot.space = .app;
            }
        }
    }
}

pub fn queueStreamRange(self: anytype, id: retransmit.RangeId, probe: bool) !void {
    const pn = self.app_space.next_tx_pn;
    const reservation = try self.retransmit_ledger.reserve(id, .application, pn, probe);
    errdefer self.retransmit_ledger.cancel(reservation) catch {
        swallowed.note(.retransmit_cancel);
    };
    const snapshot = try self.retransmit_ledger.getBorrowedPayload(reservation);
    var payload: [1400]u8 = undefined;
    var pos: usize = 0;
    const include_ack = self.app_space.ack_needed and self.app_space.largest_rx_pn != null;
    if (include_ack) pos += try self.appendAckFrame(&self.app_space, payload[pos..]);
    pos += switch (snapshot.kind) {
        .stream => |stream| try FrameWriter.writeStream(payload[pos..], @intCast(stream.id), snapshot.offset, snapshot.payload, stream.fin),
        .crypto => try FrameWriter.writeCrypto(payload[pos..], snapshot.offset, snapshot.payload),
        .max_data => |credit| try FrameWriter.writeMaxData(payload[pos..], credit.maximum),
        .max_stream_data => |credit| try FrameWriter.writeMaxStreamData(payload[pos..], @intCast(credit.id), credit.maximum),
        .max_streams => |credit| try FrameWriter.writeMaxStreams(payload[pos..], credit.is_bidi, credit.maximum),
        .retire_connection_id => |sequence| try FrameWriter.writeRetireConnectionId(payload[pos..], sequence),
        .reset_stream => |reset| try FrameWriter.writeResetStream(payload[pos..], reset.id, reset.code, reset.final_size),
        .stop_sending => |ss| try FrameWriter.writeStopSending(payload[pos..], ss.id, ss.code),
        .handshake_done => try FrameWriter.writeHandshakeDone(payload[pos..]),
    };
    // P1-opt: 直接加密到出站槽位，省去 1500 字节 wire 暂存与二次 memcpy。
    // 账本预留已建立，加密失败必须一并回滚，交由调用方 flushRetransmissions 关连接。
    const slot = try self.reserveSpaceFor(.app, probe);
    const wire_len = self.protectEarlyOrApp(pn, payload[0..pos], slot.data[0..]) catch |err| {
        self.retransmit_ledger.cancel(reservation) catch unreachable; // unreachable-proof: reservation was created by add() above
        self.rollbackPendingTxSlot();
        return err;
    };
    slot.len = wire_len;
    slot.pn = pn;
    slot.tracked = true;
    slot.pto_probe = probe;
    slot.response_fin = switch (snapshot.kind) {
        .stream => |stream| stream.fin and (stream.id & 3) == 0,
        else => false,
    };
    slot.retransmit_reservation = reservation;
    self.app_space.next_tx_pn += 1;
    if (include_ack) {
        self.app_space.ack_needed = false;
        self.app_space.ack_eliciting_rx_count = 0;
    }
}

pub fn consumePendingTxPacket(self: anytype, now_ts: u64) void {
    if (self.gate.tx_count == 0) return;
    const pkt = &self.pending_tx[self.gate.tx_head];
    const history = switch (pkt.space) {
        .initial => &self.initial_space.sent_numbers,
        .handshake => &self.handshake_space.sent_numbers,
        .app => &self.app_space.sent_numbers,
    };
    history.record(pkt.pn) catch unreachable; // unreachable-proof: pn is reserved before record; duplicates are impossible
    if (pkt.retransmit_reservation) |reservation| {
        self.retransmit_ledger.commit(reservation) catch |err| switch (err) {
            error.AlreadyAcknowledged => {},
            else => unreachable,
        };
    }
    if (pkt.tracked) {
        const tracker = switch (pkt.space) {
            .initial => &self.initial_sent,
            .handshake => &self.handshake_sent,
            .app => &self.app_sent,
        };
        const flight = self.initial_sent.bytes_in_flight + self.handshake_sent.bytes_in_flight + self.app_sent.bytes_in_flight;
        const app_limited = self.takeApplicationLimitedSignal(pkt, flight);
        tracker.onPacketSent(.{
            .delivery = if (pkt.ack_eliciting) self.congestion_ctrl.delivery.sent(now_ts, flight, pkt.len, app_limited) else null,
            .pto_probe = pkt.pto_probe,
            .packet_number = pkt.pn,
            .time_sent_ns = now_ts,
            .bytes_sent = pkt.len,
            .ack_eliciting = pkt.ack_eliciting,
            .in_flight = pkt.ack_eliciting,
        }) catch unreachable; // unreachable-proof: pending TX capacity is reserved before send
        if (pkt.ack_eliciting and self.pto_deadline == null and self.gate.state != .closing and self.gate.state != .draining and self.gate.state != .closed) {
            self.pto_deadline = now_ts +| self.rtt.computePto(self.pto_count, self.ptoIncludesMaxAckDelay());
        }
    }
    self.gate.bytes_sent += pkt.len;
    self.gate.tx_head = (self.gate.tx_head + 1) % MAX_PENDING_TX;
    self.gate.tx_count -= 1;
}

test "native: PRIORITY_UPDATE_PUSH maps push_id priority onto the push stream" {
    const Fake = struct {
        allocator: std.mem.Allocator,
        peer_max_push_id: ?u64 = null,
        push_priorities: std.AutoHashMapUnmanaged(u64, http3_server.PriorityField) = .empty,
        push_stream_ids: std.AutoHashMapUnmanaged(u64, i64) = .empty,
        stream_priorities: std.AutoHashMapUnmanaged(i64, http3_server.PriorityField) = .empty,

        fn deinit(self: *@This()) void {
            self.push_priorities.deinit(self.allocator);
            self.push_stream_ids.deinit(self.allocator);
            self.stream_priorities.deinit(self.allocator);
        }

        fn closeWithKind(self: *@This(), is_app: bool, code: u64, reason: []const u8) void {
            _ = self;
            _ = is_app;
            _ = code;
            _ = reason;
        }
    };
    var fake = Fake{ .allocator = std.testing.allocator };
    defer fake.deinit();

    var payload: std.ArrayListUnmanaged(u8) = .empty;
    defer payload.deinit(std.testing.allocator);
    try http3_server.encodeVarInt(5, &payload, std.testing.allocator);
    try payload.appendSlice(std.testing.allocator, "u=2, i");
    finishPeerControlFrame(&fake, http3_server.FrameType.PRIORITY_UPDATE_PUSH, payload.items);
    try std.testing.expectEqual(@as(u8, 2), fake.push_priorities.get(5).?.urgency);
    try std.testing.expect(fake.push_priorities.get(5).?.incremental);

    // 推送流创建后，后续 PRIORITY_UPDATE_PUSH 应更新发送调度键。
    try fake.push_stream_ids.put(std.testing.allocator, 5, 23);
    payload.clearRetainingCapacity();
    try http3_server.encodeVarInt(5, &payload, std.testing.allocator);
    try payload.appendSlice(std.testing.allocator, "u=1");
    finishPeerControlFrame(&fake, http3_server.FrameType.PRIORITY_UPDATE_PUSH, payload.items);
    try std.testing.expectEqual(@as(u8, 1), fake.stream_priorities.get(23).?.urgency);
}
