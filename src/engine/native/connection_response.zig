//! Native QUIC 连接的响应入队、连接关闭与流回收清扫。
const std = @import("std");
const congestion = @import("congestion.zig");
const crypto = @import("crypto.zig");
const packet = @import("packet.zig");
const swallowed = @import("../../swallowed.zig");
const conn_types = @import("connection_types.zig");
const MAX_PENDING_RESPONSE_BYTES = conn_types.MAX_PENDING_RESPONSE_BYTES;
const MAX_RETAINED_STREAMS = conn_types.MAX_RETAINED_STREAMS;
const MAX_PENDING_TX = conn_types.MAX_PENDING_TX;
const FrameWriter = conn_types.FrameWriter;
const http3_server = @import("../../http3/server.zig");

pub fn queueResponse(self: anytype, stream_id: i64, bytes: []const u8) !void {
    if (bytes.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) return error.ResponseTooLarge;
    const gop = try self.pending_responses.getOrPut(self.allocator, stream_id);
    if (gop.found_existing) return error.ResponseAlreadyQueued;
    const owned = self.allocator.dupe(u8, bytes) catch |err| {
        _ = self.pending_responses.remove(stream_id);
        return err;
    };
    gop.value_ptr.* = .{ .bytes = owned, .cursor = 0, .owned = true };
    self.pending_response_bytes += owned.len;
    // 不在此处同步 flush：调用点（handleShortPacket 帧处理）仍持有 Stream 指针，
    // 提前发完会标记回收并在包末 sweep 后造成悬挂引用；由 ingestDatagram 包末统一 flush。
}

/// 接管「已拥有」的响应字节并入队（调用方经 ArrayList.toOwnedSlice 取得，（P1-opt）
/// 恰好 len 尺寸、由 self.allocator 分配），省去对整段响应的一次 dupe 拷贝。
/// 无论成功或失败都接管 `owned`：失败路径就地释放，成功路径交由 pending_responses 回收。
pub fn queueResponseOwned(self: anytype, stream_id: i64, owned: []u8) !void {
    if (owned.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) {
        self.allocator.free(owned);
        return error.ResponseTooLarge;
    }
    const gop = self.pending_responses.getOrPut(self.allocator, stream_id) catch |err| {
        self.allocator.free(owned);
        return err;
    };
    if (gop.found_existing) {
        self.allocator.free(owned);
        return error.ResponseAlreadyQueued;
    }
    gop.value_ptr.* = .{ .bytes = owned, .cursor = 0, .owned = true };
    self.pending_response_bytes += owned.len;
}

/// 大文件流式响应：接管已编码的 HEADERS 字节，body 仅借用稳定切片。
/// `flushResponses` 先发 HEADERS，再按 QUIC 流控分片发送 body，最后补 FIN。
/// 无论成功或失败都接管 `owned_headers`。
pub fn queueResponseBorrowed(self: anytype, stream_id: i64, owned_headers: []u8, body: []const u8) !void {
    // HTTP/3 流需要 DATA 帧头 (type=0x00 + varint length)，body 本身由发送侧分片。
    var len_buf: [8]u8 = undefined;
    const len_n = packet.VarInt.encode(body.len, &len_buf) catch {
        self.allocator.free(owned_headers);
        return error.ResponseTooLarge;
    };
    const total = owned_headers.len + 1 + len_n;
    if (total > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) {
        self.allocator.free(owned_headers);
        return error.ResponseTooLarge;
    }
    const combined = self.allocator.alloc(u8, total) catch |err| {
        self.allocator.free(owned_headers);
        return err;
    };
    @memcpy(combined[0..owned_headers.len], owned_headers);
    combined[owned_headers.len] = 0;
    @memcpy(combined[owned_headers.len + 1 ..][0..len_n], len_buf[0..len_n]);
    self.allocator.free(owned_headers);

    const gop = self.pending_responses.getOrPut(self.allocator, stream_id) catch |err| {
        self.allocator.free(combined);
        return err;
    };
    if (gop.found_existing) {
        self.allocator.free(combined);
        return error.ResponseAlreadyQueued;
    }
    gop.value_ptr.* = .{ .bytes = combined, .cursor = 0, .owned = true, .body = body, .body_cursor = 0 };
    self.pending_response_bytes += combined.len;
}

/// 静态预编码模板零拷贝入队（直接借用静态切片，零分配、零拷贝）（P0-opt）
pub fn queueResponseStatic(self: anytype, stream_id: i64, bytes: []const u8) !void {
    if (bytes.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) return error.ResponseTooLarge;
    const gop = try self.pending_responses.getOrPut(self.allocator, stream_id);
    if (gop.found_existing) return error.ResponseAlreadyQueued;
    gop.value_ptr.* = .{ .bytes = bytes, .cursor = 0, .owned = false };
    self.pending_response_bytes += bytes.len;
}

/// 流式 HTTP/3 响应写回：首片创建条目，后续片追加到同一流待发缓冲；
/// `fin=true` 表示该片之后结束流（允许 `data.len == 0` 仅补 FIN）。
pub fn appendResponseChunk(self: anytype, stream_id: i64, data: []const u8, fin: bool) !void {
    if (data.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) return error.ResponseTooLarge;
    const gop = try self.pending_responses.getOrPut(self.allocator, stream_id);
    if (gop.found_existing) {
        const pending = gop.value_ptr;
        if (pending.fin) return error.ResponseAlreadyFinished;
        if (!pending.owned or pending.body.len != 0) return error.ResponseAlreadyQueued;
        if (data.len == 0) {
            pending.fin = fin;
            return;
        }
        const remaining = pending.bytes.len - pending.cursor;
        const new_len = remaining + data.len;
        const buf = self.allocator.alloc(u8, new_len) catch |err| return err;
        if (remaining > 0) @memcpy(buf[0..remaining], pending.bytes[pending.cursor..]);
        @memcpy(buf[remaining..][0..data.len], data);
        self.allocator.free(pending.bytes);
        // 已发送前缀在 flushResponses 中逐块扣减过 pending_response_bytes，此处只计新增字节。
        self.pending_response_bytes += data.len;
        pending.bytes = buf;
        pending.cursor = 0;
        pending.fin = fin;
        return;
    }
    const owned = self.allocator.dupe(u8, data) catch |err| {
        _ = self.pending_responses.remove(stream_id);
        return err;
    };
    gop.value_ptr.* = .{ .bytes = owned, .cursor = 0, .owned = true, .fin = fin };
    self.pending_response_bytes += owned.len;
}

pub fn responsePriorityLess(self: anytype, a_id: i64, b_id: i64) bool {
    const da = http3_server.PriorityField{ .element_id = 0, .urgency = 3, .incremental = false };
    const db = http3_server.PriorityField{ .element_id = 0, .urgency = 3, .incremental = false };
    const pa = self.stream_priorities.get(a_id) orelse da;
    const pb = self.stream_priorities.get(b_id) orelse db;
    if (pa.urgency != pb.urgency) return pa.urgency < pb.urgency;
    if (pa.incremental != pb.incremental) return !pa.incremental;
    return a_id < b_id;
}

pub fn flushResponses(self: anytype) void {
    if (self.gate.state != .established or self.pending_responses.count() == 0) return;
    // RFC 9218：按 urgency 升序（0 最高）冲刷响应，同 urgency 非 incremental 优先。
    if (self.stream_priorities.count() != 0 and self.pending_responses.len > 1) {
        var si: usize = 1;
        while (si < self.pending_responses.len) : (si += 1) {
            const key = self.pending_responses.items[si];
            var sj: usize = si;
            while (sj > 0 and responsePriorityLess(self, key.key, self.pending_responses.items[sj - 1].key)) : (sj -= 1) {
                self.pending_responses.items[sj] = self.pending_responses.items[sj - 1];
            }
            self.pending_responses.items[sj] = key;
        }
    }
    var r_idx: usize = 0;
    var w_idx: usize = 0;
    const total = self.pending_responses.len;
    var send_blocked = false;

    while (r_idx < total) : (r_idx += 1) {
        if (send_blocked or self.gate.tx_count + 1 >= MAX_PENDING_TX) {
            // 不能再发后续响应，将剩余未处理的响应保留并前移
            if (w_idx != r_idx) {
                self.pending_responses.items[w_idx] = self.pending_responses.items[r_idx];
            }
            w_idx += 1;
            continue;
        }

        const stream_id = self.pending_responses.items[r_idx].key;
        const pending = &self.pending_responses.items[r_idx].value;

        while (self.gate.tx_count + 1 < MAX_PENDING_TX) {
            if (pending.cursor < pending.bytes.len) {
                const remaining = pending.bytes.len - pending.cursor;
                const chunk_len = @min(remaining, 1200);
                const is_last = pending.cursor + chunk_len == pending.bytes.len and pending.body.len == 0 and pending.fin;
                const send_res = if (pending.owned)
                    self.sendStreamData(stream_id, pending.bytes[pending.cursor .. pending.cursor + chunk_len], is_last)
                else
                    self.sendStreamDataStatic(stream_id, pending.bytes[pending.cursor .. pending.cursor + chunk_len], is_last);
                send_res catch |err| {
                    if (err != error.WouldBlock) {
                        std.log.warn("[NATIVE_CONN_TX] sendStreamData failed: {}", .{err});
                    }
                    send_blocked = true;
                    break;
                };
                pending.cursor += chunk_len;
                self.pending_response_bytes -= chunk_len;
                if (is_last) pending.fin_sent = true;
                continue;
            }
            if (pending.body_cursor < pending.body.len) {
                const remaining = pending.body.len - pending.body_cursor;
                const chunk_len = @min(remaining, 1200);
                const is_last = pending.body_cursor + chunk_len == pending.body.len and pending.fin;
                self.sendStreamDataStatic(stream_id, pending.body[pending.body_cursor .. pending.body_cursor + chunk_len], is_last) catch |err| {
                    if (err != error.WouldBlock) {
                        std.log.warn("[NATIVE_CONN_TX] sendStreamData body failed: {}", .{err});
                    }
                    send_blocked = true;
                    break;
                };
                pending.body_cursor += chunk_len;
                if (is_last) pending.fin_sent = true;
                continue;
            }
            if (pending.fin and !pending.fin_sent) {
                self.sendStreamData(stream_id, &.{}, true) catch |err| {
                    if (err != error.WouldBlock) {
                        std.log.warn("[NATIVE_CONN_TX] sendStreamData fin failed: {}", .{err});
                    }
                    send_blocked = true;
                    break;
                };
                pending.fin_sent = true;
            }
            break;
        }

        if (pending.cursor == pending.bytes.len and pending.body_cursor == pending.body.len and pending.fin and pending.fin_sent) {
            // 该响应已全部发完：就地释放资源，不复制到 w_idx（即从队列剔除）
            if (pending.owned) {
                self.allocator.free(pending.bytes);
            }
            if ((stream_id & 3) == 0) self.peer_bidi_streams_closed +|= 1;
            if (self.streams.get(stream_id)) |rs| {
                if (rs.fin_received) {
                    const can_enqueue = self.pending_stream_reclaim.count() < MAX_RETAINED_STREAMS or self.pending_stream_reclaim.contains(stream_id);
                    if (can_enqueue) {
                        self.pending_stream_reclaim.put(self.allocator, stream_id, {}) catch {
                            // 回收集合（InlineStreamSet(64)）已满：直接释放，
                            // 否则该 Stream 永远不会进入 sweep，形成每流 ~1KB 的泄漏。
                            releaseFinReceivedStream(self, stream_id, rs);
                        };
                    } else {
                        releaseFinReceivedStream(self, stream_id, rs);
                    }
                }
            }
        } else {
            // 尚未完全发完（如受 tx_count 或 WouldBlock 限制），保留该响应
            if (w_idx != r_idx) {
                self.pending_responses.items[w_idx] = self.pending_responses.items[r_idx];
            }
            w_idx += 1;
        }
    }
    self.pending_responses.len = w_idx;
    // 该生产者已把所有响应字节显式交给传输层。
    // 受流控或其他阻塞的响应仍留在队列中。
    self.response_producer_drained = w_idx == 0 and congestion.CongestionController.isBbrFamily(self.congestion_ctrl.algo);
}

pub fn tryQueueClose(self: anytype) void {
    if (!self.close_pending) return;
    if (self.appKeysReady()) {
        const slot = self.reserveSpaceFor(.app, true) catch return;
        const pn = self.app_space.next_tx_pn;
        slot.len = self.protectApp(pn, self.close_payload[0..self.close_payload_len], &slot.data) catch {
            self.rollbackPendingTxSlot();
            return;
        };
        self.app_space.next_tx_pn += 1;
        slot.pn = pn;
        slot.tracked = true;
    } else if (self.initial_space.crypto_keys.tx_aead != null) {
        const slot = self.reserveSpaceFor(.initial, true) catch return;
        const pn = self.initial_space.next_tx_pn;
        slot.len = crypto.protectLongPacket(self.crypto_prov, &self.initial_space.crypto_keys, .initial, packet.QUIC_VERSION_V1, self.dcid, self.scid, &.{}, pn, 2, self.close_payload[0..self.close_payload_len], &slot.data) catch {
            self.rollbackPendingTxSlot();
            return;
        };
        self.initial_space.next_tx_pn += 1;
        slot.pn = pn;
        slot.tracked = true;
    } else return;
    self.close_pending = false;
}

/// 本地发送 CONNECTION_CLOSE 后进入 closing，直到 3 PTO 截止。
pub fn close(self: anytype, error_code: u64, reason: []const u8) void {
    self.closeWithKind(false, error_code, reason);
}

pub fn closeWithKind(self: anytype, is_app: bool, error_code: u64, reason: []const u8) void {
    if (self.gate.state == .closing or self.gate.state == .draining or self.gate.state == .closed) return;
    self.gate.state = .closing;
    self.pto_deadline = null;
    self.initial_sent.loss_time = null;
    self.handshake_sent.loss_time = null;
    self.app_sent.loss_time = null;
    for (0..self.gate.tx_count) |i| {
        const queued = &self.pending_tx[(self.gate.tx_head + i) % MAX_PENDING_TX];
        queued.retransmit_reservation = null;
    }
    self.retransmit_ledger.discardSpace(.initial);
    self.retransmit_ledger.discardSpace(.handshake);
    self.retransmit_ledger.discardSpace(.application);
    self.draining_deadline = self.last_activity_ts +| (3 *| self.rtt.computePto(0, true));

    self.close_payload_len = FrameWriter.writeConnectionClose(&self.close_payload, is_app, error_code, if (is_app) null else 0, reason) catch return;
    self.close_pending = true;
    self.tryQueueClose();
}

/// 立即释放已完成且 FIN 已收到的 Stream（回收集合满时的兜底）。
fn releaseFinReceivedStream(self: anytype, stream_id: i64, st: anytype) void {
    const final_size = st.rx_final_size orelse return;
    self.reclaimed_streams.put(self.allocator, stream_id, final_size) catch return;
    _ = self.streams.fetchRemove(stream_id);
    self.releaseStream(st);
    _ = self.stream_rx_delivered.remove(stream_id);
    _ = self.stream_tx_offsets.remove(stream_id);
    _ = self.stream_tx_finished.remove(stream_id);
    _ = self.stream_tx_reset.remove(stream_id);
    _ = self.stream_rx_stop_sending.remove(stream_id);
    _ = self.stream_tx_limits.remove(stream_id);
}

/// 统一释放已标记完成且对端已 FIN 的流表项（marks-then-sweep 的 sweep 点）。
/// 在未处理入站包帧时调用，此时不存在指向 Stream 的悬挂局部指针。
pub fn sweepReclaimableStreams(self: anytype) void {
    if (self.pending_stream_reclaim.count() == 0) return;
    var swept: [64]i64 = undefined;
    var swept_count: usize = 0;
    var iter = self.pending_stream_reclaim.keyIterator();
    while (iter.next()) |key_ptr| {
        if (swept_count >= swept.len) break;
        const stream_id = key_ptr.*;
        const st = self.streams.get(stream_id) orelse {
            swept[swept_count] = stream_id;
            swept_count += 1;
            continue;
        };
        // 对端 FIN 晚于响应发完的流，留待后续 sweep 再检查。
        if (!st.fin_received) continue;
        const final_size = st.rx_final_size orelse continue;
        // 若分配失败，则保留原流并稍后重试。
        self.reclaimed_streams.put(self.allocator, stream_id, final_size) catch continue;
        _ = self.streams.fetchRemove(stream_id);
        // Stream.deinit 内部已自行 allocator.destroy(self)，通过 releaseStream 归还对象池或释放。
        self.releaseStream(st);
        _ = self.stream_rx_delivered.remove(stream_id);
        _ = self.stream_tx_offsets.remove(stream_id);
        _ = self.stream_tx_finished.remove(stream_id);
        _ = self.stream_tx_reset.remove(stream_id);
        _ = self.stream_rx_stop_sending.remove(stream_id);
        _ = self.stream_tx_limits.remove(stream_id);
        swept[swept_count] = stream_id;
        swept_count += 1;
    }
    for (swept[0..swept_count]) |sid| {
        _ = self.pending_stream_reclaim.remove(sid);
    }
}
