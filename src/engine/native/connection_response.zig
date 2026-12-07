//! Response queuing, connection close, and stream reclaim sweeping for the native QUIC connection.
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

/// P1-opt: 接管「已拥有」的响应字节并入队（调用方经 ArrayList.toOwnedSlice 取得，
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

/// P0-opt: 静态预编码模板零拷贝入队（直接借用静态切片，零分配、零拷贝）
pub fn queueResponseStatic(self: anytype, stream_id: i64, bytes: []const u8) !void {
    if (bytes.len > MAX_PENDING_RESPONSE_BYTES -| self.pending_response_bytes) return error.ResponseTooLarge;
    const gop = try self.pending_responses.getOrPut(self.allocator, stream_id);
    if (gop.found_existing) return error.ResponseAlreadyQueued;
    gop.value_ptr.* = .{ .bytes = bytes, .cursor = 0, .owned = false };
    self.pending_response_bytes += bytes.len;
}

pub fn flushResponses(self: anytype) void {
    if (self.gate.state != .established or self.pending_responses.count() == 0) return;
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

        while (self.gate.tx_count + 1 < MAX_PENDING_TX and pending.cursor < pending.bytes.len) {
            const remaining = pending.bytes.len - pending.cursor;
            const chunk_len = @min(remaining, 1200);
            const is_static = !pending.owned;
            const send_res = if (is_static)
                self.sendStreamDataStatic(stream_id, pending.bytes[pending.cursor .. pending.cursor + chunk_len], pending.cursor + chunk_len == pending.bytes.len)
            else
                self.sendStreamData(stream_id, pending.bytes[pending.cursor .. pending.cursor + chunk_len], pending.cursor + chunk_len == pending.bytes.len);
            send_res catch |err| {
                if (err != error.WouldBlock) {
                    std.log.warn("[NATIVE_CONN_TX] sendStreamData failed: {}", .{err});
                }
                send_blocked = true;
                break;
            };
            pending.cursor += chunk_len;
        }

        if (pending.cursor == pending.bytes.len) {
            // 该响应已全部发完：就地释放资源，不复制到 w_idx（即从队列剔除）
            self.pending_response_bytes -= pending.bytes.len;
            if (pending.owned) {
                self.allocator.free(pending.bytes);
            }
            if ((stream_id & 3) == 0) self.peer_bidi_streams_closed +|= 1;
            if (self.streams.get(stream_id)) |rs| {
                if (rs.fin_received) {
                    if (self.pending_stream_reclaim.count() < MAX_RETAINED_STREAMS or self.pending_stream_reclaim.contains(stream_id)) {
                        self.pending_stream_reclaim.put(self.allocator, stream_id, {}) catch {
                            swallowed.note(.stream_reclaim);
                        };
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
    // This producer explicitly handed all response bytes to the transport.
    // A flow-controlled or otherwise blocked response remains in the queue.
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
        // If allocation fails, retain the original stream and retry later.
        self.reclaimed_streams.put(self.allocator, stream_id, final_size) catch continue;
        _ = self.streams.fetchRemove(stream_id);
        // Stream.deinit 内部已自行 allocator.destroy(self)，通过 releaseStream 归还对象池或释放。
        self.releaseStream(st);
        _ = self.stream_tx_offsets.remove(stream_id);
        _ = self.stream_tx_finished.remove(stream_id);
        _ = self.stream_tx_limits.remove(stream_id);
        swept[swept_count] = stream_id;
        swept_count += 1;
    }
    for (swept[0..swept_count]) |sid| {
        _ = self.pending_stream_reclaim.remove(sid);
    }
}
