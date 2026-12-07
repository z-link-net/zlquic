//! Stream flow-control, credit accounting, and reset handling for the native QUIC connection.
const std = @import("std");
const transport_params = @import("transport_params.zig");
const short_packet = @import("short_packet.zig");
const conn_types = @import("connection_types.zig");
const MAX_RETAINED_STREAMS = conn_types.MAX_RETAINED_STREAMS;
const Stream = conn_types.Stream;
const Frame = conn_types.Frame;

/// Effective cumulative bidi stream credit we have advertised. Falls back
/// to the transport-param baseline when no runtime credit is tracked.
pub fn streamSentLimitBidi(self: anytype) u64 {
    return if (self.max_streams_sent_bidi != 0) self.max_streams_sent_bidi else transport_params.nativeStreamLimits(self.config).bidi;
}

pub fn streamSentLimitUni(self: anytype) u64 {
    return if (self.max_streams_sent_uni != 0) self.max_streams_sent_uni else transport_params.nativeStreamLimits(self.config).uni;
}

pub fn validatePeerSendStream(self: anytype, id: i64) !void {
    if (id < 0) return error.InvalidStreamState;
    const n: u64 = @intCast(id);
    if (self.is_server) {
        switch (n & 3) {
            0 => if (n / 4 >= self.streamSentLimitBidi()) return error.StreamLimitViolation,
            2 => if (n / 4 >= self.streamSentLimitUni()) return error.StreamLimitViolation,
            1 => if (!self.stream_tx_offsets.contains(id) and !self.stream_tx_finished.contains(id)) return error.InvalidStreamState,
            3 => return error.InvalidStreamState,
            else => unreachable,
        }
    } else {
        switch (n & 3) {
            1 => if (n / 4 >= self.streamSentLimitBidi()) return error.StreamLimitViolation,
            3 => if (n / 4 >= self.streamSentLimitUni()) return error.StreamLimitViolation,
            0 => if (!self.stream_tx_offsets.contains(id) and !self.stream_tx_finished.contains(id)) return error.InvalidStreamState,
            2 => return error.InvalidStreamState,
            else => unreachable,
        }
    }
}

pub fn validatePeerStreamCredit(self: anytype, id: i64) !void {
    if (id < 0) return error.InvalidStreamState;
    const n: u64 = @intCast(id);
    if (self.is_server) {
        switch (n & 3) {
            0 => if (n / 4 >= self.streamSentLimitBidi()) return error.StreamLimitViolation,
            2 => return error.InvalidStreamState,
            1, 3 => if (!self.stream_tx_offsets.contains(id) and !self.stream_tx_finished.contains(id)) return error.InvalidStreamState,
            else => unreachable,
        }
    } else {
        switch (n & 3) {
            1 => if (n / 4 >= self.streamSentLimitBidi()) return error.StreamLimitViolation,
            3 => return error.InvalidStreamState,
            0, 2 => if (!self.stream_tx_offsets.contains(id) and !self.stream_tx_finished.contains(id)) return error.InvalidStreamState,
            else => unreachable,
        }
    }
}

pub fn validateReclaimedStream(self: anytype, id: i64, offset: u64, len: usize, fin: bool) !bool {
    const final_size = self.reclaimed_streams.get(id) orelse return false;
    const end = std.math.add(u64, offset, @intCast(len)) catch return error.FinalSizeViolation;
    if (end > final_size or (fin and end != final_size)) return error.FinalSizeViolation;
    return true;
}

pub fn onResetStream(self: anytype, reset: Frame.ResetStreamFrame) !void {
    try self.validatePeerSendStream(reset.stream_id);
    var stream = self.streams.get(reset.stream_id);
    if (stream == null) {
        if (try self.validateReclaimedStream(reset.stream_id, reset.final_size, 0, true)) return;
        if (self.streams.count() + self.reclaimed_streams.range_count >= MAX_RETAINED_STREAMS) return error.StreamStateCapacity;
        const fresh = try self.acquireStream(reset.stream_id);
        errdefer self.releaseStream(fresh);
        try fresh.configureRxFlowControl(transport_params.native_initial_max_stream_data, transport_params.native_initial_max_stream_data);
        const delta = try fresh.previewRxFlowControlDelta(reset.final_size, 0, true);
        if (delta > self.max_data_local -| self.data_received) return error.FlowControlViolation;
        try self.streams.put(self.allocator, reset.stream_id, fresh);
        stream = fresh;
    }
    const st = stream.?;
    const delta = try st.previewRxFlowControlDelta(reset.final_size, 0, true);
    if (delta > self.max_data_local -| self.data_received) return error.FlowControlViolation;
    st.rx_final_size = reset.final_size;
    st.rx_highest_offset = reset.final_size;
    st.reset_received = true;
    st.discardRxBuffers();
    self.data_received += delta;
}

pub fn queueMessageResets(self: anytype) !void {
    while (self.pending_message_resets.count() != 0) {
        var keys = self.pending_message_resets.keyIterator();
        const stream_id = (keys.next() orelse break).*;
        if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
        const final_size = self.stream_tx_offsets.get(stream_id) orelse 0;
        _ = try self.retransmit_ledger.add(.{ .reset_stream = .{ .id = @intCast(stream_id), .code = 0x10e, .final_size = final_size } }, .application, 0, &.{});
        _ = self.pending_message_resets.remove(stream_id);
    }
}

pub fn queueConnectionCredit(self: anytype) !void {
    const window = transport_params.native_initial_max_data;
    if (self.data_consumed +| (window / 2) < self.max_data_local) return;
    const limit = @min(self.data_consumed +| window, (1 << 62) - 1);
    if (limit <= self.max_data_local) return;
    // If the ledger is full, leave the old limit and retry on ACK or TX
    // completion; consumption is retained in data_consumed.
    if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
    _ = try self.retransmit_ledger.add(.{ .max_data = .{ .maximum = limit } }, .application, 0, &.{});
    self.max_data_local = limit;
}

/// RFC 9000 §4.6: as peer-initiated bidi streams complete, slide the
/// cumulative MAX_STREAMS window forward so long-lived connections can keep
/// opening streams beyond the initial transport-param credit. Only active on
/// server connections with injected runtime credit (max_streams_sent_*!=0).
pub fn queueStreamLimits(self: anytype) !void {
    if (self.max_streams_sent_bidi == 0) return;
    const window = transport_params.nativeStreamLimits(self.config).bidi;
    if (self.peer_bidi_streams_closed +| (window / 2) < self.max_streams_sent_bidi) return;
    const desired = @min(self.peer_bidi_streams_closed +| window, (1 << 60));
    if (desired <= self.max_streams_sent_bidi) return;
    // Ledger full: keep the old limit and retry on the next flush/ACK.
    if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
    _ = try self.retransmit_ledger.add(.{ .max_streams = .{ .is_bidi = true, .maximum = desired } }, .application, 0, &.{});
    self.max_streams_sent_bidi = desired;
}

pub fn queueStreamCredits(self: anytype) !void {
    while (self.pending_stream_credit.count() != 0) {
        var keys = self.pending_stream_credit.keyIterator();
        const stream_id = (keys.next() orelse break).*;
        const stream = self.streams.get(stream_id) orelse {
            _ = self.pending_stream_credit.remove(stream_id);
            continue;
        };
        if (stream.rx_final_size != null) {
            _ = self.pending_stream_credit.remove(stream_id);
            continue;
        }
        const limit = @min(stream.rx_bytes_consumed +| stream.rx_window_size, (1 << 62) - 1);
        if (limit <= stream.last_advertised_rx_offset) {
            _ = self.pending_stream_credit.remove(stream_id);
            continue;
        }
        if (!self.retransmit_ledger.canAddAndReserve(1, 0)) return;
        _ = try self.retransmit_ledger.add(.{ .max_stream_data = .{ .id = @intCast(stream_id), .maximum = limit } }, .application, 0, &.{});
        stream.max_rx_data = limit;
        stream.last_advertised_rx_offset = limit;
        _ = self.pending_stream_credit.remove(stream_id);
    }
}

/// Consume a contiguous prefix only after the application releases all
/// borrowed views. Credits remain pending until they can be queued.
pub fn processPeerUniStream(self: anytype, id: i64, stream: *Stream) !void {
    return short_packet.processPeerUniStream(self, id, stream);
}

pub fn consumeStreamData(self: anytype, stream_id: i64, count: usize) !void {
    const stream = self.streams.get(stream_id) orelse return error.StreamNotFound;
    if (count > stream.getRxData().len) return error.InvalidConsume;
    const consumed = stream.rx_bytes_consumed +| count;
    if (stream.rx_final_size == null and consumed +| (stream.rx_window_size / 2) >= stream.last_advertised_rx_offset and
        consumed +| stream.rx_window_size > stream.last_advertised_rx_offset)
    {
        try self.pending_stream_credit.put(self.allocator, stream_id, {});
    }
    try stream.consumeRx(count);
    self.data_consumed += count;
    self.flushRetransmissions();
}
