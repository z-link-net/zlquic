//! Connection-owned retransmission ledger. A range is an indivisible unit: callers
//! choose frame-sized ranges and may send each range in more than one packet.
//! Lost packet records remain until the range is acknowledged so late ACKs work.
const std = @import("std");

pub const Space = enum { initial, handshake, application };
pub const Kind = union(enum) {
    crypto: void,
    stream: struct { id: u64, fin: bool },
    max_data: struct { maximum: u64 },
    max_stream_data: struct { id: u64, maximum: u64 },
    max_streams: struct { is_bidi: bool, maximum: u64 },
    reset_stream: struct { id: u64, code: u64, final_size: u64 },
    retire_connection_id: u64,
};
pub const RangeId = u64;

pub const Range = struct {
    id: RangeId,
    kind: Kind,
    space: Space,
    offset: u64,
    /// Borrowed from the ledger; valid until ACK or deinit.
    payload: []const u8,
};

const Entry = struct { range: Range, ready: bool, loss_epoch: u64 = 0 };
const Copy = struct { id: RangeId, space: Space, packet: u64, token: u64, state: enum { reserved, sent, lost }, loss_epoch: u64 };
pub const Reservation = struct { token: u64 };
pub const AckRange = struct { low: u64, high: u64 };
const MAX_VARINT: u64 = (1 << 62) - 1;

pub const Ledger = struct {
    allocator: std.mem.Allocator,
    entries: []?Entry,
    copies: []?Copy,
    max_payload_bytes: usize,
    payload_bytes: usize = 0,
    next_id: RangeId = 0,
    next_token: u64 = 0,

    /// Slot and byte limits bound memory, including retained lost copies.
    pub fn init(allocator: std.mem.Allocator, max_ranges: usize, max_copies: usize, max_payload_bytes: usize) !Ledger {
        const entries = try allocator.alloc(?Entry, max_ranges);
        errdefer allocator.free(entries);
        const copies = try allocator.alloc(?Copy, max_copies);
        @memset(entries, null);
        @memset(copies, null);
        return .{ .allocator = allocator, .entries = entries, .copies = copies, .max_payload_bytes = max_payload_bytes };
    }

    pub fn deinit(self: *Ledger) void {
        for (self.entries) |entry| if (entry) |e| self.allocator.free(e.range.payload);
        self.allocator.free(self.entries);
        self.allocator.free(self.copies);
        self.* = undefined;
    }

    /// Copies payload into connection-owned storage. Control frames use offset 0
    /// and an empty payload. Each advertised limit is an independent entry;
    /// the caller controls monotonicity and supersession.
    pub fn add(self: *Ledger, kind: Kind, space: Space, offset: u64, payload: []const u8) !RangeId {
        switch (kind) {
            .stream => |stream| {
                if (space != .application) return error.InvalidSpace;
                if (stream.id > MAX_VARINT) return error.InvalidRange;
            },
            .crypto => {},
            .max_data => |frame| {
                if (space != .application) return error.InvalidSpace;
                if (frame.maximum > MAX_VARINT or offset != 0 or payload.len != 0) return error.InvalidRange;
            },
            .max_stream_data => |frame| {
                if (space != .application) return error.InvalidSpace;
                if (frame.id > MAX_VARINT or frame.maximum > MAX_VARINT or offset != 0 or payload.len != 0) return error.InvalidRange;
            },
            .max_streams => |frame| {
                if (space != .application) return error.InvalidSpace;
                if (frame.maximum > MAX_VARINT or offset != 0 or payload.len != 0) return error.InvalidRange;
            },
            .retire_connection_id => |sequence| {
                if (space != .application) return error.InvalidSpace;
                if (sequence > MAX_VARINT or offset != 0 or payload.len != 0) return error.InvalidRange;
            },
            .reset_stream => |frame| {
                if (space != .application) return error.InvalidSpace;
                if (frame.id > MAX_VARINT or frame.code > MAX_VARINT or frame.final_size > MAX_VARINT or offset != 0 or payload.len != 0) return error.InvalidRange;
            },
        }
        if (payload.len == 0) switch (kind) {
            .crypto => return error.EmptyRange,
            .stream => |s| if (!s.fin) return error.EmptyRange,
            .max_data, .max_stream_data, .max_streams, .reset_stream, .retire_connection_id => {},
        };
        const end = std.math.add(u64, offset, std.math.cast(u64, payload.len) orelse return error.InvalidRange) catch return error.InvalidRange;
        if (end > MAX_VARINT) return error.InvalidRange;
        if (payload.len > self.max_payload_bytes - self.payload_bytes) return error.PayloadLimit;
        const slot = for (self.entries) |*entry| {
            if (entry.* == null) break entry;
        } else return error.RangeLimit;
        if (self.next_id == std.math.maxInt(RangeId)) return error.IdExhausted;
        const owned = try self.allocator.dupe(u8, payload);
        const id = self.next_id;
        self.next_id += 1;
        slot.* = .{ .range = .{ .id = id, .kind = kind, .space = space, .offset = offset, .payload = owned }, .ready = true };
        self.payload_bytes += payload.len;
        return id;
    }

    /// Check admission for a batch and its first packet copies. The caller
    /// must still roll back if an allocation fails after this check.
    pub fn canAddAndReserve(self: *const Ledger, ranges: usize, bytes: usize) bool {
        if (bytes > self.max_payload_bytes - self.payload_bytes) return false;
        var free_entries: usize = 0;
        for (self.entries) |entry| if (entry == null) {
            free_entries += 1;
        };
        var free_copies: usize = 0;
        for (self.copies) |copy| if (copy == null) {
            free_copies += 1;
        };
        return ranges <= free_entries and ranges <= free_copies;
    }

    /// Roll back an entry that has not been reserved or sent.
    pub fn removeUnsent(self: *Ledger, id: RangeId) !void {
        if (self.find(id) == null) return error.UnknownRange;
        for (self.copies) |copy| if (copy) |c| {
            if (c.id == id) return error.RangeInUse;
        };
        self.remove(id);
    }

    /// Select a range in this space, skipping ranges already reserved. Probe
    /// includes in-flight ranges. Returned payload is borrowed only until ACK,
    /// discard or deinit; use copyPayload for a reservation's owned snapshot.
    pub fn select(self: *const Ledger, space: Space, probe: bool) ?Range {
        for (self.entries) |entry| if (entry) |e| {
            if (e.range.space != space or (!probe and !e.ready)) continue;
            var reserved = false;
            for (self.copies) |copy| if (copy) |c| {
                if (c.id == e.range.id and c.state == .reserved) {
                    reserved = true;
                    break;
                }
            };
            if (!reserved) return e.range;
        };
        return null;
    }

    /// Compatibility helper; prefer space-specific select.
    pub fn nextReady(self: *const Ledger) ?Range {
        for ([_]Space{ .initial, .handshake, .application }) |space| {
            if (self.select(space, false)) |range| return range;
        }
        return null;
    }

    /// Reserve before packet construction or transmission. probe permits PTO
    /// to send an in-flight range. A reservation owns a copy slot until commit
    /// or cancel, even if an older packet is acknowledged in the meantime.
    pub fn reserve(self: *Ledger, id: RangeId, space: Space, packet: u64, probe: bool) !Reservation {
        const entry = self.find(id) orelse return error.UnknownRange;
        if (packet > MAX_VARINT) return error.InvalidRange;
        if (entry.range.space != space) return error.InvalidSpace;
        if (!probe and !entry.ready) return error.NotReady;
        for (self.copies) |copy| if (copy) |c| {
            if (c.id == id and c.state == .reserved) return error.AlreadyReserved;
            if (c.id == id and c.space == space and c.packet == packet) return error.DuplicateCopy;
        };
        const slot = for (self.copies) |*copy| {
            if (copy.* == null) break copy;
        } else return error.CopyLimit;
        if (self.next_token == std.math.maxInt(u64)) return error.IdExhausted;
        const token = self.next_token;
        self.next_token += 1;
        slot.* = .{ .id = id, .space = space, .packet = packet, .token = token, .state = .reserved, .loss_epoch = entry.loss_epoch };
        return .{ .token = token };
    }

    /// Copy into caller-owned storage; no ledger pointer escapes the call.
    /// If an earlier copy was ACKed, the reservation is still cancellable.
    pub fn copyPayload(self: *Ledger, reservation: Reservation, buffer: []u8) !struct { kind: Kind, offset: u64, len: usize } {
        const slot = self.findReservation(reservation) orelse return error.UnknownReservation;
        const entry = self.find(slot.id) orelse return error.AlreadyAcknowledged;
        if (buffer.len < entry.range.payload.len) return error.BufferTooSmall;
        @memcpy(buffer[0..entry.range.payload.len], entry.range.payload);
        return .{ .kind = entry.range.kind, .offset = entry.range.offset, .len = entry.range.payload.len };
    }

    /// After sending, commit cannot fail due to capacity. If an older copy was
    /// ACKed, the slot is released and AlreadyAcknowledged is returned.
    pub fn commit(self: *Ledger, reservation_id: Reservation) !void {
        const slot = self.findReservation(reservation_id) orelse return error.UnknownReservation;
        const entry = self.find(slot.id) orelse {
            self.cancel(reservation_id) catch unreachable;
            return error.AlreadyAcknowledged;
        };
        slot.state = .sent;
        if (entry.loss_epoch == slot.loss_epoch) entry.ready = false;
    }

    pub fn cancel(self: *Ledger, reservation_id: Reservation) !void {
        for (self.copies) |*copy| if (copy.*) |c| {
            if (c.token == reservation_id.token and c.state == .reserved) {
                copy.* = null;
                return;
            }
        };
        return error.UnknownReservation;
    }

    fn findReservation(self: *Ledger, reservation_id: Reservation) ?*Copy {
        for (self.copies) |*copy| if (copy.*) |*c| {
            if (c.token == reservation_id.token and c.state == .reserved) return c;
        };
        return null;
    }

    /// Idempotent for duplicate loss notifications. An old loss must not make
    /// a later retransmission ready again after that loss was already handled.
    pub fn lost(self: *Ledger, space: Space, packet: u64) void {
        for (self.copies) |*copy| if (copy.*) |*c| {
            if (c.space == space and c.packet == packet and c.state == .sent) {
                c.state = .lost;
                if (self.find(c.id)) |entry| {
                    entry.ready = true;
                    entry.loss_epoch +%= 1;
                }
            }
        };
    }

    /// ACKing any retained copy confirms the whole range, including after loss.
    pub fn ack(self: *Ledger, space: Space, packet: u64) void {
        for (self.copies) |copy| if (copy) |c| {
            if (c.space == space and c.packet == packet and c.state != .reserved) self.remove(c.id);
        };
    }

    /// Match retained packet numbers against prevalidated ACK intervals, without
    /// iterating the packet number domain. All intervals are checked before any
    /// mutation. The caller must validate that the peer did not ACK unsent PNs.
    pub fn ackRanges(self: *Ledger, space: Space, ranges: []const AckRange) !void {
        for (ranges) |range| {
            if (range.low > range.high or range.high > MAX_VARINT) return error.InvalidAckRange;
        }
        for (self.copies) |copy| if (copy) |c| {
            if (c.space != space or c.state == .reserved) continue;
            for (ranges) |range| {
                if (c.packet >= range.low and c.packet <= range.high) {
                    self.remove(c.id);
                    break;
                }
            }
        };
    }

    /// Abandon an encryption level, invalidating all outstanding reservations.
    pub fn discardSpace(self: *Ledger, space: Space) void {
        for (self.entries) |*entry| if (entry.*) |e| {
            if (e.range.space == space) {
                self.payload_bytes -= e.range.payload.len;
                self.allocator.free(e.range.payload);
                entry.* = null;
            }
        };
        for (self.copies) |*copy| if (copy.*) |c| {
            if (c.space == space) copy.* = null;
        };
    }

    fn find(self: *Ledger, id: RangeId) ?*Entry {
        for (self.entries) |*entry| if (entry.*) |*e| {
            if (e.range.id == id) return e;
        };
        return null;
    }

    fn remove(self: *Ledger, id: RangeId) void {
        for (self.entries) |*entry| if (entry.*) |e| {
            if (e.range.id == id) {
                self.payload_bytes -= e.range.payload.len;
                self.allocator.free(e.range.payload);
                entry.* = null;
                break;
            }
        };
        for (self.copies) |*copy| if (copy.*) |c| {
            if (c.id == id and c.state != .reserved) copy.* = null;
        };
    }
};

test "late ACK, duplicate loss and packet number space isolation" {
    var ledger = try Ledger.init(std.testing.allocator, 2, 4, 32);
    defer ledger.deinit();
    var source = [_]u8{ 1, 2, 3 };
    const id = try ledger.add(.{ .crypto = {} }, .initial, 10, &source);
    source[0] = 9;
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, ledger.nextReady().?.payload);
    try ledger.commit(try ledger.reserve(id, .initial, 7, false));
    ledger.lost(.handshake, 7);
    ledger.ack(.handshake, 7);
    try std.testing.expect(ledger.nextReady() == null);
    ledger.lost(.initial, 7);
    try ledger.commit(try ledger.reserve(id, .initial, 8, false));
    ledger.lost(.initial, 7);
    try std.testing.expect(ledger.nextReady() == null);
    ledger.ack(.initial, 7);
    try std.testing.expect(ledger.nextReady() == null);
    try std.testing.expectEqual(@as(usize, 0), ledger.payload_bytes);
    ledger.lost(.initial, 8);
    ledger.ack(.initial, 8);
    try std.testing.expectError(error.UnknownRange, ledger.reserve(id, .initial, 9, false));
}

test "out of order ACKs release all copies and packet may carry multiple ranges" {
    var ledger = try Ledger.init(std.testing.allocator, 3, 5, 5);
    defer ledger.deinit();
    const a = try ledger.add(.{ .stream = .{ .id = 4, .fin = false } }, .application, 0, "abc");
    const b = try ledger.add(.{ .stream = .{ .id = 4, .fin = true } }, .application, 3, "de");
    try ledger.commit(try ledger.reserve(a, .application, 1, false));
    try ledger.commit(try ledger.reserve(b, .application, 1, false));
    ledger.lost(.application, 1);
    try ledger.commit(try ledger.reserve(a, .application, 2, false));
    try ledger.commit(try ledger.reserve(b, .application, 3, false));
    ledger.ack(.application, 3);
    try std.testing.expectEqual(@as(usize, 3), ledger.payload_bytes);
    ledger.ack(.application, 1);
    try std.testing.expectEqual(@as(usize, 0), ledger.payload_bytes);
    ledger.ack(.application, 2);
    _ = try ledger.add(.{ .crypto = {} }, .application, 0, "12345");
}

test "limits, invalid ranges and retained copies fail closed" {
    var ledger = try Ledger.init(std.testing.allocator, 1, 1, 2);
    defer ledger.deinit();
    try std.testing.expectError(error.EmptyRange, ledger.add(.{ .crypto = {} }, .application, 0, ""));
    try std.testing.expectError(error.InvalidRange, ledger.add(.{ .crypto = {} }, .initial, std.math.maxInt(u64), "a"));
    try std.testing.expectError(error.PayloadLimit, ledger.add(.{ .crypto = {} }, .application, 0, "abc"));
    const id = try ledger.add(.{ .stream = .{ .id = 1, .fin = true } }, .application, 0, "");
    try std.testing.expectError(error.RangeLimit, ledger.add(.{ .crypto = {} }, .application, 0, "a"));
    try ledger.commit(try ledger.reserve(id, .application, 1, false));
    ledger.lost(.application, 1);
    try std.testing.expectError(error.DuplicateCopy, ledger.reserve(id, .application, 1, false));
    try std.testing.expectError(error.CopyLimit, ledger.reserve(id, .application, 2, false));
    try std.testing.expect(ledger.nextReady() != null);
    ledger.ack(.application, 1);
    _ = try ledger.add(.{ .crypto = {} }, .application, 0, "ab");
}

test "PTO reservation survives late ACK without borrowing payload" {
    var ledger = try Ledger.init(std.testing.allocator, 1, 2, 8);
    defer ledger.deinit();
    const id = try ledger.add(.{ .crypto = {} }, .handshake, 5, "data");
    try std.testing.expectError(error.InvalidSpace, ledger.reserve(id, .initial, 1, false));
    try ledger.commit(try ledger.reserve(id, .handshake, 1, false));
    const probe = try ledger.reserve(id, .handshake, 2, true);
    var buf: [4]u8 = undefined;
    _ = try ledger.copyPayload(probe, &buf);
    ledger.ack(.handshake, 1);
    try std.testing.expectEqualSlices(u8, "data", &buf);
    try std.testing.expectError(error.AlreadyAcknowledged, ledger.copyPayload(probe, &buf));
    try std.testing.expectError(error.AlreadyAcknowledged, ledger.commit(probe));
    try std.testing.expectError(error.UnknownReservation, ledger.cancel(probe));
    const next = try ledger.add(.{ .crypto = {} }, .handshake, 9, "x");
    const canceled = try ledger.reserve(next, .handshake, 3, false);
    try ledger.cancel(canceled);
    try ledger.commit(try ledger.reserve(next, .handshake, 4, false));
}

test "space selection probe and discard invalidate reservations" {
    var ledger = try Ledger.init(std.testing.allocator, 3, 3, 16);
    defer ledger.deinit();
    const initial = try ledger.add(.{ .crypto = {} }, .initial, 0, "i");
    const hs = try ledger.add(.{ .crypto = {} }, .handshake, 0, "hs");
    const reserved = try ledger.reserve(initial, .initial, 1, false);
    try std.testing.expect(ledger.select(.initial, true) == null);
    try std.testing.expectEqual(hs, ledger.select(.handshake, false).?.id);
    try ledger.commit(try ledger.reserve(hs, .handshake, 2, false));
    try std.testing.expect(ledger.select(.handshake, false) == null);
    try std.testing.expectEqual(hs, ledger.select(.handshake, true).?.id);
    ledger.discardSpace(.initial);
    try std.testing.expectError(error.UnknownReservation, ledger.cancel(reserved));
    try std.testing.expectEqual(@as(usize, 2), ledger.payload_bytes);
    ledger.ack(.handshake, 2);
    try std.testing.expectEqual(@as(usize, 0), ledger.payload_bytes);
}

test "ACK ranges handle lost packets and reject invalid ranges atomically" {
    var ledger = try Ledger.init(std.testing.allocator, 2, 4, 8);
    defer ledger.deinit();
    const a = try ledger.add(.{ .crypto = {} }, .initial, 0, "a");
    const b = try ledger.add(.{ .crypto = {} }, .initial, 1, "b");
    try ledger.commit(try ledger.reserve(a, .initial, 1, false));
    try ledger.commit(try ledger.reserve(b, .initial, 4, false));
    ledger.lost(.initial, 1);
    try std.testing.expectError(error.InvalidAckRange, ledger.ackRanges(.initial, &.{ .{ .low = 1, .high = 1 }, .{ .low = 5, .high = 4 } }));
    try std.testing.expectEqual(@as(usize, 2), ledger.payload_bytes);
    try ledger.ackRanges(.handshake, &.{.{ .low = 0, .high = MAX_VARINT }});
    try std.testing.expectEqual(@as(usize, 2), ledger.payload_bytes);
    try ledger.ackRanges(.initial, &.{ .{ .low = 1, .high = 1 }, .{ .low = 4, .high = 4 } });
    try std.testing.expectEqual(@as(usize, 0), ledger.payload_bytes);
}

test "QUIC varint bounds and explicit capacity failure" {
    var ledger = try Ledger.init(std.testing.allocator, 1, 0, 1);
    defer ledger.deinit();
    try std.testing.expectError(error.InvalidRange, ledger.add(.{ .crypto = {} }, .initial, MAX_VARINT, "a"));
    try std.testing.expectError(error.InvalidRange, ledger.add(.{ .stream = .{ .id = MAX_VARINT + 1, .fin = true } }, .application, 0, ""));
    const id = try ledger.add(.{ .crypto = {} }, .initial, MAX_VARINT - 1, "a");
    try std.testing.expectError(error.InvalidRange, ledger.reserve(id, .initial, MAX_VARINT + 1, false));
    try std.testing.expectError(error.CopyLimit, ledger.reserve(id, .initial, 1, false));
}

test "flow control frames retain independent values through loss and probe" {
    var ledger = try Ledger.init(std.testing.allocator, 3, 5, 0);
    defer ledger.deinit();
    const old = try ledger.add(.{ .max_data = .{ .maximum = 10 } }, .application, 0, "");
    const newer = try ledger.add(.{ .max_data = .{ .maximum = 20 } }, .application, 0, "");
    const stream = try ledger.add(.{ .max_stream_data = .{ .id = 7, .maximum = 30 } }, .application, 0, "");
    try ledger.commit(try ledger.reserve(old, .application, 1, false));
    try ledger.commit(try ledger.reserve(newer, .application, 2, false));
    try ledger.commit(try ledger.reserve(stream, .application, 3, false));
    ledger.lost(.application, 1);
    const retry = try ledger.reserve(old, .application, 4, false);
    const copied = try ledger.copyPayload(retry, &.{});
    try std.testing.expectEqual(@as(usize, 0), copied.len);
    try std.testing.expectEqual(@as(u64, 10), copied.kind.max_data.maximum);
    try ledger.commit(retry);
    const probe = try ledger.reserve(stream, .application, 5, true);
    const stream_copy = try ledger.copyPayload(probe, &.{});
    try std.testing.expectEqual(@as(u64, 7), stream_copy.kind.max_stream_data.id);
    try std.testing.expectEqual(@as(u64, 30), stream_copy.kind.max_stream_data.maximum);
    ledger.ack(.application, 3);
    try std.testing.expectError(error.AlreadyAcknowledged, ledger.copyPayload(probe, &.{}));
    try std.testing.expectError(error.AlreadyAcknowledged, ledger.commit(probe));
    ledger.ack(.application, 1);
    try std.testing.expectError(error.UnknownRange, ledger.reserve(old, .application, 6, true));
    const newer_probe = try ledger.reserve(newer, .application, 7, true);
    const newer_copy = try ledger.copyPayload(newer_probe, &.{});
    try std.testing.expectEqual(@as(u64, 20), newer_copy.kind.max_data.maximum);
    try ledger.cancel(newer_probe);
    try ledger.ackRanges(.application, &.{.{ .low = 2, .high = 2 }});
    try std.testing.expect(ledger.select(.application, true) == null);
    try std.testing.expectEqual(@as(usize, 0), ledger.payload_bytes);
}

test "flow control frame admission validates fields and space" {
    var ledger = try Ledger.init(std.testing.allocator, 2, 2, 1);
    defer ledger.deinit();
    const data: Kind = .{ .max_data = .{ .maximum = MAX_VARINT } };
    try std.testing.expectError(error.InvalidSpace, ledger.add(data, .handshake, 0, ""));
    try std.testing.expectError(error.InvalidRange, ledger.add(data, .application, 1, ""));
    try std.testing.expectError(error.InvalidRange, ledger.add(data, .application, 0, "x"));
    try std.testing.expectError(error.InvalidRange, ledger.add(.{ .max_data = .{ .maximum = MAX_VARINT + 1 } }, .application, 0, ""));
    try std.testing.expectError(error.InvalidRange, ledger.add(.{ .max_stream_data = .{ .id = MAX_VARINT + 1, .maximum = 0 } }, .application, 0, ""));
    try std.testing.expectError(error.InvalidRange, ledger.add(.{ .max_stream_data = .{ .id = 0, .maximum = MAX_VARINT + 1 } }, .application, 0, ""));
    _ = try ledger.add(data, .application, 0, "");
    _ = try ledger.add(.{ .max_stream_data = .{ .id = MAX_VARINT, .maximum = MAX_VARINT } }, .application, 0, "");
}
