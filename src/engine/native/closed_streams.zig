const std = @import("std");

/// Exact final sizes for reclaimed streams. Consecutive stream numbers of the
/// same type and final size share an interval. Gaps remain eligible for opening.
pub const ClosedStreams = struct {
    const Range = struct { first: u64, last: u64, final_size: u64 };

    by_type: [4]std.ArrayListUnmanaged(Range) = @splat(.empty),
    range_count: usize = 0,

    pub fn deinit(self: *ClosedStreams, allocator: std.mem.Allocator) void {
        for (&self.by_type) |*ranges| ranges.deinit(allocator);
    }

    fn lowerBound(ranges: []const Range, ordinal: u64) usize {
        var low: usize = 0;
        var high = ranges.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            if (ranges[mid].last < ordinal) low = mid + 1 else high = mid;
        }
        return low;
    }

    pub fn get(self: *const ClosedStreams, id: i64) ?u64 {
        const stream: u64 = @intCast(id);
        const ranges = self.by_type[stream % 4].items;
        const ordinal = stream / 4;
        const index = lowerBound(ranges, ordinal);
        if (index == ranges.len or ranges[index].first > ordinal) return null;
        return ranges[index].final_size;
    }

    pub fn put(self: *ClosedStreams, allocator: std.mem.Allocator, id: i64, final_size: u64) !void {
        const stream: u64 = @intCast(id);
        const ordinal = stream / 4;
        const ranges = &self.by_type[stream % 4];
        const index = lowerBound(ranges.items, ordinal);
        const next = if (index < ranges.items.len) &ranges.items[index] else null;
        if (next != null and next.?.first <= ordinal) {
            if (next.?.final_size != final_size) return error.FinalSizeViolation;
            return;
        }
        const prev = if (index > 0) &ranges.items[index - 1] else null;
        const join_prev = if (prev) |p| p.last + 1 == ordinal and p.final_size == final_size else false;
        const join_next = if (next) |n| n.first == ordinal + 1 and n.final_size == final_size else false;
        if (join_prev and join_next) {
            prev.?.last = next.?.last;
            _ = ranges.orderedRemove(index);
            self.range_count -= 1;
        } else if (join_prev) {
            prev.?.last = ordinal;
        } else if (join_next) {
            next.?.first = ordinal;
        } else {
            try ranges.insert(allocator, index, .{ .first = ordinal, .last = ordinal, .final_size = final_size });
            self.range_count += 1;
        }
    }
};

test "closed streams: merge exact values without hiding gaps or stream types" {
    const a = std.testing.allocator;
    var streams: ClosedStreams = .{};
    defer streams.deinit(a);
    try streams.put(a, 8, 12);
    try streams.put(a, 0, 12);
    try std.testing.expectEqual(@as(?u64, null), streams.get(4));
    try streams.put(a, 4, 12);
    try streams.put(a, 12, 15);
    try streams.put(a, 2, 0);
    try std.testing.expectEqual(@as(usize, 3), streams.range_count);
    try std.testing.expectEqual(@as(?u64, 12), streams.get(4));
    try std.testing.expectEqual(@as(?u64, 15), streams.get(12));
    try std.testing.expectEqual(@as(?u64, 0), streams.get(2));
    try std.testing.expectEqual(@as(?u64, null), streams.get(6));
    try std.testing.expectError(error.FinalSizeViolation, streams.put(a, 8, 15));
}

test "closed streams: sequential requests remain bounded beyond the previous stream cap" {
    const a = std.testing.allocator;
    var streams: ClosedStreams = .{};
    defer streams.deinit(a);
    const total = 70_000;
    for (0..total) |ordinal| try streams.put(a, @intCast(ordinal * 4), 23);
    try std.testing.expectEqual(@as(usize, 1), streams.range_count);
    try std.testing.expectEqual(@as(?u64, 23), streams.get(0));
    try std.testing.expectEqual(@as(?u64, 23), streams.get((total - 1) * 4));
    try std.testing.expectEqual(@as(?u64, null), streams.get(total * 4));
}
