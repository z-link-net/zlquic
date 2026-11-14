// swallowed.zig — zlquic 引擎/传输路径的吞错计数点。
//
// 规范：禁止裸 `catch {}`。ACK 入队、重传取消、TX 驱动、poll 等失败没有
// 返回通道时，至少累加原子计数，避免队列满/OOM 在生产环境中完全不可见。

const std = @import("std");

pub const Site = enum(u8) {
    ack_queue,
    retransmit_cancel,
    stream_reclaim,
    tx_drive,
    poll,
    qpack_alloc,
    deinit_put,
    bench_ingest,
    thread_yield,
    early_pkt,
};

const SLOT_COUNT = 16;

var counters = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** SLOT_COUNT;

comptime {
    if (@typeInfo(Site).@"enum".fields.len > SLOT_COUNT) @compileError("Site 分类超过 SLOT_COUNT");
}

pub inline fn note(site: Site) void {
    _ = counters[@intFromEnum(site)].fetchAdd(1, .monotonic);
}

pub inline fn count(site: Site) u64 {
    return counters[@intFromEnum(site)].load(.monotonic);
}

test "swallowed: poll counter accumulates" {
    const before = count(.poll);
    note(.poll);
    try std.testing.expectEqual(before + 1, count(.poll));
}
