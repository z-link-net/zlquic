//! zlquic 确定性 fuzz / 语料回放（native 引擎解析边界）。
//!
//! 与 zlink `tests/fuzz.zig` 同模式：固定 seed 的 grammar/corpus 驱动可确定复现，
//! 既可作为 `zig build test-fuzz-smoke` / `test-fuzz-corpus` 测试用例，也可由
//! `zig build fuzz-asan` 编成 ASAN/UBSAN 自 fuzz 二进制（`pub fn main`）。
const std = @import("std");
const zlquic = @import("zlquic");
const packet = zlquic.engine.native.packet;
const frame = zlquic.engine.native.frame;
const transport_params = @import("../src/engine/native/transport_params.zig");
const qpack = zlquic.http3.qpack;
const huffman = zlquic.http3.huffman;

/// 对单个输入执行所有解析器边界检查：任何输入必须返回错误或无进展，不得 panic。
fn fuzzOneInput(allocator: std.mem.Allocator, bytes: []const u8, variant: u64) void {
    // 1) QUIC 报文头：覆盖不同短头 DCID 长度（0..=20）。
    const short_dcid_len: u8 = @intCast(variant % 21);
    _ = packet.Header.parseRaw(bytes, short_dcid_len) catch {};

    // 2) 帧迭代：有界迭代，畸形帧/未知帧类型必须安全返回错误。
    var iter = frame.FrameIterator.init(bytes);
    var frame_count: usize = 0;
    while (frame_count < 64) : (frame_count += 1) {
        const next = iter.next() catch break;
        if (next == null) break;
    }

    // 3) 传输参数：客户端/服务端两个解码入口。
    const expected_scid = zlquic.engine.trait.ConnectionId.init(&[_]u8{ 1, 2, 3, 4 });
    _ = transport_params.decodeClient(allocator, bytes, expected_scid) catch {};
    _ = transport_params.decodeServer(allocator, bytes) catch {};

    // 4) QPACK 头部块与 Huffman 解码。
    var headers: std.ArrayListUnmanaged(qpack.Header) = .empty;
    var strings: std.ArrayListUnmanaged([]const u8) = .empty;
    qpack.decodeHeaders(bytes, &headers, &strings, allocator) catch {};

    var huff_out: std.ArrayListUnmanaged(u8) = .empty;
    huffman.decodeHuffman(bytes, &huff_out, allocator) catch {};
}

const corpus = [_][]const u8{
    // 截断/非法 Fixed-Bit Long Header
    &[_]u8{ 0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4 },
    &[_]u8{ 0x80, 0, 0, 0, 1 },
    // 畸形 STREAM 帧 + 未知帧类型
    &[_]u8{ 0x0a, 0x01, 0x64, 0xaa, 0xbb },
    &[_]u8{ 0x3f, 0x01, 0x02 },
    // 传输参数：截断 varint / 重复参数 / 超长值
    &[_]u8{ 0x01, 0x02, 0xff },
    &[_]u8{ 0x01, 0x04, 0x01, 0x02, 0x03, 0x04, 0x01, 0x04, 0x05, 0x06, 0x07, 0x08 },
    // QPACK 静态表索引越界与 Huffman 截断
    &[_]u8{ 0x00, 0x00, 0xff, 0xff, 0xff, 0xff },
    &[_]u8{ 0x00, 0x00, 0x02, 0x80, 0x03, 0xff, 0xff },
    // 全零 / 全 0xff
    &[_]u8{ 0x00, 0x00, 0x00, 0x00 },
    &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
};

fn runStructuredFuzz(allocator: std.mem.Allocator, seed: u64, iters: usize) void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();
    var buf: [256]u8 = undefined;
    var i: usize = 0;
    while (i < iters) : (i += 1) {
        _ = arena.reset(.retain_capacity);
        const len = rnd.uintLessThan(usize, buf.len + 1);
        for (buf[0..len]) |*b| b.* = rnd.int(u8);
        // 混入已知 corpus 变体，保证合法/边界路径都被覆盖。
        if (i % 17 == 0) {
            const sample = corpus[i % corpus.len];
            const n = @min(sample.len, buf.len);
            @memcpy(buf[0..n], sample[0..n]);
            fuzzOneInput(arena.allocator(), buf[0..n], i);
        } else {
            fuzzOneInput(arena.allocator(), buf[0..len], i);
        }
    }
}

test "fuzz smoke: parse boundary corpus" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for (corpus, 0..) |sample, idx| {
        _ = arena.reset(.retain_capacity);
        fuzzOneInput(arena.allocator(), sample, idx);
    }
}

test "fuzz structured: deterministic QUIC header/frame/params/QPACK grammar" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    runStructuredFuzz(arena.allocator(), 0x5eed_2b5f, 2000);
}

/// ASAN 自 fuzz 入口（供 `zig build fuzz-asan` 产物使用）。
pub fn main() !void {
    const gpa = std.heap.page_allocator;
    const seeds = [_]u64{ 0x1a2b_3c4d, 0x5e6f_7081, 0x9abc_def0, 0x0fed_caba };
    for (seeds) |seed| runStructuredFuzz(gpa, seed, 20_000);
    std.debug.print("zlquic fuzz-asan: completed structured self-fuzz ({d} seeds)\n", .{seeds.len});
}
