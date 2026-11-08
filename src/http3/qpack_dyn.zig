// http3/qpack_dyn.zig
// QPACK 动态表状态机（RFC 9204 §2-4）
//
// 职责：
//   - 动态表环形缓冲区管理（插入、驱逐、查询）
//   - QPACK encoder stream 指令解析（Insert With Name Reference / Literal Name /
//     Set Capacity / Duplicate）
//   - Required Insert Count 与 Known Insert Count 同步
//   - 响应头块中动态表索引引用的解码
//
// RFC 9204 关键约束：
//   - 动态表索引从 STATIC_TABLE.len（99）开始计数
//   - Insert Count 从 0 开始，每条插入指令 +1
//   - 响应头块的 Required Insert Count（RIC）指示解码所需的最小 Insert Count
//   - 动态表索引 0 对应最新插入的条目（RFC 9204 §3.2.4）

const std = @import("std");
const qpack = @import("qpack.zig");
const huffman = @import("huffman.zig");

/// 动态表最大容量（字节），与 SETTINGS_QPACK_MAX_TABLE_CAPACITY 对齐
pub const DEFAULT_MAX_TABLE_CAPACITY: u32 = 4096;
/// 动态表最大条目数（环形缓冲区上限）
pub const MAX_ENTRIES: usize = 256;
/// 静态表大小（用于动态索引偏移）
pub const STATIC_TABLE_LEN: usize = qpack.STATIC_TABLE.len;

/// 动态表条目：name/value 引用 encoder stream 上分配的缓冲区
pub const DynEntry = struct {
    name: []const u8 = "",
    value: []const u8 = "",
    /// 该条目字节数（name + value + 32 字节开销，RFC 9204 §3.2.1）
    size: u32 = 0,
};

/// QPACK 动态表状态机
///
/// 单线程使用（一个连接对应一个，回调不重入）。
/// 若为 null，表示不使用动态表（静态表 only 模式）。
pub const DynTable = struct {
    /// 环形缓冲区：entries[insert_count % MAX_ENTRIES] 为最新插入
    entries: [MAX_ENTRIES]DynEntry = [_]DynEntry{.{}} ** MAX_ENTRIES,
    /// 已插入条目总数（RFC 9204 Insert Count）
    insert_count: u64 = 0,
    /// 当前表内字节数（含开销）
    current_size: u32 = 0,
    /// Current capacity, changed by encoder instructions.
    max_capacity: u32 = DEFAULT_MAX_TABLE_CAPACITY,
    /// Maximum advertised to the peer via SETTINGS, independent of current capacity.
    allowed_capacity: u32 = DEFAULT_MAX_TABLE_CAPACITY,
    /// 已驱逐条目数（P2-2: 用于计算实际有效表长）
    drained_count: u64 = 0,
    /// 用于释放 encoder stream 分配的字符串
    allocator: std.mem.Allocator = std.heap.page_allocator,
    /// 已分配的字符串列表（deinit 时统一释放）
    allocated: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },

    /// 计算条目大小：name.len + value.len + 32（RFC 9204 §3.2.1）
    fn entrySize(name: []const u8, value: []const u8) u32 {
        return @intCast(name.len + value.len + 32);
    }

    pub fn init(allocator: std.mem.Allocator) DynTable {
        return .{ .allocator = allocator };
    }

    /// Create a table with the capacity advertised by the local endpoint.
    pub fn initWithLimit(allocator: std.mem.Allocator, limit: u32) DynTable {
        return .{ .allocator = allocator, .allowed_capacity = limit, .max_capacity = 0 };
    }

    pub fn deinit(self: *DynTable) void {
        for (self.allocated.items) |s| {
            self.allocator.free(s);
        }
        self.allocated.deinit(self.allocator);
    }

    /// 处理 QPACK encoder stream 上的指令序列（RFC 9204 §4.3）
    /// 返回消耗的字节数
    pub fn feedEncoderStream(self: *DynTable, data: []const u8) !usize {
        var pos: usize = 0;
        while (pos < data.len) {
            const b = data[pos];
            if ((b & 0x80) != 0) {
                // 1xxxxxxx: Insert With Name Reference (RFC 9204 §4.3.2)
                const is_static = (b & 0x40) != 0;
                const name_idx_int = try decodePrefixedInteger(data, pos, 6);
                pos = name_idx_int.next;
                const name: []const u8 = if (is_static) blk: {
                    if (name_idx_int.value >= STATIC_TABLE_LEN) return error.InvalidQpackIndex;
                    break :blk qpack.STATIC_TABLE[name_idx_int.value].name;
                } else blk: {
                    const dyn_idx = name_idx_int.value;
                    if (dyn_idx >= self.tableLen()) return error.InvalidQpackIndex;
                    const entry = self.lookup(dyn_idx) orelse return error.InvalidQpackIndex;
                    break :blk entry.name;
                };
                const val_str = try decodeString(data, pos, self.allocator, &self.allocated);
                pos = val_str.next;
                try self.insert(name, val_str.bytes);
            } else if ((b & 0xc0) == 0x40) {
                // 01xxxxxx: Insert With Literal Name (RFC 9204 §4.3.3)
                // 首字节: 01H + 5-bit Name Length
                const name_str = try decodePrefixedString(data, pos, 5, self.allocator, &self.allocated);
                pos = name_str.next;
                // 值: H + 7-bit Value Length
                const val_str = try decodePrefixedString(data, pos, 7, self.allocator, &self.allocated);
                pos = val_str.next;
                try self.insert(name_str.bytes, val_str.bytes);
            } else if ((b & 0xe0) == 0x20) {
                // 001xxxxx: Set Dynamic Table Capacity (RFC 9204 §4.3.1)
                const cap_int = try decodePrefixedInteger(data, pos, 5);
                pos = cap_int.next;
                if (cap_int.value > self.allowed_capacity) return error.QpackCapacityExceeded;
                self.max_capacity = @intCast(cap_int.value);
                self.evict();
            } else if ((b & 0xe0) == 0x00) {
                // 000xxxxx: Duplicate (RFC 9204 §4.3.4)
                // 格式: 000 + 5-bit Duplicate Index
                const dup_idx_int = try decodePrefixedInteger(data, pos, 5);
                pos = dup_idx_int.next;
                if (dup_idx_int.value >= self.tableLen()) return error.InvalidQpackIndex;
                const dup = self.lookup(dup_idx_int.value) orelse return error.InvalidQpackIndex;
                try self.insert(dup.name, dup.value);
            } else {
                return error.InvalidQpackInstruction;
            }
        }
        return pos;
    }

    /// 插入新条目到动态表，必要时驱逐旧条目
    pub fn insert(self: *DynTable, name: []const u8, value: []const u8) !void {
        const total = std.math.add(usize, name.len, value.len) catch return error.QpackCapacityExceeded;
        const size_usize = std.math.add(usize, total, 32) catch return error.QpackCapacityExceeded;
        if (size_usize > self.max_capacity) return error.QpackCapacityExceeded;
        const size: u32 = @intCast(size_usize);
        if (self.tableLen() == MAX_ENTRIES) return error.QpackCapacityExceeded;
        // 驱逐旧条目直到有空间
        while (size > self.max_capacity - self.current_size and self.insert_count > 0) {
            self.evictOldest();
        }
        const idx = self.insert_count % MAX_ENTRIES;
        self.entries[idx] = .{ .name = name, .value = value, .size = size };
        self.insert_count += 1;
        self.current_size += size;
    }

    fn evictOldest(self: *DynTable) void {
        if (self.tableLen() == 0) return;
        const oldest_idx = (self.insert_count - self.tableLen()) % MAX_ENTRIES;
        const entry = self.entries[oldest_idx];
        if (entry.size == 0) return;
        self.current_size -= entry.size;
        self.entries[oldest_idx] = .{};
        self.drained_count += 1; // P2-2: 跟踪驱逐计数
    }

    fn tableLen(self: *const DynTable) usize {
        // P2-2: 实际有效表长 = 已插入 - 已驱逐，上限 MAX_ENTRIES
        if (self.insert_count <= self.drained_count) return 0;
        return @min(self.insert_count - self.drained_count, MAX_ENTRIES);
    }

    fn evict(self: *DynTable) void {
        while (self.current_size > self.max_capacity and self.insert_count > 0) {
            self.evictOldest();
        }
    }

    fn clear(self: *DynTable) void {
        self.entries = [_]DynEntry{.{}} ** MAX_ENTRIES;
        self.current_size = 0;
        self.drained_count = self.insert_count; // P2-2: 所有条目都被驱逐
    }

    /// 查询动态表索引（0-based，相对于动态表起始）
    /// 返回对应条目；索引超出范围返回 null
    pub fn lookup(self: *const DynTable, dyn_index: usize) ?DynEntry {
        if (dyn_index >= self.tableLen()) return null;
        // 动态表索引 0 对应最新插入的条目（RFC 9204 §3.2.4）
        const abs_idx = (self.insert_count - 1 - dyn_index) % MAX_ENTRIES;
        const entry = self.entries[abs_idx];
        if (entry.size == 0) return null;
        return entry;
    }

    /// Decode the wire-encoded count only; reconstructing the Required Insert
    /// Count also needs table capacity and the total number of inserts.
    /// RFC 9204 §4.5.1
    pub fn decodeRequiredInsertCount(data: []const u8) !struct { ric: u64, next: usize } {
        if (data.len < 2) return error.IncompleteHeaderBlock;
        const b = data[0];
        var ric: u64 = b;
        var pos: usize = 1;
        if (ric == 0xff) {
            const extra = try decodeVarInt(data[pos..]);
            ric = std.math.add(u64, ric, extra.val) catch return error.QpackIntegerOverflow;
            pos += extra.len;
        }
        return .{ .ric = ric, .next = pos };
    }

    /// 检查 Known Insert Count 是否 >= Required Insert Count
    /// 若 RIC == 0，表示头块不依赖动态表
    pub fn canDecode(self: *const DynTable, ric: u64) bool {
        if (ric == 0) return true;
        return self.insert_count >= ric;
    }
};

// --- 变长整数解码（RFC 9204 §4.1.1）---

const PrefixedInteger = struct { value: usize, next: usize };

fn decodePrefixedInteger(data: []const u8, start: usize, prefix_bits: u4) !PrefixedInteger {
    if (start >= data.len or prefix_bits == 0 or prefix_bits > 8) return error.TruncatedQpack;
    const prefix_max: u8 = (@as(u8, 1) << @as(u3, @intCast(prefix_bits))) - 1;
    const prefix_value = data[start] & prefix_max;
    if (prefix_value < prefix_max) return .{ .value = prefix_value, .next = start + 1 };

    var pos = start + 1;
    var value: usize = prefix_max;
    var shift: usize = 0;
    while (pos < data.len) : (pos += 1) {
        const byte = data[pos];
        const part: usize = byte & 0x7f;
        if (shift >= @bitSizeOf(usize) or part > (std.math.maxInt(usize) - value) >> @intCast(shift)) return error.QpackIntegerOverflow;
        value += part << @intCast(shift);
        if ((byte & 0x80) == 0) return .{ .value = value, .next = pos + 1 };
        shift += 7;
    }
    return error.TruncatedQpack;
}

const VarIntResult = struct { val: usize, len: usize };

fn decodeVarInt(data: []const u8) !VarIntResult {
    if (data.len == 0) return error.TruncatedQpack;
    var value: usize = 0;
    var shift: usize = 0;
    for (data, 0..) |byte, i| {
        const part: usize = byte & 0x7f;
        if (shift >= @bitSizeOf(usize) or part > (std.math.maxInt(usize) - value) >> @intCast(shift)) return error.QpackIntegerOverflow;
        value += part << @intCast(shift);
        if ((byte & 0x80) == 0) return .{ .val = value, .len = i + 1 };
        shift += 7;
    }
    return error.TruncatedQpack;
}

const DecodedString = struct { bytes: []const u8, next: usize };

fn decodePrefixedString(
    data: []const u8,
    start: usize,
    prefix_bits: u4,
    allocator: std.mem.Allocator,
    allocated: *std.ArrayListUnmanaged([]const u8),
) !DecodedString {
    const encoded = try decodePrefixedInteger(data, start, prefix_bits);
    const huffman_mask: u8 = @as(u8, 1) << @as(u3, @intCast(prefix_bits));
    const is_huffman = (data[start] & huffman_mask) != 0;
    if (encoded.value > data.len - encoded.next) return error.TruncatedQpack;
    const raw = data[encoded.next .. encoded.next + encoded.value];
    if (!is_huffman) return .{ .bytes = raw, .next = encoded.next + encoded.value };
    const decoded = try huffman.decodeHuffmanAlloc(raw, allocator);
    try allocated.append(allocator, decoded);
    return .{ .bytes = decoded, .next = encoded.next + encoded.value };
}

fn decodeString(data: []const u8, start: usize, allocator: std.mem.Allocator, allocated: *std.ArrayListUnmanaged([]const u8)) !DecodedString {
    return decodePrefixedString(data, start, 7, allocator, allocated);
}

// ============================================================================
// 单元测试
// ============================================================================
test "qpack_dyn: DynTable insert and lookup" {
    var dt = DynTable.init(std.testing.allocator);
    defer dt.deinit();
    try dt.insert("content-type", "application/json");
    try std.testing.expectEqual(@as(u64, 1), dt.insert_count);
    // 动态索引 0 对应最新插入
    const entry = dt.lookup(0).?;
    try std.testing.expectEqualStrings("content-type", entry.name);
    try std.testing.expectEqualStrings("application/json", entry.value);
}

test "qpack_dyn: DynTable RIC=0 means no dynamic dependency" {
    const ric = try DynTable.decodeRequiredInsertCount(&[_]u8{ 0x00, 0x00 });
    try std.testing.expectEqual(@as(u64, 0), ric.ric);
    var dt = DynTable.init(std.testing.allocator);
    defer dt.deinit();
    try std.testing.expect(dt.canDecode(0));
}

test "qpack_dyn: DynTable eviction on capacity exceeded" {
    var dt = DynTable.init(std.testing.allocator);
    defer dt.deinit();
    dt.max_capacity = 100; // 很小，只能容纳 2-3 个条目
    try dt.insert("a", "1"); // size = 34
    try dt.insert("b", "2"); // size = 34, total = 68
    try dt.insert("c", "3"); // size = 34, total = 102 > 100, 驱逐 "a"
    try std.testing.expectEqual(@as(u64, 3), dt.insert_count);
    try std.testing.expect(dt.tableLen() <= 3);
    // 最新的条目是 "c"
    const e = dt.lookup(0).?;
    try std.testing.expectEqualStrings("c", e.name);
}

test "qpack_dyn: DynTable feedEncoderStream with literal name insert" {
    var dt = DynTable.init(std.testing.allocator);
    defer dt.deinit();
    // RFC 9204 §4.3.3: 01H + 5-bit Name Length (010_00001 = 0x41) + name "x" + 00000001 (0x01) + value "y"
    const instr = [_]u8{ 0x41, 'x', 0x01, 'y' };
    const consumed = try dt.feedEncoderStream(&instr);
    try std.testing.expectEqual(@as(usize, 4), consumed);
    try std.testing.expectEqual(@as(u64, 1), dt.insert_count);
    const e = dt.lookup(0).?;
    try std.testing.expectEqualStrings("x", e.name);
    try std.testing.expectEqualStrings("y", e.value);
}

test "qpack_dyn: DynTable feedEncoderStream duplicate instruction" {
    var dt = DynTable.init(std.testing.allocator);
    defer dt.deinit();
    try dt.insert("host", "example.com");

    // RFC 9204 §4.3.4: Duplicate index 0 (000_00000 = 0x00)
    const instr0 = [_]u8{0x00};
    const c0 = try dt.feedEncoderStream(&instr0);
    try std.testing.expectEqual(@as(usize, 1), c0);
    try std.testing.expectEqual(@as(u64, 2), dt.insert_count);
    const e0 = dt.lookup(0).?;
    try std.testing.expectEqualStrings("host", e0.name);
    try std.testing.expectEqualStrings("example.com", e0.value);

    // Duplicate index 1 (000_00001 = 0x01)
    const instr1 = [_]u8{0x01};
    const c1 = try dt.feedEncoderStream(&instr1);
    try std.testing.expectEqual(@as(usize, 1), c1);
    try std.testing.expectEqual(@as(u64, 3), dt.insert_count);
}

test "qpack_dyn: encoder capacity respects advertised limit without narrowing overflow" {
    const testing = std.testing;
    var dt = DynTable.initWithLimit(testing.allocator, 64);
    defer dt.deinit();
    try testing.expectEqual(@as(u32, 0), dt.max_capacity);
    _ = try dt.feedEncoderStream(&.{ 0x3f, 33 }); // 31 + 33 = 64
    try testing.expectEqual(@as(u32, 64), dt.max_capacity);
    try dt.insert("a", "b");
    try testing.expectError(error.QpackCapacityExceeded, dt.feedEncoderStream(&.{ 0x3f, 34 }));
    try testing.expectEqual(@as(u32, 64), dt.max_capacity);
    try testing.expect(dt.lookup(0) != null);
    // 31 + 2^32, representable on 64-bit hosts but not in u32.
    try testing.expectError(error.QpackCapacityExceeded, dt.feedEncoderStream(&.{ 0x3f, 0x80, 0x80, 0x80, 0x80, 0x10 }));
    try testing.expectEqual(@as(u32, 64), dt.max_capacity);
    _ = try dt.feedEncoderStream(&.{0x20});
    try testing.expectEqual(@as(u32, 0), dt.max_capacity);
    try testing.expect(dt.lookup(0) == null);
}

test "qpack_dyn: zero advertised qpack capacity rejects any positive capacity" {
    const testing = std.testing;
    var dt = DynTable.initWithLimit(testing.allocator, 0);
    defer dt.deinit();
    _ = try dt.feedEncoderStream(&.{0x20});
    try testing.expectError(error.QpackCapacityExceeded, dt.feedEncoderStream(&.{0x21}));
    try testing.expectEqual(@as(u32, 0), dt.max_capacity);
}

test "qpack_dyn: oversized insert fails without mutating table" {
    var table = DynTable.initWithLimit(std.testing.allocator, 64);
    defer table.deinit();
    table.max_capacity = 64;
    try table.insert("a", "b");
    try std.testing.expectError(error.QpackCapacityExceeded, table.insert("oversized", "012345678901234567890123456789"));
    try std.testing.expectEqual(@as(u64, 1), table.insert_count);
    try std.testing.expectEqualStrings("a", table.lookup(0).?.name);
}

test "qpack_dyn: encoded required insert count uses eight bit prefix" {
    const direct = try DynTable.decodeRequiredInsertCount(&.{ 127, 0 });
    try std.testing.expectEqual(@as(u64, 127), direct.ric);
    try std.testing.expectEqual(@as(usize, 1), direct.next);
    const extended = try DynTable.decodeRequiredInsertCount(&.{ 255, 1, 0 });
    try std.testing.expectEqual(@as(u64, 256), extended.ric);
    try std.testing.expectEqual(@as(usize, 2), extended.next);
}
