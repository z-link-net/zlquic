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
    handshake_done: void,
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

const Entry = struct {
    range: Range,
    ready: bool,
    owned: bool = true,
    loss_epoch: u64 = 0,
    /// P1-opt: 处于 .reserved 状态的 copy 个数。select 据此跳过已预留的 range，
    /// 取代旧的「每个 entry 再扫一遍全部 copies」的嵌套循环。
    reserved: u32 = 0,
    /// P1-opt: 本 range 全部副本组成的链表头索引。
    copy_index: ?usize = null,
};
/// P1-opt: copies 按所属 range 串成链（`next`），使「该 range 是否已被预留」
/// 与冲突检测只看链上几个节点，不再遍历全部副本。
const Copy = struct {
    probe: bool = false,
    id: RangeId,
    space: Space,
    packet: u64,
    token: u64,
    state: enum { reserved, sent, lost },
    loss_epoch: u64,
    next: ?usize = null,
};
pub const Reservation = struct { token: u64 };
pub const AckRange = struct { low: u64, high: u64 };
const MAX_VARINT: u64 = (1 << 62) - 1;

/// P1-opt: RangeId 由「槽位索引 << 32 | 该槽代际」复合而成，使 `find(id)` 从
/// O(entries) 线性扫描降为 O(1) 直接寻址；代际不匹配即视为失效（等价于旧的
/// id 未命中）。调用方只把 add() 返回的 id 原样回传，不依赖其单调性。
const SLOT_BITS: u6 = 32;
const GEN_MASK: u64 = 0xFFFF_FFFF;

inline fn makeId(index: usize, gen: u64) RangeId {
    return (@as(RangeId, index) << SLOT_BITS) | (gen & GEN_MASK);
}

inline fn idIndex(id: RangeId) usize {
    return @intCast(id >> SLOT_BITS);
}

/// 空闲槽用 singly-linked list 串起来（next 数组以 u32 保存，`@as(u32, maxInt)`
/// 为链尾哨兵）。分配与释放均为 O(1)，取代旧的双层 for 找空位扫描。
const FREE_TAIL: u32 = std.math.maxInt(u32);

/// 取可选槽位内部值的指针。必须写成「对槽位取址后捕获」的形势：
/// `&arr[i].?` 会退化成对解包临时副本取址，写入会静默丢失。
fn Opt(comptime T: type) fn (*?T) ?*T {
    return struct {
        fn get(slot: *?T) ?*T {
            if (slot.*) |*value| return value;
            return null;
        }
    }.get;
}

const optEntry = Opt(Entry);
const optCopy = Opt(Copy);

pub const Ledger = struct {
    allocator: std.mem.Allocator,
    entries: []?Entry,
    copies: []?Copy,
    /// 空闲槽链（与 entries / copies 等长），见 FREE_TAIL。
    entry_next: []u32,
    copy_next: []u32,
    /// 每个 entry 槽的分配次数，与槽位索引复合成 RangeId 的代际字段。
    entry_gen: []u64,
    entry_head: u32,
    copy_head: u32,
    free_entries: usize,
    free_copies: usize,
    max_payload_bytes: usize,
    payload_bytes: usize = 0,
    next_token: u64 = 0,
    /// 空间分区条目计数（O(1) 预检快速门控，消除空空间 entries 全表线性扫描）
    space_entry_counts: [3]u32 = .{ 0, 0, 0 },
    ready_entry_counts: [3]u32 = .{ 0, 0, 0 },
    /// 空间分区副本计数（O(1) 快速门控，消除无活动副本空间对 copies 全表的无效扫描）
    space_copy_counts: [3]u32 = .{ 0, 0, 0 },
    /// 空间分区活动副本稀疏位图（每字 64 槽，消除对 copies 全表的 14KB 线性扫描）
    active_copies_by_space: [3][]u64,
    /// W6: 空间分区条目与就绪未预留条目位图（每字 64 槽，消除 select 的 entries 线性扫描）
    active_entries_by_space: [3][]u64,
    ready_entries_by_space: [3][]u64,

    /// Slot and byte limits bound memory, including retained lost copies.
    pub fn init(allocator: std.mem.Allocator, max_ranges: usize, max_copies: usize, max_payload_bytes: usize) !Ledger {
        const entries = try allocator.alloc(?Entry, max_ranges);
        errdefer allocator.free(entries);
        const copies = try allocator.alloc(?Copy, max_copies);
        errdefer allocator.free(copies);
        const entry_next = try allocator.alloc(u32, max_ranges);
        errdefer allocator.free(entry_next);
        const copy_next = try allocator.alloc(u32, max_copies);
        errdefer allocator.free(copy_next);
        const entry_gen = try allocator.alloc(u64, max_ranges);
        errdefer allocator.free(entry_gen);
        const copy_words = if (max_copies == 0) 0 else (max_copies + 63) / 64;
        var active_copies_by_space: [3][]u64 = undefined;
        var inited_spaces: usize = 0;
        errdefer for (0..inited_spaces) |s| allocator.free(active_copies_by_space[s]);
        for (0..3) |s| {
            active_copies_by_space[s] = try allocator.alloc(u64, copy_words);
            @memset(active_copies_by_space[s], 0);
            inited_spaces += 1;
        }
        const entry_words = if (max_ranges == 0) 0 else (max_ranges + 63) / 64;
        var active_entries_by_space: [3][]u64 = undefined;
        var ready_entries_by_space: [3][]u64 = undefined;
        var inited_entry_spaces: usize = 0;
        errdefer for (0..inited_entry_spaces) |s| {
            allocator.free(active_entries_by_space[s]);
            allocator.free(ready_entries_by_space[s]);
        };
        for (0..3) |s| {
            active_entries_by_space[s] = try allocator.alloc(u64, entry_words);
            errdefer allocator.free(active_entries_by_space[s]);
            ready_entries_by_space[s] = try allocator.alloc(u64, entry_words);
            @memset(active_entries_by_space[s], 0);
            @memset(ready_entries_by_space[s], 0);
            inited_entry_spaces += 1;
        }
        @memset(entries, null);
        @memset(copies, null);
        @memset(entry_gen, 0);
        // 正向串链 0→1→…→n-1→哨兵，使低索引槽优先被分配（与旧的「找第一个
        // 空位」一致）；release 时重新压到链首，局部性更优。
        for (0..max_ranges) |i| entry_next[i] = if (i + 1 < max_ranges) @intCast(i + 1) else FREE_TAIL;
        for (0..max_copies) |i| copy_next[i] = if (i + 1 < max_copies) @intCast(i + 1) else FREE_TAIL;
        return .{
            .allocator = allocator,
            .entries = entries,
            .copies = copies,
            .entry_next = entry_next,
            .copy_next = copy_next,
            .entry_gen = entry_gen,
            .entry_head = if (max_ranges == 0) FREE_TAIL else 0,
            .copy_head = if (max_copies == 0) FREE_TAIL else 0,
            .free_entries = max_ranges,
            .free_copies = max_copies,
            .max_payload_bytes = max_payload_bytes,
            .active_copies_by_space = active_copies_by_space,
            .active_entries_by_space = active_entries_by_space,
            .ready_entries_by_space = ready_entries_by_space,
        };
    }

    pub fn deinit(self: *Ledger) void {
        for (self.entries) |entry| if (entry) |e| {
            if (e.owned) self.allocator.free(e.range.payload);
        };
        self.allocator.free(self.entries);
        self.allocator.free(self.copies);
        self.allocator.free(self.entry_next);
        self.allocator.free(self.copy_next);
        self.allocator.free(self.entry_gen);
        for (0..3) |s| {
            self.allocator.free(self.active_copies_by_space[s]);
            self.allocator.free(self.active_entries_by_space[s]);
            self.allocator.free(self.ready_entries_by_space[s]);
        }
        self.* = undefined;
    }

    inline fn syncEntryBitmaps(self: *Ledger, index: usize) void {
        const word = index / 64;
        const mask = @as(u64, 1) << @intCast(index % 64);
        if (self.entries[index]) |e| {
            const s = @intFromEnum(e.range.space);
            self.active_entries_by_space[s][word] |= mask;
            if (e.ready and e.reserved == 0) {
                self.ready_entries_by_space[s][word] |= mask;
            } else {
                self.ready_entries_by_space[s][word] &= ~mask;
            }
        } else {
            for (0..3) |s| {
                self.active_entries_by_space[s][word] &= ~mask;
                self.ready_entries_by_space[s][word] &= ~mask;
            }
        }
    }

    fn takeEntrySlot(self: *Ledger) ?usize {
        const head = self.entry_head;
        if (head == FREE_TAIL) return null;
        self.entry_head = self.entry_next[head];
        self.free_entries -= 1;
        return head;
    }

    fn releaseEntrySlot(self: *Ledger, index: usize) void {
        self.entry_next[index] = self.entry_head;
        self.entry_head = @intCast(index);
        self.free_entries += 1;
    }

    fn takeCopySlot(self: *Ledger) ?usize {
        const head = self.copy_head;
        if (head == FREE_TAIL) return null;
        self.copy_head = self.copy_next[head];
        self.free_copies -= 1;
        return head;
    }

    fn releaseCopySlot(self: *Ledger, index: usize) void {
        self.copy_next[index] = self.copy_head;
        self.copy_head = @intCast(index);
        self.free_copies += 1;
    }

    /// Copies payload into connection-owned storage. Control frames use offset 0
    /// and an empty payload. Each advertised limit is an independent entry;
    /// the caller controls monotonicity and supersession.
    pub fn add(self: *Ledger, kind: Kind, space: Space, offset: u64, payload: []const u8) !RangeId {
        return self.addInternal(kind, space, offset, payload, true);
    }

    /// P1-opt: 零拷贝静态 payload 借用。不产生堆分配，仅借用 caller 传入的静态生命周期切片。
    pub fn addStatic(self: *Ledger, kind: Kind, space: Space, offset: u64, payload: []const u8) !RangeId {
        return self.addInternal(kind, space, offset, payload, false);
    }

    fn addInternal(self: *Ledger, kind: Kind, space: Space, offset: u64, payload: []const u8, owned_payload: bool) !RangeId {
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
            .handshake_done => if (space != .application or offset != 0 or payload.len != 0) return error.InvalidRange,
        }
        if (payload.len == 0) switch (kind) {
            .crypto => return error.EmptyRange,
            .stream => |s| if (!s.fin) return error.EmptyRange,
            .max_data, .max_stream_data, .max_streams, .reset_stream, .retire_connection_id, .handshake_done => {},
        };
        const end = std.math.add(u64, offset, std.math.cast(u64, payload.len) orelse return error.InvalidRange) catch return error.InvalidRange;
        if (end > MAX_VARINT) return error.InvalidRange;
        if (payload.len > self.max_payload_bytes - self.payload_bytes) return error.PayloadLimit;
        const index = self.takeEntrySlot() orelse return error.RangeLimit;
        errdefer self.releaseEntrySlot(index);
        const owned = if (owned_payload and payload.len > 0)
            try self.allocator.dupe(u8, payload)
        else
            payload;
        errdefer if (owned_payload and payload.len > 0) self.allocator.free(owned);
        // P1-opt: 代际由槽位自身的计数维护（与 loss_epoch 解耦），空闲槽的
        // entries[index] 必为 null，其 id 无法再被 find() 命中。
        const gen = self.entry_gen[index];
        self.entry_gen[index] +%= 1;
        const id = makeId(index, gen);
        self.entries[index] = .{
            .range = .{ .id = id, .kind = kind, .space = space, .offset = offset, .payload = owned },
            .ready = true,
            .owned = owned_payload,
        };
        self.space_entry_counts[@intFromEnum(space)] += 1;
        self.ready_entry_counts[@intFromEnum(space)] += 1;
        self.payload_bytes += payload.len;
        self.syncEntryBitmaps(index);
        return id;
    }

    /// Check admission for a batch and its first packet copies. The caller
    /// must still roll back if an allocation fails after this check.
    /// P1-opt: 空闲计数常驻维护，取代旧的两次全表扫描。
    pub fn canAddAndReserve(self: *const Ledger, ranges: usize, bytes: usize) bool {
        if (bytes > self.max_payload_bytes - self.payload_bytes) return false;
        return ranges <= self.free_entries and ranges <= self.free_copies;
    }

    /// Roll back an entry that has not been reserved or sent.
    /// P1-opt: 直接利用 entry 自身的副本链头 O(1) 判定，消灭 copies 全表扫描。
    pub fn removeUnsent(self: *Ledger, id: RangeId) !void {
        const entry = self.find(id) orelse return error.UnknownRange;
        if (entry.copy_index != null) return error.RangeInUse;
        self.remove(id);
    }

    /// Select a range in this space, skipping ranges already reserved. Probe
    /// includes in-flight ranges. Returned payload is borrowed only until ACK,
    /// discard or deinit; use copyPayload for a reservation's owned snapshot.
    /// P1-opt: 预留标记改由 entry 上的计数承担，消除 entries×copies 嵌套扫描。
    /// 语义与旧实现一致：只要存在 .reserved 副本就跳过，probe 只放宽 ready 判定。
    pub fn select(self: *const Ledger, space: Space, probe: bool) ?Range {
        const s = @intFromEnum(space);
        if (self.space_entry_counts[s] == 0) return null;
        if (!probe) {
            if (self.ready_entry_counts[s] == 0) return null;
            for (self.ready_entries_by_space[s], 0..) |w, w_idx| {
                if (w == 0) continue;
                const idx = w_idx * 64 + @ctz(w);
                return self.entries[idx].?.range;
            }
            return null;
        }
        for (self.active_entries_by_space[s], 0..) |w_init, w_idx| {
            var w = w_init;
            while (w != 0) {
                const bit = @ctz(w);
                const idx = w_idx * 64 + bit;
                w &= w -% 1;
                if (self.entries[idx]) |e| {
                    if (e.reserved != 0) continue;
                    return e.range;
                }
            }
        }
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
        // P1-opt: 预留冲突检测从扫描全表改为「一次 find + 一个副本链遍历」
        // （同一 range 的 copy 个数远少于总副本数）。错误优先级与旧实现一致：
        // 先报冲突，再报副本槽位/令牌耗尽。
        var probe_index = entry.copy_index;
        while (probe_index) |ci| {
            const c = optCopy(&self.copies[ci]).?;
            if (c.state == .reserved) return error.AlreadyReserved;
            if (c.space == space and c.packet == packet) return error.DuplicateCopy;
            probe_index = c.next;
        }
        const copy_index = self.takeCopySlot() orelse return error.CopyLimit;
        if (self.next_token == std.math.maxInt(u64)) {
            self.releaseCopySlot(copy_index);
            return error.IdExhausted;
        }
        // P1-opt: 预留令牌高 32 位编码槽位索引，代际复合消除 findReservationIndex 线性遍历
        const token = makeId(copy_index, self.next_token);
        self.next_token +%= 1;
        self.copies[copy_index] = .{ .id = id, .space = space, .packet = packet, .token = token, .state = .reserved, .loss_epoch = entry.loss_epoch, .probe = probe };
        const new_copy = optCopy(&self.copies[copy_index]).?;
        new_copy.next = entry.copy_index;
        entry.copy_index = copy_index;
        entry.reserved += 1;
        self.syncEntryBitmaps(idIndex(id));
        self.space_copy_counts[@intFromEnum(space)] += 1;
        self.active_copies_by_space[@intFromEnum(space)][copy_index / 64] |= (@as(u64, 1) << @intCast(copy_index % 64));
        return .{ .token = token };
    }

    /// Release a redundant committed PTO copy without declaring data lost.
    pub fn retireProbe(self: *Ledger, space: Space, packet: u64) void {
        if (self.space_copy_counts[@intFromEnum(space)] == 0) return;
        const words = self.active_copies_by_space[@intFromEnum(space)];
        for (words, 0..) |w_init, w_idx| {
            var w = w_init;
            while (w != 0) {
                const bit = @ctz(w);
                const ci = w_idx * 64 + bit;
                w &= w -% 1;
                if (self.copies[ci]) |c| {
                    if (!c.probe or c.state != .sent or c.space != space or c.packet != packet) continue;
                    if (self.find(c.id)) |entry| self.unlinkCopy(entry, ci);
                    self.clearCopy(ci);
                }
            }
        }
    }

    /// Zero-copy access directly to ledger-owned storage.
    /// The returned payload slice is borrowed and valid until commit/cancel/deinit.
    pub fn getBorrowedPayload(self: *Ledger, reservation: Reservation) !struct { kind: Kind, offset: u64, payload: []const u8 } {
        const copy_index = self.findReservationIndex(reservation) orelse return error.UnknownReservation;
        const slot = optCopy(&self.copies[copy_index]).?;
        const entry = self.find(slot.id) orelse return error.AlreadyAcknowledged;
        return .{ .kind = entry.range.kind, .offset = entry.range.offset, .payload = entry.range.payload };
    }

    /// Copy into caller-owned storage; no ledger pointer escapes the call.
    /// If an earlier copy was ACKed, the reservation is still cancellable.
    pub fn copyPayload(self: *Ledger, reservation: Reservation, buffer: []u8) !struct { kind: Kind, offset: u64, len: usize } {
        const copy_index = self.findReservationIndex(reservation) orelse return error.UnknownReservation;
        const slot = optCopy(&self.copies[copy_index]).?;
        const entry = self.find(slot.id) orelse return error.AlreadyAcknowledged;
        if (buffer.len < entry.range.payload.len) return error.BufferTooSmall;
        @memcpy(buffer[0..entry.range.payload.len], entry.range.payload);
        return .{ .kind = entry.range.kind, .offset = entry.range.offset, .len = entry.range.payload.len };
    }

    /// After sending, commit cannot fail due to capacity. If an older copy was
    /// ACKed, the slot is released and AlreadyAcknowledged is returned.
    pub fn commit(self: *Ledger, reservation_id: Reservation) !void {
        const copy_index = self.findReservationIndex(reservation_id) orelse return error.UnknownReservation;
        const slot = optCopy(&self.copies[copy_index]).?;
        const entry = self.find(slot.id) orelse {
            self.cancel(reservation_id) catch unreachable; // unreachable-proof: slot exists and cancel cannot fail
            return error.AlreadyAcknowledged;
        };
        slot.state = .sent;
        std.debug.assert(entry.reserved != 0);
        // P1-opt: 提交只递减预留计数，副本仍留在所属 range 的链上，
        // 以便后续丢包/迟至的 ACK 以及 DuplicateCopy 检测都能看见它。
        entry.reserved -= 1;
        if (entry.loss_epoch == slot.loss_epoch) {
            if (entry.ready) {
                entry.ready = false;
                self.ready_entry_counts[@intFromEnum(entry.range.space)] -= 1;
            }
        }
        self.syncEntryBitmaps(idIndex(slot.id));
    }

    pub fn cancel(self: *Ledger, reservation_id: Reservation) !void {
        const copy_index = self.findReservationIndex(reservation_id) orelse return error.UnknownReservation;
        const slot = optCopy(&self.copies[copy_index]).?;
        const id = slot.id;
        slot.state = .lost; // 先脱离 .reserved，使同一令牌的重入 cancel 能正常失败
        if (self.find(id)) |entry| {
            std.debug.assert(entry.reserved != 0);
            entry.reserved -= 1;
            self.unlinkCopy(entry, copy_index);
            self.syncEntryBitmaps(idIndex(id));
        }
        self.clearCopy(copy_index);
    }

    /// 把一个副本从所属 entry 的链上摘除（不改动 entry.reserved 计数）。
    fn unlinkCopy(self: *Ledger, entry: *Entry, removed_index: usize) void {
        var link = &entry.copy_index;
        while (link.*) |ci| {
            if (ci == removed_index) {
                link.* = optCopy(&self.copies[ci]).?.next;
                return;
            }
            link = &optCopy(&self.copies[ci]).?.next;
        }
    }

    fn clearCopy(self: *Ledger, index: usize) void {
        if (self.copies[index]) |c| {
            self.space_copy_counts[@intFromEnum(c.space)] -= 1;
            self.active_copies_by_space[@intFromEnum(c.space)][index / 64] &= ~(@as(u64, 1) << @intCast(index % 64));
        }
        self.copies[index] = null;
        self.releaseCopySlot(index);
    }

    /// P1-opt: 预留令牌高 32 位编码槽位索引，代际直接寻址降为 O(1)。
    fn findReservationIndex(self: *Ledger, reservation_id: Reservation) ?usize {
        const copy_index = idIndex(reservation_id.token);
        if (copy_index < self.copies.len) {
            if (self.copies[copy_index]) |c| {
                if (c.token == reservation_id.token and c.state == .reserved) return copy_index;
            }
        }
        return null;
    }

    /// Idempotent for duplicate loss notifications. An old loss must not make
    /// a later retransmission ready again after that loss was already handled.
    pub fn lost(self: *Ledger, space: Space, packet: u64) void {
        if (self.space_entry_counts[@intFromEnum(space)] == 0) return;
        if (self.space_copy_counts[@intFromEnum(space)] == 0) return;
        const words = self.active_copies_by_space[@intFromEnum(space)];
        for (words, 0..) |w_init, w_idx| {
            var w = w_init;
            while (w != 0) {
                const bit = @ctz(w);
                const ci = w_idx * 64 + bit;
                w &= w -% 1;
                if (self.copies[ci]) |*c| {
                    if (c.space == space and c.packet == packet and c.state == .sent) {
                        c.state = .lost;
                        if (self.find(c.id)) |entry| {
                            if (!entry.ready) {
                                entry.ready = true;
                                self.ready_entry_counts[@intFromEnum(entry.range.space)] += 1;
                                self.syncEntryBitmaps(idIndex(c.id));
                            }
                            entry.loss_epoch +%= 1;
                        }
                    }
                }
            }
        }
    }

    /// ACKing any retained copy confirms the whole range, including after loss.
    pub fn ack(self: *Ledger, space: Space, packet: u64) void {
        if (self.space_entry_counts[@intFromEnum(space)] == 0) return;
        if (self.space_copy_counts[@intFromEnum(space)] == 0) return;
        const words = self.active_copies_by_space[@intFromEnum(space)];
        for (words, 0..) |w_init, w_idx| {
            var w = w_init;
            while (w != 0) {
                const bit = @ctz(w);
                const ci = w_idx * 64 + bit;
                w &= w -% 1;
                if (self.copies[ci]) |c| {
                    if (c.space == space and c.packet == packet and c.state != .reserved) self.remove(c.id);
                }
            }
        }
    }

    /// Match retained packet numbers against prevalidated ACK intervals, without
    /// iterating the packet number domain. All intervals are checked before any
    /// mutation. The caller must validate that the peer did not ACK unsent PNs.
    pub fn ackRanges(self: *Ledger, space: Space, ranges: []const AckRange) !void {
        for (ranges) |range| {
            if (range.low > range.high or range.high > MAX_VARINT) return error.InvalidAckRange;
        }
        // O(1) 快速门控：当前空间无活动条目或无活动副本时直接返回，消除对 128~256 槽位的无效扫描
        if (self.space_entry_counts[@intFromEnum(space)] == 0) return;
        if (self.space_copy_counts[@intFromEnum(space)] == 0) return;
        const words = self.active_copies_by_space[@intFromEnum(space)];
        for (words, 0..) |w_init, w_idx| {
            var w = w_init;
            while (w != 0) {
                const bit = @ctz(w);
                const ci = w_idx * 64 + bit;
                w &= w -% 1;
                if (self.copies[ci]) |c| {
                    if (c.state == .reserved) continue;
                    for (ranges) |range| {
                        if (c.packet >= range.low and c.packet <= range.high) {
                            self.remove(c.id);
                            break;
                        }
                    }
                }
            }
        }
    }

    /// Abandon an encryption level, invalidating all outstanding reservations.
    pub fn discardSpace(self: *Ledger, space: Space) void {
        for (self.entries, 0..) |*entry, index| if (entry.*) |e| {
            if (e.range.space == space) {
                self.payload_bytes -= e.range.payload.len;
                if (e.owned) self.allocator.free(e.range.payload);
                entry.* = null;
                self.releaseEntrySlot(index);
            }
        };
        const words = self.active_copies_by_space[@intFromEnum(space)];
        for (words, 0..) |w_init, w_idx| {
            var w = w_init;
            while (w != 0) {
                const bit = @ctz(w);
                const ci = w_idx * 64 + bit;
                w &= w -% 1;
                self.copies[ci] = null;
                self.releaseCopySlot(ci);
            }
        }
        @memset(self.active_copies_by_space[@intFromEnum(space)], 0);
        self.space_entry_counts[@intFromEnum(space)] = 0;
        self.ready_entry_counts[@intFromEnum(space)] = 0;
        self.space_copy_counts[@intFromEnum(space)] = 0;
    }

    /// P1-opt: id 自带槽位索引与代际，查找降为 O(1) 直接寻址。
    fn find(self: *Ledger, id: RangeId) ?*Entry {
        const index = idIndex(id);
        if (index >= self.entries.len) return null;
        if (self.entry_gen[index] -% 1 != (id & GEN_MASK)) return null;
        return optEntry(&self.entries[index]);
    }

    fn remove(self: *Ledger, id: RangeId) void {
        const entry = self.find(id) orelse return;
        const entry_space = entry.range.space;
        self.payload_bytes -= entry.range.payload.len;
        if (entry.owned) self.allocator.free(entry.range.payload);
        // 先清掉指向该 range 的全部副本（预留中的除外），再释放 entry 槽位：
        // 此时 find(id) 失效，同一 id 的后续 ack 只会得到幂等的空操作。
        // P1-opt: 沿 entry.copy_index 链表 O(1) 逐个清理，消灭对 128 槽位的全量循环
        var cur = entry.copy_index;
        while (cur) |ci| {
            const next = optCopy(&self.copies[ci]).?.next;
            const c = optCopy(&self.copies[ci]).?;
            if (c.state != .reserved) {
                self.clearCopy(ci);
            }
            cur = next;
        }
        const index = idIndex(id);
        // 同一 id 可能对应多个副本（重传 + 探测）；ack/ackRanges 的快照扫描会对
        // 每个副本再调一次 remove，只有首个能看到非空槽位。
        if (self.entries[index] != null) {
            if (self.entries[index].?.ready) {
                self.ready_entry_counts[@intFromEnum(entry_space)] -= 1;
            }
            self.space_entry_counts[@intFromEnum(entry_space)] -= 1;
            self.releaseEntrySlot(index);
        }
        self.entries[index] = null;
        self.syncEntryBitmaps(index);
    }
};

test "retransmit: late ACK, duplicate loss and packet number space isolation" {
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

test "retransmit: out of order ACKs release all copies and packet may carry multiple ranges" {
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

test "retransmit: limits, invalid ranges and retained copies fail closed" {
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

test "retransmit: PTO reservation survives late ACK without borrowing payload" {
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

test "retransmit: space selection probe and discard invalidate reservations" {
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

test "retransmit: ACK ranges handle lost packets and reject invalid ranges atomically" {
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

test "retransmit: QUIC varint bounds and explicit capacity failure" {
    var ledger = try Ledger.init(std.testing.allocator, 1, 0, 1);
    defer ledger.deinit();
    try std.testing.expectError(error.InvalidRange, ledger.add(.{ .crypto = {} }, .initial, MAX_VARINT, "a"));
    try std.testing.expectError(error.InvalidRange, ledger.add(.{ .stream = .{ .id = MAX_VARINT + 1, .fin = true } }, .application, 0, ""));
    const id = try ledger.add(.{ .crypto = {} }, .initial, MAX_VARINT - 1, "a");
    try std.testing.expectError(error.InvalidRange, ledger.reserve(id, .initial, MAX_VARINT + 1, false));
    try std.testing.expectError(error.CopyLimit, ledger.reserve(id, .initial, 1, false));
}

test "retransmit: flow control frames retain independent values through loss and probe" {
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

test "retransmit: flow control frame admission validates fields and space" {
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

test "retransmit: getBorrowedPayload returns zero-copy slice and handles errors" {
    var ledger = try Ledger.init(std.testing.allocator, 2, 2, 64);
    defer ledger.deinit();
    const id = try ledger.add(.{ .crypto = {} }, .initial, 42, "hello quic");
    const res = try ledger.reserve(id, .initial, 1, false);
    const borrowed = try ledger.getBorrowedPayload(res);
    try std.testing.expectEqualStrings("hello quic", borrowed.payload);
    try std.testing.expectEqual(@as(u64, 42), borrowed.offset);
    try ledger.commit(res);
    ledger.ack(.initial, 1);
    try std.testing.expectError(error.UnknownReservation, ledger.getBorrowedPayload(res));
}

test "retransmit: allocation failure restores entry capacity" {
    const testing = std.testing;
    var ledger = try Ledger.init(testing.allocator, 1, 1, 128);
    defer ledger.deinit();
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    ledger.allocator = failing.allocator();
    try testing.expectError(error.OutOfMemory, ledger.add(.{ .crypto = {} }, .initial, 0, "abc"));
    ledger.allocator = testing.allocator;
    try testing.expectEqual(@as(usize, 1), ledger.free_entries);
    const id = try ledger.add(.{ .crypto = {} }, .initial, 0, "abc");
    try ledger.removeUnsent(id);
    try testing.expectEqual(@as(usize, 1), ledger.free_entries);
}

test "retransmit: addStatic zero-copy borrows without allocation and releases safely" {
    var ledger = try Ledger.init(std.testing.allocator, 4, 8, 128);
    defer ledger.deinit();

    const static_data = "static zero-copy payload";
    const id = try ledger.addStatic(.{ .stream = .{ .id = 1, .fin = true } }, .application, 0, static_data);

    // 验证借用的 payload 正确
    const range = ledger.select(.application, false).?;
    try std.testing.expectEqualStrings(static_data, range.payload);

    // 验证预留与借用
    const res = try ledger.reserve(id, .application, 10, false);
    const borrowed = try ledger.getBorrowedPayload(res);
    try std.testing.expectEqualStrings(static_data, borrowed.payload);

    try ledger.commit(res);
    // 确认后释放，确认不会引发 double-free 或非法 free
    ledger.ack(.application, 10);
    try std.testing.expect(ledger.select(.application, false) == null);
}
