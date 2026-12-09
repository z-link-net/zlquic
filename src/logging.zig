//! zlquic 结构化日志系统。
// 结构化日志系统
//
// 提供分级日志输出（DEBUG/INFO/WARN/ERROR）和结构化字段支持，
// 替代散落在各模块中的 std.log.print 调用。

const std = @import("std");

pub const LogLevel = enum(u8) {
    debug = 0,
    info = 1,
    warn = 2,
    err = 3,

    pub fn asString(self: LogLevel) []const u8 {
        return switch (self) {
            .debug => "DEBUG",
            .info => "INFO",
            .warn => "WARN",
            .err => "ERROR",
        };
    }
};

/// 全局日志级别（编译期可配）
pub const CURRENT_LEVEL: LogLevel = if (@import("builtin").mode == .Debug) .debug else .info;

/// 结构化日志条目
pub const LogEntry = struct {
    level: LogLevel,
    component: []const u8,
    message: []const u8,
    timestamp_ns: i128,

    pub fn format(self: LogEntry, writer: anytype) !void {
        try writer.print("[{s}] [{s}] {s}", .{ self.level.asString(), self.component, self.message });
    }
};

/// 分级日志输出宏（内联）
pub inline fn log(level: LogLevel, component: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (@intFromEnum(level) < @intFromEnum(CURRENT_LEVEL)) return;
    switch (level) {
        .debug => std.log.debug("[{s}] " ++ fmt, .{component} ++ args),
        .info => std.log.info("[{s}] " ++ fmt, .{component} ++ args),
        .warn => std.log.warn("[{s}] " ++ fmt, .{component} ++ args),
        .err => std.log.err("[{s}] " ++ fmt, .{component} ++ args),
    }
}

pub inline fn debug(component: []const u8, comptime fmt: []const u8, args: anytype) void {
    log(.debug, component, fmt, args);
}

pub inline fn info(component: []const u8, comptime fmt: []const u8, args: anytype) void {
    log(.info, component, fmt, args);
}

pub inline fn warn(component: []const u8, comptime fmt: []const u8, args: anytype) void {
    log(.warn, component, fmt, args);
}

pub inline fn err(component: []const u8, comptime fmt: []const u8, args: anytype) void {
    log(.err, component, fmt, args);
}

// ============================================================================
// 单元测试
// ============================================================================

/// 对端可触发日志的限流器。
///
/// 这类站点的触发频率由对端决定（畸形控制流、不受支持的版本、握手失败、发送失
/// 败…），不做限流就等于把日志 IO 交给对端定价。计数每次都加，日志只在首次以及
/// 此后每 INTERVAL 次放行一条：既不刷屏，也不静默，累计量随消息一起打出。
pub const LogThrottle = struct {
    pub const INTERVAL: u64 = 1024;

    count: u64 = 0,

    /// 累加一次并裁决本次是否放行；放行时返回累计值。
    /// 饱和加：计数只增不清，长时间发压下也不会绕回 0 重新打开"首条"窗口。
    pub fn gate(self: *LogThrottle) ?u64 {
        self.count +|= 1;
        if (self.count == 1 or self.count % INTERVAL == 0) return self.count;
        return null;
    }

    /// 限流打印：命中放行窗口才落日志，累计次数附在行尾。
    /// 注意：多线程共享同一个 throttle 时计数存在良性竞争，只影响放行时机，
    /// 不影响正确性；引擎各自持有实例，默认路径不跨线程。
    pub inline fn log(self: *LogThrottle, comptime level: std.log.Level, comptime fmt: []const u8, args: anytype) void {
        const n = self.gate() orelse return;
        switch (level) {
            .err => std.log.err(fmt ++ " (accumulated: {d})", args ++ .{n}),
            .warn => std.log.warn(fmt ++ " (accumulated: {d})", args ++ .{n}),
            .info => std.log.info(fmt ++ " (accumulated: {d})", args ++ .{n}),
            .debug => std.log.debug(fmt ++ " (accumulated: {d})", args ++ .{n}),
        }
    }
};

test "logging: LogThrottle 首次放行、此后每 INTERVAL 次放行一条" {
    var t: LogThrottle = .{};
    try std.testing.expectEqual(@as(?u64, 1), t.gate());
    var i: u64 = 0;
    while (i < LogThrottle.INTERVAL - 2) : (i += 1) {
        try std.testing.expectEqual(@as(?u64, null), t.gate());
    }
    try std.testing.expectEqual(@as(?u64, LogThrottle.INTERVAL), t.gate());
    try std.testing.expectEqual(@as(?u64, null), t.gate());
}

test "logging: LogThrottle 计数饱和后不会绕回首条窗口" {
    var t: LogThrottle = .{ .count = std.math.maxInt(u64) - 1 };
    try std.testing.expectEqual(@as(?u64, null), t.gate());
    try std.testing.expectEqual(@as(?u64, null), t.gate());
    try std.testing.expectEqual(std.math.maxInt(u64), t.count);
}

test "logging: LogLevel asString" {
    try std.testing.expectEqualStrings("DEBUG", LogLevel.debug.asString());
    try std.testing.expectEqualStrings("INFO", LogLevel.info.asString());
    try std.testing.expectEqualStrings("WARN", LogLevel.warn.asString());
    try std.testing.expectEqualStrings("ERROR", LogLevel.err.asString());
}
