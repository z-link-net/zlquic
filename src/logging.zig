// logging.zig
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

test "LogLevel asString" {
    try std.testing.expectEqualStrings("DEBUG", LogLevel.debug.asString());
    try std.testing.expectEqualStrings("INFO", LogLevel.info.asString());
    try std.testing.expectEqualStrings("WARN", LogLevel.warn.asString());
    try std.testing.expectEqualStrings("ERROR", LogLevel.err.asString());
}
