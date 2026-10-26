// error.zig
// P2-9: 合并去重 — 此文件为 errors.zig 的薄封装 re-export
// 原 error set 重命名为 QuicErrorSet 并移入 errors.zig，消除同名 QuicError 歧义

pub const errors = @import("errors.zig");
pub const QuicErrorSet = errors.QuicErrorSet;
