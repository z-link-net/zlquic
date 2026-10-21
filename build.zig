const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // 提供引擎选项：hybrid (ngtcp2) 或 native (自研)
    const engine_type = b.option([]const u8, "engine", "QUIC engine implementation (hybrid or native)") orelse "hybrid";

    // zlquic 不再依赖 zlcore（依赖方向已反转：zlcore 引用 zlquic）
    // zlquic 也不再直接链接 OpenSSL（加密通过 CryptoProvider 接口由 zlcore 注入）

    // 创建核心模块
    const lib_mod = b.addModule("zlquic", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });

    // 编译选项
    const options = b.addOptions();
    options.addOption([]const u8, "engine_type", engine_type);
    lib_mod.addOptions("build_options", options);

    // 引擎条件编译：hybrid 链接 ngtcp2（仅 QUIC 协议库，不链接 OpenSSL）
    if (std.mem.eql(u8, engine_type, "hybrid")) {
        lib_mod.link_libc = true;
        lib_mod.linkSystemLibrary("ngtcp2", .{});
        lib_mod.addIncludePath(.{ .cwd_relative = "/usr/local/include" });
        lib_mod.addIncludePath(b.path("src/engine/ngtcp2"));
        lib_mod.addCSourceFile(.{
            .file = b.path("src/engine/ngtcp2/log_helper.c"),
            .flags = &.{},
        });
    } else if (std.mem.eql(u8, engine_type, "native")) {
        std.debug.print("ERROR: -Dengine=native (pure-Zig QUIC stack) is planned for future phases.\nCurrently only -Dengine=hybrid (ngtcp2) is supported.\n", .{});
        @panic("engine=native is not yet implemented; use -Dengine=hybrid");
    } else {
        std.debug.print("engine must be 'hybrid' or 'native', got: {s}\n", .{engine_type});
        @panic("invalid engine option");
    }

    const lib = b.addLibrary(.{
        .name = "zlquic",
        .root_module = lib_mod,
    });

    b.installArtifact(lib);

    const test_filter = b.option([]const u8, "test-filter", "Skip tests that do not match filter");
    var filters_buf: [1][]const u8 = undefined;
    const filters: []const []const u8 = if (test_filter) |f| blk: {
        filters_buf[0] = f;
        break :blk filters_buf[0..1];
    } else &.{};

    const main_tests = b.addTest(.{
        .root_module = lib_mod,
        .filters = filters,
    });

    const run_main_tests = b.addRunArtifact(main_tests);
    if (b.args) |args| {
        run_main_tests.addArgs(args);
    }
    const test_step = b.step("test", "Run library tests");
    test_step.dependOn(&run_main_tests.step);
}
