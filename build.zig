const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // 提供引擎选项：hybrid (ngtcp2) 或 native (自研)
    const engine_type = b.option([]const u8, "engine", "QUIC engine implementation (hybrid or native)") orelse "hybrid";

    const BackendType = enum { posix, zlstack };
    const backend_type = b.option(BackendType, "backend-type", "Network backend type for zlcore (QUIC requires zlstack)") orelse .zlstack;

    // P2 收敛：zlquic 只依赖 zlcore，所有 zlstack/zlink 类型通过 zlcore 间接访问
    const zlcore_dep = b.dependency("zlcore", .{
        .target = target,
        .optimize = optimize,
        .backend = backend_type,
    });

    // 创建核心模块
    const lib_mod = b.addModule("zlquic", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });

    // 注入依赖（只注入 zlcore）
    lib_mod.addImport("zlcore", zlcore_dep.module("zlcore"));

    // 编译选项
    const options = b.addOptions();
    options.addOption([]const u8, "engine_type", engine_type);
    options.addOption(BackendType, "backend_type", backend_type);
    lib_mod.addOptions("build_options", options);

    // 引擎条件编译：hybrid 链接 ngtcp2，native 留空（自研引擎占位）
    if (std.mem.eql(u8, engine_type, "hybrid")) {
        lib_mod.link_libc = true;
        lib_mod.linkSystemLibrary("ngtcp2", .{});
        lib_mod.linkSystemLibrary("ssl", .{});
        lib_mod.linkSystemLibrary("crypto", .{});
    } else if (std.mem.eql(u8, engine_type, "native")) {
        // native implementation
    } else {
        std.debug.print("engine must be 'hybrid' or 'native', got: {s}\n", .{engine_type});
        @panic("invalid engine option");
    }

    const lib = b.addLibrary(.{
        .name = "zlquic",
        .root_module = lib_mod,
    });

    b.installArtifact(lib);

    const main_tests = b.addTest(.{
        .root_module = lib_mod,
    });

    const run_main_tests = b.addRunArtifact(main_tests);
    const test_step = b.step("test", "Run library tests");
    test_step.dependOn(&run_main_tests.step);
}
