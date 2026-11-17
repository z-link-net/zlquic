const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // 提供引擎选项：hybrid (ngtcp2) 或 native (自研)
    // 默认走自研原生引擎（零 C 依赖）；需要 ngtcp2 时显式 -Dengine=hybrid
    const engine_type = b.option([]const u8, "engine", "QUIC engine implementation (hybrid or native), default native") orelse "native";

    // zlquic 不再依赖 zlcore（依赖方向已反转：zlcore 引用 zlquic）
    // zlquic 也不再直接链接 OpenSSL（加密通过 CryptoProvider 接口由 zlcore 注入）

    // 创建核心模块
    const root_src = if (std.mem.eql(u8, engine_type, "native"))
        b.path("src/lib_native.zig")
    else
        b.path("src/lib.zig");

    const lib_mod = b.addModule("zlquic", .{
        .root_source_file = root_src,
        .target = target,
        .optimize = optimize,
    });

    // Fixed upper bound keeps per-connection memory predictable. Larger windows
    // are an explicit build choice until the tracker is dynamically allocated.
    const tracked_packets = b.option(usize, "native-tracked-packets", "Native per-PN-space sent packet capacity (64..256)") orelse 64;
    if (tracked_packets < 64 or tracked_packets > 256) @panic("native-tracked-packets must be between 64 and 256");

    // 编译选项
    const options = b.addOptions();
    options.addOption([]const u8, "engine_type", engine_type);
    options.addOption(usize, "native_tracked_packets", tracked_packets);
    lib_mod.addOptions("build_options", options);

    lib_mod.link_libc = true;

    // 引擎条件编译：hybrid/both 链接 ngtcp2（仅 QUIC 协议库，不链接 OpenSSL）并提供头文件搜索路径
    if (std.mem.eql(u8, engine_type, "hybrid") or std.mem.eql(u8, engine_type, "both")) {
        lib_mod.linkSystemLibrary("ngtcp2", .{});
        lib_mod.addIncludePath(.{ .cwd_relative = ngtcp2IncludeDir(b) });
        lib_mod.addIncludePath(b.path("src/engine/ngtcp2"));
        lib_mod.addCSourceFile(.{
            .file = b.path("src/engine/ngtcp2/log_helper.c"),
            .flags = &.{},
        });
    } else if (std.mem.eql(u8, engine_type, "native")) {
        // 纯原生 Zig QUIC 引擎（当前默认）：零 C 依赖，不链接 ngtcp2、不引用 C 头文件、不编入 log_helper.c
    } else {
        std.debug.print("engine must be 'hybrid', 'native', or 'both', got: {s}\n", .{engine_type});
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

    const style_check = b.addSystemCommand(&.{ "python3", "zlstack-abi/tools/workspace/check_style.py", "--workspace-root", ".", "--project", "zlquic" });
    style_check.setCwd(b.path(".."));
    test_step.dependOn(&style_check.step);
    test_step.dependOn(&run_main_tests.step);

    // 原生 QUIC 性能压测与基准测试工具
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("tools/native_quic_bench.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "zlquic", .module = lib_mod },
        },
    });
    bench_mod.link_libc = true;

    const bench_exe = b.addExecutable(.{
        .name = "native_quic_bench",
        .root_module = bench_mod,
    });
    b.installArtifact(bench_exe);

    const run_bench = b.addRunArtifact(bench_exe);
    if (b.args) |args| {
        run_bench.addArgs(args);
    }
    const bench_step = b.step("bench", "Run Native QUIC stress benchmark");
    bench_step.dependOn(&run_bench.step);

    // 乱序/ACK 区间合并/重传副本链 收敛微基准（与 HEAD 基线 A/B 对账用）
    const ooo_bench_mod = b.createModule(.{
        .root_source_file = b.path("tools/ooo_bench.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "zlquic", .module = lib_mod },
        },
    });
    ooo_bench_mod.link_libc = true;

    const ooo_bench_exe = b.addExecutable(.{
        .name = "ooo_bench",
        .root_module = ooo_bench_mod,
    });
    b.installArtifact(ooo_bench_exe);
}

/// ngtcp2 头文件目录解析优先级：
///   1. `-Dngtcp2-includedir=<dir>`（显式指定，跨前缀/容器场景的唯一可靠入口）
///   2. `pkg-config --cflags-only-I libngtcp2`（跟随实际安装位置）
///   3. `/usr/local/include`（源码包默认 prefix 的兜底，仅在前两条都不可用时使用）
/// 头文件搜索路径不再写死在构建脚本里：换安装前缀、换机器、CI 容器都不需要改源码。
fn ngtcp2IncludeDir(b: *std.Build) []const u8 {
    if (b.option([]const u8, "ngtcp2-includedir", "directory containing ngtcp2/ngtcp2.h")) |dir| {
        if (std.fs.path.isAbsolute(dir)) return dir;
        std.debug.print("WARNING: -Dngtcp2-includedir={s} 不是绝对路径，忽略并改用 pkg-config 探测\n", .{dir});
    }

    var code: u8 = undefined;
    if (b.runAllowFail(
        &.{ "pkg-config", "--cflags-only-I", "--silence-errors", "libngtcp2" },
        &code,
        .ignore,
    )) |out| {
        defer b.allocator.free(out);
        var it = std.mem.tokenizeAny(u8, out, " \r\n");
        while (it.next()) |arg| {
            // pkg-config 可能给多个 -I；只取第一个绝对路径，其余由链接步骤负责。
            if (std.mem.startsWith(u8, arg, "-I")) {
                const dir = arg["-I".len..];
                if (std.fs.path.isAbsolute(dir)) return b.dupePath(dir);
            }
        }
    } else |_| {}

    std.debug.print("NOTE: 未能通过 pkg-config 定位 libngtcp2 头文件，兜底使用 /usr/local/include；\n      如安装位置不同请用: zig build -Dngtcp2-includedir=/path/to/include\n", .{});
    return "/usr/local/include"; // allow-hardcoded-path: pkg-config 与 -D 都不可用时的最后兜底
}
