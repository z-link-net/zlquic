//! 乱序接收、ACK 合并与重传收敛微基准。
// 乱序接收 / ACK 区间合并 / 重传副本链 的端到端收敛微基准。
//
// 目的：S3（环回有序）与 S4（合成循环，绕开 connection.onAck 与 Ledger）
// 都无法考核本轮两项改动——RxPacketRanges 的 ACK gap 编码、Ledger 副本链
// （RangeId 索引化 + commit/cancel/ackRanges）。本工具在进程内配对两条
// established 连接，走完全真实的公共 API 路径：
//   sender.sendStreamData → 网络模拟（确定性丢包 + 相邻交换乱序）
//   → receiver.ingestDatagram（刷新 largest_rx / rx 区间；HEAD 侧只记 largest）
//   → receiver ACK 帧出队（HEAD：单区间；本轮：合并区间）
//   → sender.ingestDatagram → onAck → Ledger.ackRanges / 误判丢失 → 重传副本
// 收敛判据两侧一致（全部数据被真实 ACK：bytes_in_flight==0 且账本无未确认
// range），但收敛所需的网络投递包数不同——这正是 gap 编码的结构性收益。
//
// 环境变量：
//   CHUNK_COUNT  发送的 1200B chunk 总数（默认 2000，需为 4 的倍数）
//   DROP_EVERY   每 N 个包确定性丢 1 个（默认 5）

const std = @import("std");
const zlquic = @import("zlquic");

const cp = zlquic.crypto_provider;
const trait = zlquic.engine.trait;
const native_engine = zlquic.engine.native;
const NativeConnection = native_engine.NativeConnection;
const retransmit = zlquic.engine.retransmit;

const CHUNK: usize = 1200;
// 丢包模式：每 10 个包丢 1 个，且丢弃的洞必须距组内最大包号 >= kPacketThreshold(3)
// 才会触发包号阈值丢包判定。丢 pn%10==5：到达 {10k..10k+4, 10k+6..10k+9}，
// largest=10k+9，洞 10k+5 差 4>=3 → 被误判丢失。HEAD 单区间 ACK 确认不了洞下侧
// 已收包（如 10k+6..8 在重传轮里被新 largest 报的连续前缀盖不住）→ 多轮重传；
// 合并区间 ACK 一帧确认全部 → 收敛轮数/字节数直接少。
const DROP_MOD: usize = 10;
const DROP_REM: usize = 5;

var now_ts: u64 = 1_000_000_000;
fn tick() u64 {
    now_ts += 10_000; // 每包推进 10µs
    return now_ts;
}

fn monoNs() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    return @intCast(@max(0, @as(i64, ts.sec) * 1_000_000_000 + ts.nsec));
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.c_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const chunks = if (std.c.getenv("CHUNK_COUNT")) |s|
        std.fmt.parseInt(usize, std.mem.span(s), 10) catch 2000
    else
        2000;
    if (chunks % 4 != 0) {
        std.debug.print("CHUNK_COUNT must be a multiple of 4 (got {d})\n", .{chunks});
        return error.BadCount;
    }

    var dcp = cp.DefaultCryptoProvider.init(allocator);
    const prov = dcp.provider();

    const a_scid = trait.ConnectionId.init(&[_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 });
    const b_scid = trait.ConnectionId.init(&[_]u8{ 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8 });

    const sender = try NativeConnection.init(allocator, a_scid, b_scid, .{ .ip = 0x7f000001, .port = 443 }, prov, null, null, tick(), .cubic);
    defer sender.deinit();
    const receiver = try NativeConnection.init(allocator, b_scid, a_scid, .{ .ip = 0x7f000001, .port = 443 }, prov, null, null, tick(), .cubic);
    defer receiver.deinit();

    // 发送侧账本扩容：2000 chunks + 重传副本需要远超默认 128 槽；
    // 两侧 harness 同源，同一重建代码在 HEAD 上行为一致。
    sender.retransmit_ledger.deinit();
    sender.retransmit_ledger = try retransmit.Ledger.init(allocator, 4096, 8192, 16 * 1024 * 1024);

    // 方向性测试密钥：A→B 用 key1，B→A 用 key2（不同 nonce 基，杜绝密钥复用）。
    const key1 = [_]u8{0x11} ** 16;
    const iv1 = [_]u8{0x22} ** 12;
    const hp1 = [_]u8{0x33} ** 16;
    const key2 = [_]u8{0x44} ** 16;
    const iv2 = [_]u8{0x55} ** 12;
    const hp2 = [_]u8{0x66} ** 16;

    sender.gate.state = .established;
    receiver.gate.state = .established;
    sender.app_space.crypto_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key1, &iv1);
    sender.app_space.crypto_keys.tx_hp = try prov.hpCreate(&hp1);
    @memcpy(&sender.app_space.crypto_keys.tx_iv, &iv1);
    receiver.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key1, &iv1);
    receiver.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp1);
    @memcpy(&receiver.app_space.crypto_keys.rx_iv, &iv1);
    receiver.app_space.crypto_keys.tx_aead = try prov.aeadCreate(.aes_128_gcm, &key2, &iv2);
    receiver.app_space.crypto_keys.tx_hp = try prov.hpCreate(&hp2);
    @memcpy(&receiver.app_space.crypto_keys.tx_iv, &iv2);
    sender.app_space.crypto_keys.rx_aead = try prov.aeadCreate(.aes_128_gcm, &key2, &iv2);
    sender.app_space.crypto_keys.rx_hp = try prov.hpCreate(&hp2);
    @memcpy(&sender.app_space.crypto_keys.rx_iv, &iv2);

    var payload: [CHUNK]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i + 1);

    var wire_total: usize = 0; // 双向投递计数
    // 量化指标：判定“重传批量提交”是否值得做。只看 A→B 数据方向（sender 排空）：
    //   a_emitted  A→B 发出的数据包总数（含被丢弃的），即 fresh+所有重传副本
    //   a_drops    A→B 被丢弃、需触发重传的帧数
    //   wire_ab    A→B 实际投递（未丢弃）数据包数
    //   wire_ab_bytes 投递载荷总字节 → avg_fill = 单报平均填充度（payload/1200）
    // 判据：重传放大 = a_emitted/sent_chunks（每帧平均发几次）；只有当
    // 放大明显 >1 且 avg_fill 明显 <1（重传多为碎帧、包未满载）时，把多帧
    // 拼进一个包才有降包收益。若 avg_fill≈1（每包已装一个满载 1200B STREAM 帧），
    // 则无拼帧空间。注意：fresh 发送与重传副本都走同一账本、都置
    // retransmit_reservation，故不能用该字段区分“是否重传”。
    var a_emitted: usize = 0;
    var a_drops: usize = 0;
    var wire_ab: usize = 0;
    var wire_ab_bytes: usize = 0;
    var rounds: usize = 0;
    var sent_chunks: usize = 0;
    const wall_start = monoNs();

    var converged = false;
    while (!converged) {
        rounds += 1;
        if (rounds > 500) return error.NotConverging;

        // 1. 补发数据（受 MAX_PENDING_TX=8 与账本容量约束，失败即下轮再试）
        while (sent_chunks < chunks) {
            sender.sendStreamData(0, payload[0..CHUNK], sent_chunks + 1 == chunks) catch break;
            sent_chunks += 1;
        }

        // 2. 排空 sender 待发（数据 + 重传副本），做网络模拟后投递给 receiver
        while (sender.popPendingTx()) |pkt| {
            if (pkt.len == 0) continue;
            // 丢包判决必须用明文包号 pkt.pn（PendingTxPacket 携带发送侧 app 空间 pn）：
            // 短报文经 header protection 后，parseRaw 读到的是掩码包号，pn%10==5 的
            // 确定性丢弃模式会完全失效（历史实测 drops=0，根本没注入丢包）。
            const pn = pkt.pn;
            a_emitted += 1;
            if (pn % DROP_MOD == DROP_REM) { // 确定性丢弃带内非最大者，触发重传
                a_drops += 1;
                continue;
            }
            wire_total += 1;
            wire_ab += 1;
            wire_ab_bytes += pkt.len;
            var rx: [1600]u8 = undefined;
            @memcpy(rx[0..pkt.len], pkt.data[0..pkt.len]);
            receiver.ingestDatagram(rx[0..pkt.len], tick()) catch |e| {
                std.debug.print("receiver ingest error: {s}\n", .{@errorName(e)});
                return e;
            };
        }

        // 3. 排空 receiver 待发（ACK 帧）投递回 sender，驱动 onAck → 账本/重传
        while (receiver.popPendingTx()) |pkt| {
            if (pkt.len == 0) continue;
            wire_total += 1;
            var rx: [1600]u8 = undefined;
            @memcpy(rx[0..pkt.len], pkt.data[0..pkt.len]);
            sender.ingestDatagram(rx[0..pkt.len], tick()) catch |e| {
                std.debug.print("sender ingest error: {s}\n", .{@errorName(e)});
                return e;
            };
        }

        // 收敛（协议学中立判据，两侧同码）：全部数据已发送，且接收侧该流
        // 已完整重组（FIN + final_size 覆盖全部字节）。
        // 不用账本状态作判据：HEAD 首次 ACK 即释放整个 range（含未确认副本），
        // 本轮改为全部副本确认才释放——两侧释放时机不同，会失真。
        converged = sent_chunks == chunks and blk: {
            const st = receiver.streams.get(0) orelse break :blk false;
            break :blk st.fin_received and st.rx_final_size != null and
                st.rx_final_size.? == chunks * CHUNK;
        };
    }

    const ms: f64 = @floatFromInt((monoNs() - wall_start) / std.time.ns_per_ms);
    const amplification: f64 = if (sent_chunks > 0) @as(f64, @floatFromInt(a_emitted)) / @as(f64, @floatFromInt(sent_chunks)) else 0;
    const avg_fill: f64 = if (wire_ab > 0) @as(f64, @floatFromInt(wire_ab_bytes)) / @as(f64, @floatFromInt(wire_ab)) / CHUNK else 0;
    std.debug.print(
        \\================= OOO CONVERGENCE MICROBENCH =================
        \\  chunks={d} drop_mod={d} drop_rem={d} | converged_rounds={d} wire_pkts(both dirs)={d} wall={d:.1}ms
        \\  A→B emitted={d} fresh_frames={d} drops={d} delivered={d} | retrans_amplification={d:.3}x avg_fill/pkt={d:.2} (payload/1200B)
        \\  (batching payoff ∝ (amplification-1) × (1-avg_fill); 高放大+低填充才值得拼帧)
        \\  (compare wall + perf instructions vs HEAD baseline; harness is identical both sides)
        \\==============================================================
        \\
    , .{ chunks, DROP_MOD, DROP_REM, rounds, wire_total, ms, a_emitted, sent_chunks, a_drops, wire_ab, amplification, avg_fill });
}
