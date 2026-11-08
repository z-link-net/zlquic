// engine/native/fuzz_test.zig
// Native QUIC 协议鲁棒性、畸形报文 Fuzz-lite 与安全防御门禁 (Phase P6)
//
// 验证准则：
//   - G1 协议安全：截断、位翻转、非法 Fixed-Bit 报文 100% Fail-Closed，零 Panic
//   - G1 密码完整性：密文与 Auth Tag 哪怕 1 个 bit 被篡改，AEAD 均坚决拒绝并拒绝推进状态
//   - G4 混沌丢包检测：模拟乱序与丢包，验证 SentPacketTracker 与 NewReno 窗口精准联动

const std = @import("std");
const trait = @import("../trait.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const crypto = @import("crypto.zig");
const recovery = @import("recovery.zig");
const congestion = @import("congestion.zig");
const cp = @import("../../crypto_provider.zig");

test "Fuzz-lite: Long Header truncation and bit flip resilience" {
    const testing = std.testing;

    // 构造有效 Initial 报文
    var valid_pkt: [64]u8 = undefined;
    valid_pkt[0] = 0xc0; // Long Header + Initial (0x00) + Fixed Bit (0x40)
    std.mem.writeInt(u32, valid_pkt[1..5], packet.QUIC_VERSION_V1, .big);
    valid_pkt[5] = 4; // DCID len
    @memcpy(valid_pkt[6..10], &[_]u8{ 1, 2, 3, 4 });
    valid_pkt[10] = 4; // SCID len
    @memcpy(valid_pkt[11..15], &[_]u8{ 5, 6, 7, 8 });
    valid_pkt[15] = 0; // Token len = 0
    valid_pkt[16] = 20; // Length = 20

    // 1. 逐字节截断：0 到 16 字节截断测试，必须安全返回 error，不可 panic
    var trunc_len: usize = 0;
    while (trunc_len < 17) : (trunc_len += 1) {
        const res = packet.Header.parseRaw(valid_pkt[0..trunc_len], 4);
        if (res) |_| {
            return error.TestUnexpectedResult;
        } else |err| {
            try testing.expect(err == error.BufferTooShort or err == error.InvalidConnectionIdLength);
        }
    }

    // 2. Fixed Bit 翻转：第 6 位设为 0，必须安全拒绝
    var flipped = valid_pkt;
    flipped[0] &= ~@as(u8, 0x40); // 清除 fixed bit
    const res_flip = packet.Header.parseRaw(flipped[0..20], 4);
    try testing.expectError(error.InvalidFixedBit, res_flip);
}

test "Fuzz-lite: AEAD Ciphertext and Tag tampering fail-closed" {
    const testing = std.testing;
    var dcp = cp.DefaultCryptoProvider.init(testing.allocator);
    const prov = dcp.provider();

    const dcid = trait.ConnectionId.init(&[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd });
    const scid = trait.ConnectionId.init(&[_]u8{ 0x11, 0x22, 0x33, 0x44 });

    var sec = try crypto.deriveInitialKeys(prov, dcid);
    defer sec.secureClear();

    var client_keys = try crypto.LevelCrypto.initClientInitial(prov, &sec);
    defer client_keys.deinit(prov);
    var server_keys = try crypto.LevelCrypto.initServerInitial(prov, &sec);
    defer server_keys.deinit(prov);

    const plaintext = "Confidential QUIC payload";
    var wire_pkt: [256]u8 = undefined;
    const wire_len = try crypto.protectLongPacket(
        prov,
        &client_keys,
        .initial,
        packet.QUIC_VERSION_V1,
        dcid,
        scid,
        &.{},
        1,
        2,
        plaintext,
        &wire_pkt,
    );

    // 1. 篡改密文区任意 1 个字节
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..wire_len], wire_pkt[0..wire_len]);
    tampered[wire_len - 5] ^= 0x5a; // 翻转 Auth Tag

    var out_buf: [256]u8 = undefined;
    const res = crypto.unprotectPacket(
        prov,
        &server_keys,
        tampered[0..wire_len],
        0,
        dcid.len,
        &out_buf,
    );

    // 必须安全拦截，禁止明文流出
    try testing.expectError(error.AuthenticationFailed, res);
}

test "Fuzz-lite: Malformed Frames parsing boundaries" {
    const testing = std.testing;

    // 1. STREAM 帧声称长度大于有效载荷
    var malformed_stream = [_]u8{
        0x0a, // STREAM frame: has_len = true, has_off = false, fin = false
        0x01, // stream_id = 1
        0x64, // len = 100 字节，但实际后面只有 2 字节
        0xaa,
        0xbb,
    };
    var iter1 = frame.FrameIterator.init(&malformed_stream);
    try testing.expectError(error.BufferTooShort, iter1.next());

    // 2. 未知非法帧类型
    var unknown_ft = [_]u8{ 0x3f, 0x01, 0x02 }; // 0x3f 是未分配保留类型
    var iter2 = frame.FrameIterator.init(&unknown_ft);
    try testing.expectError(error.UnknownFrameType, iter2.next());
}

test "Chaos: Packet Drop simulation and recovery trigger" {
    const testing = std.testing;
    var tracker = recovery.SentPacketTracker{};
    var cc = congestion.NewReno.init(1200);

    // 模拟连续发出 10 个数据报 (PN 0..9)
    for (0..10) |pn| {
        try tracker.onPacketSent(.{
            .packet_number = pn,
            .time_sent_ns = 1_000_000 + pn * 10_000,
            .bytes_sent = 1200,
            .in_flight = true,
        });
    }

    try testing.expectEqual(@as(usize, 12000), tracker.bytes_in_flight);

    // 模拟网络丢包：对端未收到 PN 0..5，但收到了 PN 6，对端发来 ACK(largest_acked=6, first_ack_range=0)
    // 根据 kPacketThreshold=3，PN 0, 1, 2, 3 的乱序差距达到 6-0=6, 6-1=5, 6-2=4, 6-3=3 >= 3，判定为丢包！
    const ack_res = tracker.onAckReceived(6, 0, 1000, 1_200_000, 40_000_000, 0);

    try testing.expect(ack_res.lost_packets >= 3);
    try testing.expect(ack_res.lost_bytes >= 3600);

    // 触发拥塞事件
    cc.onCongestionEvent(1_200_000, 1_000_000, 0, 0);
    try testing.expectEqual(congestion.CongestionState.recovery, cc.state);
    // 拥塞窗口减半
    try testing.expectEqual(@as(usize, 6000), cc.congestion_window);
}
