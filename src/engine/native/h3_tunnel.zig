//! Native QUIC 引擎的 HTTP/3 扩展 CONNECT（RFC 9220）隧道流处理。
// ============================================================================
// 隧道的首帧 HEADERS 在 h3_adapter 中按「前缀」提前派发；本模块负责后续
// 入站 HTTP/3 DATA 帧的增量解析与载荷交付，以及 FIN / RESET_STREAM 事件通知。
// 解析状态挂在 Stream 上，跨 STREAM 帧/乱序重组保持连续。
// ============================================================================
const std = @import("std");
const http3_server = @import("../../http3/server.zig");
const conn_types = @import("connection_types.zig");
const Stream = conn_types.Stream;

const TunnelCallbacks = @import("../trait.zig").Http3TunnelCallbacks;

fn callbacksOf(self: anytype) ?struct { cb: TunnelCallbacks, ctx: ?*anyopaque } {
    const disp = self.http3_dispatcher orelse return null;
    const cb = disp.tunnel orelse return null;
    return .{ .cb = cb, .ctx = disp.ctx };
}

fn malformed(self: anytype) void {
    self.closeWithKind(true, 0x106, "malformed HTTP/3 tunnel frame");
}

/// 增量消费隧道流上的 HTTP/3 帧字节：DATA 帧载荷交付业务层，其它帧跳过。
pub fn feed(self: anytype, stream_id: i64, stream: *Stream, bytes: []const u8) void {
    const c = callbacksOf(self) orelse return;
    var off: usize = 0;
    while (off < bytes.len) {
        switch (stream.h3_tun_state) {
            .frame_type, .frame_len => {
                if (stream.h3_tun_varint_len >= stream.h3_tun_varint.len) {
                    malformed(self);
                    return;
                }
                stream.h3_tun_varint[stream.h3_tun_varint_len] = bytes[off];
                stream.h3_tun_varint_len += 1;
                off += 1;
                const need: u8 = switch (stream.h3_tun_varint[0] >> 6) {
                    0 => 1,
                    1 => 2,
                    2 => 4,
                    3 => 8,
                    else => unreachable,
                };
                if (stream.h3_tun_varint_len < need) continue;
                const val = blk: {
                    const dv = http3_server.decodeVarInt(stream.h3_tun_varint[0..need]) catch {
                        malformed(self);
                        return;
                    };
                    break :blk dv.val;
                };
                stream.h3_tun_varint_len = 0;
                if (stream.h3_tun_state == .frame_type) {
                    stream.h3_tun_frame_type = val;
                    stream.h3_tun_state = .frame_len;
                } else {
                    stream.h3_tun_remaining = val;
                    if (val == 0) {
                        stream.h3_tun_state = .frame_type;
                    } else if (stream.h3_tun_frame_type == http3_server.FrameType.DATA) {
                        stream.h3_tun_state = .data;
                    } else {
                        stream.h3_tun_state = .skip;
                    }
                }
            },
            .data => {
                const avail = bytes.len - off;
                const take: usize = @intCast(@min(stream.h3_tun_remaining, avail));
                c.cb.on_data(c.ctx, self.scid.data[0..self.scid.len], stream_id, bytes[off .. off + take]);
                off += take;
                stream.h3_tun_remaining -= take;
                if (stream.h3_tun_remaining == 0) stream.h3_tun_state = .frame_type;
            },
            .skip => {
                const avail = bytes.len - off;
                const take: usize = @intCast(@min(stream.h3_tun_remaining, avail));
                off += take;
                stream.h3_tun_remaining -= take;
                if (stream.h3_tun_remaining == 0) stream.h3_tun_state = .frame_type;
            },
        }
    }
}

/// 对端在隧道流上发送 FIN：通知业务层下游已半关闭（幂等）。
pub fn notifyEnd(self: anytype, stream_id: i64, stream: *Stream) void {
    if (stream.h3_tun_ended) return;
    stream.h3_tun_ended = true;
    const c = callbacksOf(self) orelse return;
    c.cb.on_end(c.ctx, self.scid.data[0..self.scid.len], stream_id);
}

/// 对端 RESET_STREAM 取消隧道流：通知业务层释放上游。
pub fn notifyReset(self: anytype, stream_id: i64) void {
    const c = callbacksOf(self) orelse return;
    c.cb.on_reset(c.ctx, self.scid.data[0..self.scid.len], stream_id);
}
