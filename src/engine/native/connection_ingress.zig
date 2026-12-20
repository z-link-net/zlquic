//! Native QUIC 连接的数据报入口：解析/跳过 PADDING，并按长/短头分派。
//! 支持 Initial / Handshake / 0-RTT / 1-RTT，并在末尾冲刷重传与响应。
//!
//! 从 connection.zig 迁出（native 内聚）。以 `self: anytype` 接收连接，
//! 只访问字段与公开方法，避免与 connection.zig 形成 import 环。

const conn_types = @import("connection_types.zig");
const Header = conn_types.Header;
const swallowed = @import("../../swallowed.zig");
const connection_response = @import("connection_response.zig");

pub fn ingestDatagram(self: anytype, raw_pkt: []const u8, now_ts: u64) !void {
    self.rx_datagram_ts = now_ts;
    self.gate.bytes_received +|= raw_pkt.len;
    if (raw_pkt.len == 0 or self.gate.state == .closed or self.gate.state == .draining) return;
    // 候选路径校验只处理路径帧，不触发流回收/重传/ACK。
    if (!self.validation_only) connection_response.sweepReclaimableStreams(self);

    var offset: usize = 0;
    while (offset < raw_pkt.len) {
        const remaining = raw_pkt[offset..];
        if (remaining.len == 0) break;

        // RFC 9000 §12.2: 连续 0x00 PADDING 跳过
        if (remaining[0] == 0) {
            var pad_idx: usize = 0;
            while (pad_idx < remaining.len and remaining[pad_idx] == 0) : (pad_idx += 1) {}
            offset += pad_idx;
            continue;
        }

        const is_long = Header.isLongHeader(remaining[0]);
        var consumed: usize = 0;

        if (is_long) {
            const raw_hdr = Header.parseRaw(remaining, self.scid.len) catch break;
            const lh = raw_hdr.long_header;
            // 该规则作用于 UDP 数据报，包括紧随另一个
            // 合并长头报文之后的 Initial。
            if (lh.packet_type == .initial and raw_pkt.len < 1200) break;

            consumed = switch (lh.packet_type) {
                .initial => try self.handleInitialPacket(remaining, lh),
                .handshake => try self.handleHandshakePacket(remaining, lh),
                .zero_rtt => try self.handleZeroRttPacket(remaining, lh),
                .retry, .version_negotiation => remaining.len,
                .one_rtt => unreachable,
            };
        } else {
            if (!self.appKeysReady()) {
                self.bufferEarlyPacket(remaining) catch {
                    swallowed.note(.early_pkt);
                };
                break;
            }
            consumed = try self.handleShortPacket(remaining);
        }

        if (consumed == 0 or consumed >= remaining.len) break;
        offset += consumed;
    }
    if (!self.validation_only) {
        self.flushRetransmissions();
        self.flushResponses();
        if (self.gate.state == .established) try self.queueAppAck();
    }
}

/// Initial 包解析与帧分发。实现见 connection_handshake.zig。
pub fn handleInitialPacket(self: anytype, raw_pkt: []const u8, lh: Header.LongHeader) !usize {
    return @import("connection_handshake.zig").handleInitialPacket(self, raw_pkt, lh);
}

/// 处理 ClientHello 并生成/发送服务端握手 flight。实现见 connection_handshake.zig。
pub fn processClientHelloAndReply(self: anytype, ch: []const u8) !void {
    return @import("connection_handshake.zig").processClientHelloAndReply(self, ch);
}
