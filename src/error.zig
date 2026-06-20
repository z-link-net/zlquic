pub const QuicError = error{
    HandshakeFailed,
    ConnectionClosed,
    StreamLimitExceeded,
    InvalidPacket,
    ProtocolViolation,
    InternalError,
};
