use thiserror::Error;

pub type Result<T> = std::result::Result<T, RqShareError>;

#[derive(Debug, Error)]
pub enum RqShareError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Protobuf decode error: {0}")]
    ProtobufDecode(#[from] prost::DecodeError),

    #[error("Protobuf encode error: {0}")]
    ProtobufEncode(#[from] prost::EncodeError),

    #[error("mDNS error: {0}")]
    Mdns(String),

    #[error("Invalid frame length: {0} bytes (max {1})")]
    FrameTooLarge(usize, usize),

    #[error("Unexpected EOF while reading frame")]
    UnexpectedEof,

    #[error("UKEY2 handshake failed: {0}")]
    Handshake(String),

    #[error("Cryptographic verification or decryption failed: {0}")]
    Crypto(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Transfer rejected by remote or local user")]
    Rejected,

    #[error("Transfer canceled")]
    Canceled,

    #[error("Transfer timed out")]
    Timeout,

    #[error("Invalid configuration or argument: {0}")]
    InvalidInput(String),

    #[error("Session not found: {0}")]
    SessionNotFound(String),
}
