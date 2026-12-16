//! High-throughput TCP socket tuning and 4-byte length-prefixed framing.

use crate::error::{Result, RqShareError};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tracing::debug;

/// Maximum accepted single protocol frame size (16 MiB).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Target TCP socket buffer sizes (tries largest first, ensuring >= 1 MiB where OS permits).
const SOCKET_BUFFER_TARGETS: &[usize] = &[4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024];

/// Async I/O user-space buffer size per stream half (512 KiB).
pub const STREAM_IO_BUFFER_SIZE: usize = 512 * 1024;

/// Apply high-throughput tuning to an established TCP stream:
/// - `SO_RCVBUF` >= 1 MiB (targets 4 MiB -> 2 MiB -> 1 MiB)
/// - `SO_SNDBUF` >= 1 MiB (targets 4 MiB -> 2 MiB -> 1 MiB)
/// - `TCP_NODELAY = true`
/// - `SO_KEEPALIVE = true`
pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);

    for &size in SOCKET_BUFFER_TARGETS {
        if sock_ref.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for &size in SOCKET_BUFFER_TARGETS {
        if sock_ref.set_send_buffer_size(size).is_ok() {
            break;
        }
    }

    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);

    debug!(
        recv_buf = ?sock_ref.recv_buffer_size().ok(),
        send_buf = ?sock_ref.send_buffer_size().ok(),
        nodelay = ?stream.nodelay().ok(),
        "Tuned TCP stream for maximum LAN throughput"
    );
}

/// Bind a TCP listener with pre-tuned socket buffers so accepted connections negotiate
/// large TCP receive windows right from the SYN/SYN-ACK handshake.
pub fn bind_tuned_listener(addr: SocketAddr) -> Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;

    for &size in SOCKET_BUFFER_TARGETS {
        if socket.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for &size in SOCKET_BUFFER_TARGETS {
        if socket.set_send_buffer_size(size).is_ok() {
            break;
        }
    }

    socket.bind(&addr.into())?;
    socket.listen(128)?;

    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Connect to a remote peer with pre-tuned TCP socket buffers and `TCP_NODELAY`.
pub async fn connect_tuned(addr: SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| RqShareError::Timeout)??;
    tune_tcp_stream(&stream);
    Ok(stream)
}

/// Read a single 4-byte big-endian length-prefixed frame from an async reader.
pub async fn read_length_prefixed<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(RqShareError::UnexpectedEof);
        }
        Err(e) => return Err(RqShareError::Io(e)),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(RqShareError::FrameTooLarge(len, MAX_FRAME_SIZE));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                RqShareError::UnexpectedEof
            } else {
                RqShareError::Io(e)
            }
        })?;
    }
    Ok(payload)
}

/// Write a single 4-byte big-endian length-prefixed frame to an async writer (without flushing).
pub async fn write_length_prefixed_buffered<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Result<()> {
    if data.len() > MAX_FRAME_SIZE {
        return Err(RqShareError::FrameTooLarge(data.len(), MAX_FRAME_SIZE));
    }
    let len_bytes = (data.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes).await?;
    writer.write_all(data).await?;
    Ok(())
}

/// Write a single 4-byte big-endian length-prefixed frame and immediately flush.
pub async fn write_length_prefixed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Result<()> {
    write_length_prefixed_buffered(writer, data).await?;
    writer.flush().await?;
    Ok(())
}

/// Buffered, length-prefixed TCP framing transport with independent read/write halves.
pub struct FramedTcpStream {
    reader: BufReader<OwnedReadHalf>,
    writer: BufWriter<OwnedWriteHalf>,
}

impl FramedTcpStream {
    pub fn new(stream: TcpStream) -> Self {
        tune_tcp_stream(&stream);
        let (read_half, write_half) = stream.into_split();
        Self {
            reader: BufReader::with_capacity(STREAM_IO_BUFFER_SIZE, read_half),
            writer: BufWriter::with_capacity(STREAM_IO_BUFFER_SIZE, write_half),
        }
    }

    pub async fn read_frame(&mut self) -> Result<Vec<u8>> {
        read_length_prefixed(&mut self.reader).await
    }

    pub async fn write_frame(&mut self, data: &[u8]) -> Result<()> {
        write_length_prefixed(&mut self.writer, data).await
    }

    pub async fn write_frame_buffered(&mut self, data: &[u8]) -> Result<()> {
        write_length_prefixed_buffered(&mut self.writer, data).await
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.writer.flush().await?;
        Ok(())
    }

    pub fn into_split(self) -> (FramedReader, FramedWriter) {
        (
            FramedReader {
                reader: self.reader,
            },
            FramedWriter {
                writer: self.writer,
            },
        )
    }
}

pub struct FramedReader {
    reader: BufReader<OwnedReadHalf>,
}

impl FramedReader {
    pub async fn read_frame(&mut self) -> Result<Vec<u8>> {
        read_length_prefixed(&mut self.reader).await
    }
}

pub struct FramedWriter {
    writer: BufWriter<OwnedWriteHalf>,
}

impl FramedWriter {
    pub async fn write_frame(&mut self, data: &[u8]) -> Result<()> {
        write_length_prefixed(&mut self.writer, data).await
    }

    pub async fn write_frame_buffered(&mut self, data: &[u8]) -> Result<()> {
        write_length_prefixed_buffered(&mut self.writer, data).await
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.writer.flush().await?;
        Ok(())
    }
}
