//! Quick Share protocol session handler and high-throughput async streaming engine.
//!
//! Implements the full Nearby Connections + Quick Share wire sequence:
//! 1. `CONNECTION_REQUEST` (plaintext `OfflineFrame`)
//! 2. UKEY2 3-way handshake + 4-digit PIN derivation
//! 3. `CONNECTION_RESPONSE` (plaintext `OfflineFrame`)
//! 4. Upgrade to `SecureChannel` (`SecureMessage` AES-256-CBC + HMAC-SHA256)
//! 5. `PairedKeyEncryption` + `PairedKeyResult` exchange
//! 6. `IntroductionFrame` (File & Text metadata)
//! 7. User consent (`ACCEPT` / `REJECT`)
//! 8. Pipelined 512 KiB chunked payload streaming with atomic `.rqpart` cleanup

use crate::crypto::{SecureChannel, Ukey2ClientHandshake, Ukey2ServerHandshake};
use crate::discovery::EndpointInfo;
use crate::error::{Result, RqShareError};
use crate::framing::{connect_tuned, FramedTcpStream};
use crate::proto::connections::{
    connection_response_frame, offline_frame, os_info, payload_transfer_frame, v1_frame,
    ConnectionRequestFrame, ConnectionResponseFrame, DisconnectionFrame, KeepAliveFrame, Medium,
    OfflineFrame, OsInfo, PayloadTransferFrame, V1Frame,
};
use crate::proto::sharing::{
    self, connection_response_frame as sharing_resp, file_metadata, paired_key_result_frame,
    text_metadata, v1_frame as sharing_v1, ConnectionResponseFrame as SharingConnectionResponse,
    FileMetadata, Frame as SharingFrame, IntroductionFrame, PairedKeyEncryptionFrame,
    PairedKeyResultFrame, TextMetadata, V1Frame as SharingV1Frame,
};
use crate::types::{
    DeviceType, IncomingTransferRequest, PeerDevice, RqShareConfig, TransferDirection,
    TransferFileInfo, TransferProgress, TransferState, TransferTextInfo, Visibility,
};
use prost::Message;
use rand::Rng;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info};
use uuid::Uuid;

/// 512 KiB file chunk size for high-throughput LAN / Wi-Fi 6 transfers.
pub const FILE_CHUNK_SIZE: usize = 512 * 1024;

/// Bounded pipeline depth (8 x 512 KiB = 4 MiB in-flight) overlapping disk I/O with crypto + network.
const PIPELINE_DEPTH: usize = 8;

/// Connection & handshake timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// Progress reporting cadence during streaming.
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(100);

/// Callback / channel interface used by the receiver to request user approval.
pub struct ConsentBroker {
    pub on_request: Box<dyn FnOnce(IncomingTransferRequest, oneshot::Sender<bool>) + Send>,
}

/// Callbacks for emitting live progress updates.
pub type ProgressSink = Arc<dyn Fn(TransferProgress) + Send + Sync>;

/// RAII guard that removes temporary `.rqpart` files if a receive session fails or is canceled.
struct TempFileGuard {
    paths: Vec<PathBuf>,
    disarmed: bool,
}

impl TempFileGuard {
    fn new() -> Self {
        Self {
            paths: Vec::new(),
            disarmed: false,
        }
    }

    fn track(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn untrack(&mut self, path: &Path) {
        self.paths.retain(|p| p != path);
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            for path in &self.paths {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

fn current_os_type() -> i32 {
    #[cfg(target_os = "windows")]
    {
        os_info::OsType::Windows as i32
    }
    #[cfg(target_os = "macos")]
    {
        os_info::OsType::Apple as i32
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        os_info::OsType::Linux as i32
    }
}

fn current_sharing_os_type() -> i32 {
    #[cfg(target_os = "windows")]
    {
        paired_key_result_frame::OsType::Windows as i32
    }
    #[cfg(target_os = "macos")]
    {
        paired_key_result_frame::OsType::Apple as i32
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        paired_key_result_frame::OsType::Linux as i32
    }
}

fn make_offline_frame(v1: V1Frame) -> OfflineFrame {
    OfflineFrame {
        version: Some(offline_frame::Version::V1 as i32),
        v1: Some(v1),
    }
}

fn make_connection_request(
    endpoint_id: &str,
    device_name: &str,
    device_type: DeviceType,
    visibility: Visibility,
) -> OfflineFrame {
    let ep_info = EndpointInfo::new(device_name, device_type, visibility);
    let nonce: i32 = rand::thread_rng().gen();
    make_offline_frame(V1Frame {
        r#type: Some(v1_frame::FrameType::ConnectionRequest as i32),
        connection_request: Some(ConnectionRequestFrame {
            endpoint_id: Some(endpoint_id.to_string()),
            endpoint_name: Some(device_name.to_string()),
            handshake_data: None,
            nonce: Some(nonce),
            mediums: vec![Medium::WifiLan as i32],
            endpoint_info: Some(ep_info.to_bytes()),
            medium_metadata: None,
            keep_alive_interval_millis: Some(5_000),
            keep_alive_timeout_millis: Some(30_000),
            device_type: Some(device_type.as_u8() as i32),
        }),
        ..Default::default()
    })
}

fn make_connection_response(accept: bool) -> OfflineFrame {
    make_offline_frame(V1Frame {
        r#type: Some(v1_frame::FrameType::ConnectionResponse as i32),
        connection_response: Some(ConnectionResponseFrame {
            status: Some(if accept { 0 } else { 8004 }),
            handshake_data: None,
            response: Some(if accept {
                connection_response_frame::ResponseStatus::Accept as i32
            } else {
                connection_response_frame::ResponseStatus::Reject as i32
            }),
            os_info: Some(OsInfo {
                r#type: Some(current_os_type()),
            }),
            multiplex_socket_bitmask: Some(0),
            nearby_connections_version: Some(1),
            safe_to_disconnect_version: Some(0),
        }),
        ..Default::default()
    })
}

fn make_keep_alive_ack(seq_num: Option<u32>) -> OfflineFrame {
    make_offline_frame(V1Frame {
        r#type: Some(v1_frame::FrameType::KeepAlive as i32),
        keep_alive: Some(KeepAliveFrame {
            ack: Some(true),
            seq_num,
        }),
        ..Default::default()
    })
}

fn make_disconnection() -> OfflineFrame {
    make_offline_frame(V1Frame {
        r#type: Some(v1_frame::FrameType::Disconnection as i32),
        disconnection: Some(DisconnectionFrame {
            request_safe_to_disconnect: Some(false),
            ack_safe_to_disconnect: Some(false),
        }),
        ..Default::default()
    })
}

fn make_bytes_payload_frames(payload_id: i64, data: Vec<u8>) -> [OfflineFrame; 2] {
    let total_size = data.len() as i64;
    let header = payload_transfer_frame::PayloadHeader {
        id: Some(payload_id),
        r#type: Some(payload_transfer_frame::payload_header::PayloadType::Bytes as i32),
        total_size: Some(total_size),
        is_sensitive: Some(false),
        file_name: None,
        parent_folder: None,
    };
    let data_frame = make_offline_frame(V1Frame {
        r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
        payload_transfer: Some(PayloadTransferFrame {
            packet_type: Some(payload_transfer_frame::PacketType::Data as i32),
            payload_header: Some(header.clone()),
            payload_chunk: Some(payload_transfer_frame::PayloadChunk {
                flags: Some(0),
                offset: Some(0),
                body: Some(data),
            }),
            control_message: None,
        }),
        ..Default::default()
    });
    let end_frame = make_offline_frame(V1Frame {
        r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
        payload_transfer: Some(PayloadTransferFrame {
            packet_type: Some(payload_transfer_frame::PacketType::Data as i32),
            payload_header: Some(header),
            payload_chunk: Some(payload_transfer_frame::PayloadChunk {
                flags: Some(payload_transfer_frame::payload_chunk::Flags::LastChunk as i32),
                offset: Some(total_size),
                body: Some(Vec::new()),
            }),
            control_message: None,
        }),
        ..Default::default()
    });
    [data_frame, end_frame]
}

fn make_sharing_frame(v1: SharingV1Frame) -> Vec<u8> {
    SharingFrame {
        version: Some(sharing::frame::Version::V1 as i32),
        v1: Some(v1),
    }
    .encode_to_vec()
}

fn next_payload_id() -> i64 {
    let mut rng = rand::thread_rng();
    rng.gen_range(1..i64::MAX / 2)
}

async fn send_encrypted_offline(
    framed: &mut FramedTcpStream,
    channel: &mut SecureChannel,
    frame: &OfflineFrame,
) -> Result<()> {
    let raw = frame.encode_to_vec();
    let encrypted = channel.encrypt(&raw)?;
    framed.write_frame(&encrypted).await
}

async fn send_sharing_bytes_payload(
    framed: &mut FramedTcpStream,
    channel: &mut SecureChannel,
    payload_id: i64,
    sharing_bytes: Vec<u8>,
) -> Result<()> {
    let [data_frame, end_frame] = make_bytes_payload_frames(payload_id, sharing_bytes);
    let enc1 = channel.encrypt(&data_frame.encode_to_vec())?;
    let enc2 = channel.encrypt(&end_frame.encode_to_vec())?;
    framed.write_frame_buffered(&enc1).await?;
    framed.write_frame(&enc2).await?;
    Ok(())
}

/// Read the next decrypted `OfflineFrame`, transparently answering `KEEP_ALIVE` pings.
async fn recv_encrypted_offline(
    framed: &mut FramedTcpStream,
    channel: &mut SecureChannel,
) -> Result<OfflineFrame> {
    loop {
        let encrypted = framed.read_frame().await?;
        let raw = channel.decrypt(&encrypted)?;
        let frame = OfflineFrame::decode(raw.as_slice())?;

        if let Some(v1) = frame.v1.as_ref() {
            match v1.r#type {
                Some(t) if t == v1_frame::FrameType::KeepAlive as i32 => {
                    let is_ack = v1.keep_alive.as_ref().and_then(|k| k.ack).unwrap_or(false);
                    if !is_ack {
                        let seq = v1.keep_alive.as_ref().and_then(|k| k.seq_num);
                        let ack = make_keep_alive_ack(seq);
                        send_encrypted_offline(framed, channel, &ack).await?;
                    }
                    continue;
                }
                Some(t) if t == v1_frame::FrameType::Disconnection as i32 => {
                    return Err(RqShareError::Canceled);
                }
                _ => {}
            }
        }
        return Ok(frame);
    }
}

/// Reassemble a `BYTES` `PayloadTransferFrame` (which may arrive as 1 or 2+ chunks) into a `SharingFrame`.
async fn recv_sharing_frame(
    framed: &mut FramedTcpStream,
    channel: &mut SecureChannel,
) -> Result<SharingV1Frame> {
    let mut assembled = Vec::new();
    let mut active_id: Option<i64> = None;

    loop {
        let offline = recv_encrypted_offline(framed, channel).await?;
        let Some(v1) = offline.v1 else { continue };
        if v1.r#type != Some(v1_frame::FrameType::PayloadTransfer as i32) {
            continue;
        }
        let Some(pt) = v1.payload_transfer else {
            continue;
        };
        if pt.packet_type == Some(payload_transfer_frame::PacketType::Control as i32) {
            if let Some(ctrl) = pt.control_message {
                if ctrl.event
                    == Some(
                        payload_transfer_frame::control_message::EventType::PayloadCanceled as i32,
                    )
                {
                    return Err(RqShareError::Canceled);
                }
                if ctrl.event
                    == Some(payload_transfer_frame::control_message::EventType::PayloadError as i32)
                {
                    return Err(RqShareError::Protocol("Peer reported payload error".into()));
                }
            }
            continue;
        }
        let Some(header) = pt.payload_header else {
            continue;
        };
        if header.r#type != Some(payload_transfer_frame::payload_header::PayloadType::Bytes as i32)
        {
            continue;
        }
        let pid = header.id.unwrap_or(0);
        if active_id.is_none() {
            active_id = Some(pid);
        }
        if active_id != Some(pid) {
            continue;
        }
        if let Some(chunk) = pt.payload_chunk {
            if let Some(body) = chunk.body {
                if !body.is_empty() {
                    assembled.extend_from_slice(&body);
                }
            }
            let flags = chunk.flags.unwrap_or(0);
            let is_last =
                (flags & payload_transfer_frame::payload_chunk::Flags::LastChunk as i32) != 0;
            let total = header.total_size.unwrap_or(0) as usize;
            if is_last || (total > 0 && assembled.len() >= total && flags != 0) {
                break;
            }
        }
    }

    let sf = SharingFrame::decode(assembled.as_slice())?;
    let v1 = sf
        .v1
        .ok_or_else(|| RqShareError::Protocol("Empty SharingFrame v1".into()))?;
    if v1.r#type == Some(sharing_v1::FrameType::Cancel as i32) {
        return Err(RqShareError::Canceled);
    }
    Ok(v1)
}

/// Sanitize a remote file name to prevent directory traversal or illegal filesystem characters.
pub fn sanitize_filename(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed_file");
    let cleaned: String = base
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "unnamed_file".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Pick a non-colliding final destination path inside `download_dir` (e.g. `file (1).txt`).
fn unique_destination_path(download_dir: &Path, filename: &str) -> PathBuf {
    let safe_name = sanitize_filename(filename);
    let candidate = download_dir.join(&safe_name);
    if !candidate.exists() {
        return candidate;
    }

    let path = Path::new(&safe_name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|s| s.to_str());

    for idx in 1..10_000u32 {
        let name = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let p = download_dir.join(name);
        if !p.exists() {
            return p;
        }
    }
    download_dir.join(format!("{stem}_{}", Uuid::new_v4()))
}

fn classify_file_type(mime: &str) -> i32 {
    if mime.starts_with("image/") {
        file_metadata::Type::Image as i32
    } else if mime.starts_with("video/") {
        file_metadata::Type::Video as i32
    } else if mime.starts_with("audio/") {
        file_metadata::Type::Audio as i32
    } else if mime == "application/vnd.android.package-archive" {
        file_metadata::Type::App as i32
    } else if mime.starts_with("text/")
        || mime.contains("pdf")
        || mime.contains("document")
        || mime.contains("sheet")
        || mime.contains("presentation")
    {
        file_metadata::Type::Document as i32
    } else {
        file_metadata::Type::Unknown as i32
    }
}

fn classify_text_type(text: &str) -> i32 {
    let t = text.trim();
    if t.starts_with("http://") || t.starts_with("https://") {
        text_metadata::Type::Url as i32
    } else {
        text_metadata::Type::Text as i32
    }
}

fn text_type_label(t: i32) -> String {
    match t {
        2 => "url".to_string(),
        3 => "address".to_string(),
        4 => "phone".to_string(),
        _ => "text".to_string(),
    }
}

/// Handle an incoming TCP connection from a Quick Share sender (Server role).
pub async fn handle_incoming_connection(
    stream: TcpStream,
    config: RqShareConfig,
    consent_broker: ConsentBroker,
    cancel_flag: Arc<AtomicBool>,
    progress_sink: ProgressSink,
) -> Result<TransferProgress> {
    let transfer_id = Uuid::new_v4().to_string();
    let mut framed = FramedTcpStream::new(stream);

    // 1. Read plaintext CONNECTION_REQUEST
    let req_bytes = tokio::time::timeout(HANDSHAKE_TIMEOUT, framed.read_frame())
        .await
        .map_err(|_| RqShareError::Timeout)??;
    let req_frame = OfflineFrame::decode(req_bytes.as_slice())?;
    let conn_req = req_frame
        .v1
        .and_then(|v| v.connection_request)
        .ok_or_else(|| RqShareError::Protocol("Expected CONNECTION_REQUEST frame".into()))?;

    let peer_endpoint_id = conn_req.endpoint_id.unwrap_or_else(|| "????".to_string());
    let (peer_name, peer_device_type) = conn_req
        .endpoint_info
        .as_deref()
        .and_then(|raw| EndpointInfo::from_bytes(raw).ok())
        .map(|ei| {
            let name = ei
                .device_name
                .filter(|s| !s.trim().is_empty())
                .or_else(|| conn_req.endpoint_name.clone())
                .unwrap_or_else(|| format!("Device ({peer_endpoint_id})"));
            (name, ei.device_type)
        })
        .unwrap_or_else(|| {
            let name = conn_req
                .endpoint_name
                .unwrap_or_else(|| format!("Device ({peer_endpoint_id})"));
            let dt = conn_req
                .device_type
                .map(|v| DeviceType::from_u8(v as u8))
                .unwrap_or(DeviceType::Unknown);
            (name, dt)
        });

    info!(
        transfer_id = %transfer_id,
        peer = %peer_name,
        endpoint_id = %peer_endpoint_id,
        "Incoming Quick Share connection"
    );

    // 2. UKEY2 Server Handshake
    let client_init_raw = tokio::time::timeout(HANDSHAKE_TIMEOUT, framed.read_frame())
        .await
        .map_err(|_| RqShareError::Timeout)??;
    let (ukey_state, server_init_raw) =
        Ukey2ServerHandshake::process_client_init(&client_init_raw)?;
    framed.write_frame(&server_init_raw).await?;

    let client_finished_raw = tokio::time::timeout(HANDSHAKE_TIMEOUT, framed.read_frame())
        .await
        .map_err(|_| RqShareError::Timeout)??;
    let session = ukey_state.process_client_finished(&client_finished_raw)?;
    let pin_code = session.pin_code.clone();
    let mut channel = session.channel;

    // 3. Exchange plaintext CONNECTION_RESPONSE (Nearby Connections framing)
    let conn_resp_out = make_connection_response(true);
    framed.write_frame(&conn_resp_out.encode_to_vec()).await?;

    let peer_conn_resp_bytes = tokio::time::timeout(HANDSHAKE_TIMEOUT, framed.read_frame())
        .await
        .map_err(|_| RqShareError::Timeout)??;
    let peer_conn_resp = OfflineFrame::decode(peer_conn_resp_bytes.as_slice())?;
    let peer_accepted = peer_conn_resp
        .v1
        .and_then(|v| v.connection_response)
        .map(|r| {
            r.response == Some(connection_response_frame::ResponseStatus::Accept as i32)
                || r.status == Some(0)
        })
        .unwrap_or(false);
    if !peer_accepted {
        return Err(RqShareError::Rejected);
    }

    // 4. Encrypted PairedKeyEncryption + PairedKeyResult exchange
    // Send our PairedKeyEncryption immediately (matching Android/NearDrop) so neither side deadlocks.
    let mut signed_data = vec![0u8; 72];
    let mut secret_id_hash = vec![0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut signed_data);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut secret_id_hash);

    let our_pke = make_sharing_frame(SharingV1Frame {
        r#type: Some(sharing_v1::FrameType::PairedKeyEncryption as i32),
        paired_key_encryption: Some(PairedKeyEncryptionFrame {
            signed_data: Some(signed_data),
            secret_id_hash: Some(secret_id_hash),
            optional_signed_data: None,
            qr_code_handshake_data: None,
        }),
        ..Default::default()
    });
    send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), our_pke).await?;
    let _peer_pke = recv_sharing_frame(&mut framed, &mut channel).await?;

    let our_pkr = make_sharing_frame(SharingV1Frame {
        r#type: Some(sharing_v1::FrameType::PairedKeyResult as i32),
        paired_key_result: Some(PairedKeyResultFrame {
            status: Some(paired_key_result_frame::Status::Unable as i32),
            os_type: Some(current_sharing_os_type()),
        }),
        ..Default::default()
    });
    send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), our_pkr).await?;
    let _peer_pkr = recv_sharing_frame(&mut framed, &mut channel).await?;

    // 5. Receive IntroductionFrame
    let intro_v1 = recv_sharing_frame(&mut framed, &mut channel).await?;
    let intro = intro_v1
        .introduction
        .ok_or_else(|| RqShareError::Protocol("Expected IntroductionFrame".into()))?;

    let files: Vec<TransferFileInfo> = intro
        .file_metadata
        .iter()
        .map(|f| TransferFileInfo {
            payload_id: f.payload_id.unwrap_or(0),
            name: sanitize_filename(f.name.as_deref().unwrap_or("unnamed")),
            size: f.size.unwrap_or(0).max(0) as u64,
            mime_type: f
                .mime_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_string()),
            parent_folder: f.parent_folder.clone(),
        })
        .collect();

    let texts: Vec<TransferTextInfo> = intro
        .text_metadata
        .iter()
        .map(|t| TransferTextInfo {
            payload_id: t.payload_id.unwrap_or(0),
            title: t.text_title.clone().unwrap_or_else(|| "Shared text".into()),
            text_type: text_type_label(t.r#type.unwrap_or(1)),
            size: t.size.unwrap_or(0).max(0) as u64,
        })
        .collect();

    let total_bytes: u64 =
        files.iter().map(|f| f.size).sum::<u64>() + texts.iter().map(|t| t.size).sum::<u64>();
    let total_items = files.len() + texts.len();

    let auto_accepted = config.auto_accept_trusted && config.trusted_devices.contains(&peer_name);

    let request = IncomingTransferRequest {
        transfer_id: transfer_id.clone(),
        peer_endpoint_id: peer_endpoint_id.clone(),
        peer_name: peer_name.clone(),
        peer_device_type,
        pin_code: pin_code.clone(),
        files: files.clone(),
        texts: texts.clone(),
        total_bytes,
        auto_accepted,
    };

    let mut progress = TransferProgress {
        transfer_id: transfer_id.clone(),
        direction: TransferDirection::Incoming,
        peer_name: peer_name.clone(),
        state: TransferState::WaitingForConsent,
        pin_code: pin_code.clone(),
        bytes_transferred: 0,
        total_bytes,
        speed_mbps: 0.0,
        current_file: files.first().map(|f| f.name.clone()),
        files_completed: 0,
        total_files: total_items,
        saved_paths: Vec::new(),
        received_texts: Vec::new(),
        error: None,
    };
    progress_sink(progress.clone());

    // 6. Consent decision while actively servicing KeepAlive pings from Android
    let accepted = if auto_accepted {
        let (tx, _rx) = oneshot::channel();
        (consent_broker.on_request)(request, tx);
        true
    } else {
        let (tx, mut rx) = oneshot::channel();
        (consent_broker.on_request)(request, tx);
        let deadline = tokio::time::sleep(Duration::from_secs(120));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                res = &mut rx => break res.unwrap_or(false),
                _ = &mut deadline => break false,
                frame_res = framed.read_frame() => {
                    match frame_res {
                        Ok(encrypted) => {
                            let raw = channel.decrypt(&encrypted)?;
                            let offline = OfflineFrame::decode(raw.as_slice())?;
                            if let Some(v1) = offline.v1.as_ref() {
                                match v1.r#type {
                                    Some(t) if t == v1_frame::FrameType::KeepAlive as i32 => {
                                        let is_ack = v1.keep_alive.as_ref().and_then(|k| k.ack).unwrap_or(false);
                                        if !is_ack {
                                            let seq = v1.keep_alive.as_ref().and_then(|k| k.seq_num);
                                            let ack = make_keep_alive_ack(seq);
                                            send_encrypted_offline(&mut framed, &mut channel, &ack).await?;
                                        }
                                    }
                                    Some(t) if t == v1_frame::FrameType::Disconnection as i32 => {
                                        progress.state = TransferState::Canceled;
                                        progress_sink(progress.clone());
                                        return Err(RqShareError::Canceled);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Err(e) => {
                            progress.state = TransferState::Canceled;
                            progress_sink(progress.clone());
                            return Err(e);
                        }
                    }
                }
            }
        }
    };

    if !accepted || cancel_flag.load(Ordering::Relaxed) {
        let reject = make_sharing_frame(SharingV1Frame {
            r#type: Some(sharing_v1::FrameType::Response as i32),
            connection_response: Some(SharingConnectionResponse {
                status: Some(sharing_resp::Status::Reject as i32),
            }),
            ..Default::default()
        });
        let _ =
            send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), reject).await;
        progress.state = TransferState::Rejected;
        progress_sink(progress.clone());
        return Err(RqShareError::Rejected);
    }

    // Send ACCEPT
    let accept_frame = make_sharing_frame(SharingV1Frame {
        r#type: Some(sharing_v1::FrameType::Response as i32),
        connection_response: Some(SharingConnectionResponse {
            status: Some(sharing_resp::Status::Accept as i32),
        }),
        ..Default::default()
    });
    send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), accept_frame).await?;

    // 7. Receive all File and Text payloads with pipelined disk I/O + temp-file cleanup
    fs::create_dir_all(&config.download_dir).await?;
    progress.state = TransferState::Transferring;
    progress_sink(progress.clone());

    let mut file_map: HashMap<i64, TransferFileInfo> =
        files.into_iter().map(|f| (f.payload_id, f)).collect();
    let mut text_map: HashMap<i64, TransferTextInfo> =
        texts.into_iter().map(|t| (t.payload_id, t)).collect();

    let mut temp_guard = TempFileGuard::new();
    let transfer_start = Instant::now();
    let mut last_emit = Instant::now();
    let mut bytes_received: u64 = 0;

    // Active pipelined writer for the currently streaming file payload
    struct ActiveFileWriter {
        payload_id: i64,
        temp_path: PathBuf,
        final_path: PathBuf,
        tx: Option<mpsc::Sender<Vec<u8>>>,
        handle: tokio::task::JoinHandle<Result<u64>>,
    }

    let mut active_file: Option<ActiveFileWriter> = None;
    let mut text_buffers: HashMap<i64, Vec<u8>> = HashMap::new();

    while !file_map.is_empty() || !text_map.is_empty() {
        if cancel_flag.load(Ordering::Relaxed) {
            let cancel = make_sharing_frame(SharingV1Frame {
                r#type: Some(sharing_v1::FrameType::Cancel as i32),
                ..Default::default()
            });
            let _ =
                send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), cancel)
                    .await;
            drop(active_file);
            progress.state = TransferState::Canceled;
            progress_sink(progress.clone());
            return Err(RqShareError::Canceled);
        }

        let offline = recv_encrypted_offline(&mut framed, &mut channel).await?;
        let Some(v1) = offline.v1 else { continue };
        if v1.r#type != Some(v1_frame::FrameType::PayloadTransfer as i32) {
            continue;
        }
        let Some(pt) = v1.payload_transfer else {
            continue;
        };
        if pt.packet_type == Some(payload_transfer_frame::PacketType::Control as i32) {
            if let Some(ctrl) = pt.control_message {
                if ctrl.event
                    == Some(
                        payload_transfer_frame::control_message::EventType::PayloadCanceled as i32,
                    )
                {
                    drop(active_file);
                    progress.state = TransferState::Canceled;
                    progress_sink(progress.clone());
                    return Err(RqShareError::Canceled);
                }
            }
            continue;
        }

        let Some(header) = pt.payload_header else {
            continue;
        };
        let pid = header.id.unwrap_or(0);
        let Some(chunk) = pt.payload_chunk else {
            continue;
        };
        let flags = chunk.flags.unwrap_or(0);
        let is_last = (flags & payload_transfer_frame::payload_chunk::Flags::LastChunk as i32) != 0;
        let body = chunk.body.unwrap_or_default();
        let body_len = body.len() as u64;

        if file_map.contains_key(&pid) {
            // Ensure pipelined writer exists for this file payload
            let need_new = active_file
                .as_ref()
                .map(|a| a.payload_id != pid)
                .unwrap_or(true);
            if need_new {
                let finfo = &file_map[&pid];
                let final_path = unique_destination_path(&config.download_dir, &finfo.name);
                let temp_path = config.download_dir.join(format!(
                    ".{}.{}.rqpart",
                    finfo.name,
                    &transfer_id[..8]
                ));
                temp_guard.track(temp_path.clone());

                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(PIPELINE_DEPTH);
                let writer_temp_path = temp_path.clone();
                let handle = tokio::spawn(async move {
                    let file = File::create(&writer_temp_path).await?;
                    let mut writer = BufWriter::with_capacity(FILE_CHUNK_SIZE, file);
                    let mut written = 0u64;
                    while let Some(buf) = rx.recv().await {
                        writer.write_all(&buf).await?;
                        written += buf.len() as u64;
                    }
                    writer.flush().await?;
                    Ok::<u64, RqShareError>(written)
                });

                progress.current_file = Some(finfo.name.clone());
                active_file = Some(ActiveFileWriter {
                    payload_id: pid,
                    temp_path,
                    final_path,
                    tx: Some(tx),
                    handle,
                });
            }

            if !body.is_empty() {
                if let Some(af) = active_file.as_mut() {
                    if let Some(tx) = af.tx.as_ref() {
                        tx.send(body).await.map_err(|_| {
                            RqShareError::Protocol("Disk writer pipeline closed".into())
                        })?;
                    }
                }
                bytes_received += body_len;
            }

            if is_last {
                if let Some(mut af) = active_file.take() {
                    drop(af.tx.take());
                    af.handle.await.map_err(|e| {
                        RqShareError::Protocol(format!("Writer task join failed: {e}"))
                    })??;
                    fs::rename(&af.temp_path, &af.final_path).await?;
                    temp_guard.untrack(&af.temp_path);
                    progress.saved_paths.push(af.final_path);
                    progress.files_completed += 1;
                }
                file_map.remove(&pid);
            }
        } else if text_map.contains_key(&pid) {
            let buf = text_buffers.entry(pid).or_default();
            if !body.is_empty() {
                buf.extend_from_slice(&body);
                bytes_received += body_len;
            }
            if is_last {
                let raw_text = text_buffers.remove(&pid).unwrap_or_default();
                let text = String::from_utf8_lossy(&raw_text).into_owned();
                progress.received_texts.push(text);
                progress.files_completed += 1;
                text_map.remove(&pid);
            }
        } else {
            // Possibly a late control/cancel SharingFrame sent as BYTES
            if !body.is_empty() {
                if let Ok(sf) = SharingFrame::decode(body.as_slice()) {
                    if sf.v1.and_then(|v| v.r#type) == Some(sharing_v1::FrameType::Cancel as i32) {
                        drop(active_file);
                        progress.state = TransferState::Canceled;
                        progress_sink(progress.clone());
                        return Err(RqShareError::Canceled);
                    }
                }
            }
        }

        if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
            let secs = transfer_start.elapsed().as_secs_f64().max(0.001);
            progress.bytes_transferred = bytes_received;
            progress.speed_mbps = (bytes_received as f64 / 1_048_576.0) / secs;
            progress_sink(progress.clone());
            last_emit = Instant::now();
        }
    }

    temp_guard.disarm();
    let _ = send_encrypted_offline(&mut framed, &mut channel, &make_disconnection()).await;

    let secs = transfer_start.elapsed().as_secs_f64().max(0.001);
    progress.bytes_transferred = bytes_received;
    progress.speed_mbps = (bytes_received as f64 / 1_048_576.0) / secs;
    progress.state = TransferState::Completed;
    progress_sink(progress.clone());

    info!(
        transfer_id = %transfer_id,
        bytes = bytes_received,
        speed_mbps = format!("{:.2}", progress.speed_mbps),
        "Incoming transfer completed"
    );
    Ok(progress)
}

/// Outgoing payload item (either a file on disk or a UTF-8 text/URL string).
#[derive(Debug, Clone)]
pub enum OutgoingItem {
    File(PathBuf),
    Text { title: String, content: String },
}

/// Send one or more files and/or text snippets to a Quick Share peer (Client role).
pub async fn send_items_to_addr(
    target_addr: SocketAddr,
    peer_name: String,
    local_endpoint_id: String,
    config: RqShareConfig,
    items: Vec<OutgoingItem>,
    cancel_flag: Arc<AtomicBool>,
    progress_sink: ProgressSink,
) -> Result<TransferProgress> {
    if items.is_empty() {
        return Err(RqShareError::InvalidInput(
            "No files or text items provided".into(),
        ));
    }

    let transfer_id = Uuid::new_v4().to_string();

    // Pre-scan files & prepare metadata
    struct PreparedFile {
        payload_id: i64,
        path: PathBuf,
        name: String,
        size: u64,
        mime: String,
    }
    struct PreparedText {
        payload_id: i64,
        title: String,
        content: Vec<u8>,
        text_type: i32,
    }

    let mut prepared_files = Vec::new();
    let mut prepared_texts = Vec::new();
    let mut total_bytes: u64 = 0;

    for item in items {
        match item {
            OutgoingItem::File(path) => {
                let meta = fs::metadata(&path).await?;
                if !meta.is_file() {
                    return Err(RqShareError::InvalidInput(format!(
                        "'{}' is not a regular file",
                        path.display()
                    )));
                }
                let size = meta.len();
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file")
                    .to_string();
                let mime = mime_guess::from_path(&path)
                    .first_or_octet_stream()
                    .to_string();
                total_bytes += size;
                prepared_files.push(PreparedFile {
                    payload_id: next_payload_id(),
                    path,
                    name,
                    size,
                    mime,
                });
            }
            OutgoingItem::Text { title, content } => {
                let text_type = classify_text_type(&content);
                let bytes = content.into_bytes();
                total_bytes += bytes.len() as u64;
                prepared_texts.push(PreparedText {
                    payload_id: next_payload_id(),
                    title,
                    content: bytes,
                    text_type,
                });
            }
        }
    }

    let total_items = prepared_files.len() + prepared_texts.len();
    let mut progress = TransferProgress {
        transfer_id: transfer_id.clone(),
        direction: TransferDirection::Outgoing,
        peer_name: peer_name.clone(),
        state: TransferState::Connecting,
        pin_code: String::new(),
        bytes_transferred: 0,
        total_bytes,
        speed_mbps: 0.0,
        current_file: prepared_files.first().map(|f| f.name.clone()),
        files_completed: 0,
        total_files: total_items,
        saved_paths: Vec::new(),
        received_texts: Vec::new(),
        error: None,
    };
    progress_sink(progress.clone());

    // 1. Connect tuned TCP stream
    let stream = connect_tuned(target_addr, HANDSHAKE_TIMEOUT).await?;
    let mut framed = FramedTcpStream::new(stream);

    // 2. Send plaintext CONNECTION_REQUEST
    let conn_req = make_connection_request(
        &local_endpoint_id,
        &config.device_name,
        config.device_type,
        Visibility::Everyone,
    );
    framed.write_frame(&conn_req.encode_to_vec()).await?;

    // 3. UKEY2 Client Handshake
    let (ukey_client, client_init_raw) = Ukey2ClientHandshake::initiate();
    framed.write_frame(&client_init_raw).await?;

    let server_init_raw = tokio::time::timeout(HANDSHAKE_TIMEOUT, framed.read_frame())
        .await
        .map_err(|_| RqShareError::Timeout)??;
    let (client_finished_raw, session) = ukey_client.process_server_init(&server_init_raw)?;
    framed.write_frame(&client_finished_raw).await?;

    let pin_code = session.pin_code.clone();
    let mut channel = session.channel;
    progress.pin_code = pin_code.clone();
    progress.state = TransferState::WaitingForConsent;
    progress_sink(progress.clone());

    // 4. Exchange plaintext CONNECTION_RESPONSE
    let conn_resp_out = make_connection_response(true);
    framed.write_frame(&conn_resp_out.encode_to_vec()).await?;

    let peer_resp_bytes = tokio::time::timeout(HANDSHAKE_TIMEOUT, framed.read_frame())
        .await
        .map_err(|_| RqShareError::Timeout)??;
    let peer_resp = OfflineFrame::decode(peer_resp_bytes.as_slice())?;
    let peer_ok = peer_resp
        .v1
        .and_then(|v| v.connection_response)
        .map(|r| {
            r.response == Some(connection_response_frame::ResponseStatus::Accept as i32)
                || r.status == Some(0)
        })
        .unwrap_or(false);
    if !peer_ok {
        progress.state = TransferState::Rejected;
        progress_sink(progress.clone());
        return Err(RqShareError::Rejected);
    }

    // 5. Encrypted PairedKeyEncryption + PairedKeyResult exchange
    let mut signed_data = vec![0u8; 72];
    let mut secret_id_hash = vec![0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut signed_data);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut secret_id_hash);

    let our_pke = make_sharing_frame(SharingV1Frame {
        r#type: Some(sharing_v1::FrameType::PairedKeyEncryption as i32),
        paired_key_encryption: Some(PairedKeyEncryptionFrame {
            signed_data: Some(signed_data),
            secret_id_hash: Some(secret_id_hash),
            optional_signed_data: None,
            qr_code_handshake_data: None,
        }),
        ..Default::default()
    });
    send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), our_pke).await?;
    let _peer_pke = recv_sharing_frame(&mut framed, &mut channel).await?;

    let our_pkr = make_sharing_frame(SharingV1Frame {
        r#type: Some(sharing_v1::FrameType::PairedKeyResult as i32),
        paired_key_result: Some(PairedKeyResultFrame {
            status: Some(paired_key_result_frame::Status::Unable as i32),
            os_type: Some(current_sharing_os_type()),
        }),
        ..Default::default()
    });
    send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), our_pkr).await?;
    let _peer_pkr = recv_sharing_frame(&mut framed, &mut channel).await?;

    // 6. Send IntroductionFrame
    let intro = IntroductionFrame {
        file_metadata: prepared_files
            .iter()
            .enumerate()
            .map(|(i, f)| FileMetadata {
                name: Some(f.name.clone()),
                r#type: Some(classify_file_type(&f.mime)),
                payload_id: Some(f.payload_id),
                size: Some(f.size as i64),
                mime_type: Some(f.mime.clone()),
                id: Some(i as i64 + 1),
                parent_folder: None,
            })
            .collect(),
        text_metadata: prepared_texts
            .iter()
            .enumerate()
            .map(|(i, t)| TextMetadata {
                text_title: Some(t.title.clone()),
                r#type: Some(t.text_type),
                payload_id: Some(t.payload_id),
                size: Some(t.content.len() as i64),
                id: Some(i as i64 + 10_000),
            })
            .collect(),
        required_package: None,
        wifi_credentials_metadata: Vec::new(),
        start_transfer: Some(true),
    };
    let intro_bytes = make_sharing_frame(SharingV1Frame {
        r#type: Some(sharing_v1::FrameType::Introduction as i32),
        introduction: Some(intro),
        ..Default::default()
    });
    send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), intro_bytes).await?;

    // 7. Wait for receiver ACCEPT/REJECT
    let resp_v1 = recv_sharing_frame(&mut framed, &mut channel).await?;
    let accepted = resp_v1
        .connection_response
        .and_then(|r| r.status)
        .map(|s| s == sharing_resp::Status::Accept as i32)
        .unwrap_or(false);
    if !accepted {
        progress.state = TransferState::Rejected;
        progress_sink(progress.clone());
        return Err(RqShareError::Rejected);
    }

    // 8. Stream all files & texts at maximum LAN throughput using async read-ahead pipeline
    progress.state = TransferState::Transferring;
    progress_sink(progress.clone());

    let transfer_start = Instant::now();
    let mut last_emit = Instant::now();
    let mut bytes_sent: u64 = 0;

    // Stream text payloads first (typically tiny)
    for txt in prepared_texts {
        if cancel_flag.load(Ordering::Relaxed) {
            progress.state = TransferState::Canceled;
            progress_sink(progress.clone());
            return Err(RqShareError::Canceled);
        }
        progress.current_file = Some(txt.title.clone());
        let len = txt.content.len() as u64;
        send_sharing_bytes_payload(&mut framed, &mut channel, txt.payload_id, txt.content).await?;
        bytes_sent += len;
        progress.files_completed += 1;
        progress.bytes_transferred = bytes_sent;
        progress_sink(progress.clone());
    }

    // Stream file payloads with overlapped disk read-ahead pipeline
    for pf in prepared_files {
        if cancel_flag.load(Ordering::Relaxed) {
            let cancel = make_sharing_frame(SharingV1Frame {
                r#type: Some(sharing_v1::FrameType::Cancel as i32),
                ..Default::default()
            });
            let _ =
                send_sharing_bytes_payload(&mut framed, &mut channel, next_payload_id(), cancel)
                    .await;
            progress.state = TransferState::Canceled;
            progress_sink(progress.clone());
            return Err(RqShareError::Canceled);
        }

        progress.current_file = Some(pf.name.clone());
        progress_sink(progress.clone());

        let header = payload_transfer_frame::PayloadHeader {
            id: Some(pf.payload_id),
            r#type: Some(payload_transfer_frame::payload_header::PayloadType::File as i32),
            total_size: Some(pf.size as i64),
            is_sensitive: Some(false),
            file_name: Some(pf.name.clone()),
            parent_folder: None,
        };

        // Spawn async disk reader producing 512 KiB chunks into bounded channel
        let (tx, mut rx) = mpsc::channel::<Result<(i64, Vec<u8>)>>(PIPELINE_DEPTH);
        let file_path = pf.path.clone();
        let reader_cancel = Arc::clone(&cancel_flag);
        let reader_handle = tokio::spawn(async move {
            let mut file = match File::open(&file_path).await {
                Ok(f) => f,
                Err(e) => {
                    let _ = tx.send(Err(RqShareError::Io(e))).await;
                    return;
                }
            };
            let mut offset: i64 = 0;
            loop {
                if reader_cancel.load(Ordering::Relaxed) {
                    return;
                }
                let mut buf = vec![0u8; FILE_CHUNK_SIZE];
                let mut filled = 0usize;
                while filled < FILE_CHUNK_SIZE {
                    match file.read(&mut buf[filled..]).await {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) => {
                            let _ = tx.send(Err(RqShareError::Io(e))).await;
                            return;
                        }
                    }
                }
                if filled == 0 {
                    break;
                }
                buf.truncate(filled);
                let chunk_offset = offset;
                offset += filled as i64;
                if tx.send(Ok((chunk_offset, buf))).await.is_err() {
                    return;
                }
            }
        });

        while let Some(chunk_res) = rx.recv().await {
            if cancel_flag.load(Ordering::Relaxed) {
                reader_handle.abort();
                let cancel = make_sharing_frame(SharingV1Frame {
                    r#type: Some(sharing_v1::FrameType::Cancel as i32),
                    ..Default::default()
                });
                let _ = send_sharing_bytes_payload(
                    &mut framed,
                    &mut channel,
                    next_payload_id(),
                    cancel,
                )
                .await;
                progress.state = TransferState::Canceled;
                progress_sink(progress.clone());
                return Err(RqShareError::Canceled);
            }
            let (offset, body) = chunk_res?;
            let chunk_len = body.len() as u64;

            let data_frame = make_offline_frame(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(payload_transfer_frame::PacketType::Data as i32),
                    payload_header: Some(header.clone()),
                    payload_chunk: Some(payload_transfer_frame::PayloadChunk {
                        flags: Some(0),
                        offset: Some(offset),
                        body: Some(body),
                    }),
                    control_message: None,
                }),
                ..Default::default()
            });

            let encrypted = channel.encrypt(&data_frame.encode_to_vec())?;
            framed.write_frame_buffered(&encrypted).await?;
            bytes_sent += chunk_len;

            if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
                let secs = transfer_start.elapsed().as_secs_f64().max(0.001);
                progress.bytes_transferred = bytes_sent;
                progress.speed_mbps = (bytes_sent as f64 / 1_048_576.0) / secs;
                progress_sink(progress.clone());
                last_emit = Instant::now();
            }
        }

        let _ = reader_handle.await;

        // Send terminal LAST_CHUNK frame for this file and flush
        let last_frame = make_offline_frame(V1Frame {
            r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(payload_transfer_frame::PacketType::Data as i32),
                payload_header: Some(header),
                payload_chunk: Some(payload_transfer_frame::PayloadChunk {
                    flags: Some(payload_transfer_frame::payload_chunk::Flags::LastChunk as i32),
                    offset: Some(pf.size as i64),
                    body: Some(Vec::new()),
                }),
                control_message: None,
            }),
            ..Default::default()
        });
        send_encrypted_offline(&mut framed, &mut channel, &last_frame).await?;

        progress.files_completed += 1;
        progress.bytes_transferred = bytes_sent;
        let secs = transfer_start.elapsed().as_secs_f64().max(0.001);
        progress.speed_mbps = (bytes_sent as f64 / 1_048_576.0) / secs;
        progress_sink(progress.clone());
    }

    // Graceful disconnection
    let _ = send_encrypted_offline(&mut framed, &mut channel, &make_disconnection()).await;

    let secs = transfer_start.elapsed().as_secs_f64().max(0.001);
    progress.bytes_transferred = bytes_sent;
    progress.speed_mbps = (bytes_sent as f64 / 1_048_576.0) / secs;
    progress.state = TransferState::Completed;
    progress_sink(progress.clone());

    info!(
        transfer_id = %transfer_id,
        bytes = bytes_sent,
        speed_mbps = format!("{:.2}", progress.speed_mbps),
        "Outgoing transfer completed"
    );
    Ok(progress)
}

/// Convenience helper to send items directly to a discovered `PeerDevice`.
pub async fn send_items_to_peer(
    peer: &PeerDevice,
    local_endpoint_id: String,
    config: RqShareConfig,
    items: Vec<OutgoingItem>,
    cancel_flag: Arc<AtomicBool>,
    progress_sink: ProgressSink,
) -> Result<TransferProgress> {
    let ip = peer
        .preferred_addr()
        .ok_or_else(|| RqShareError::InvalidInput("Peer has no reachable IP address".into()))?;
    let addr = SocketAddr::new(ip, peer.port);
    debug!(peer = %peer.name, addr = %addr, "Initiating outgoing transfer to peer");
    send_items_to_addr(
        addr,
        peer.name.clone(),
        local_endpoint_id,
        config,
        items,
        cancel_flag,
        progress_sink,
    )
    .await
}
