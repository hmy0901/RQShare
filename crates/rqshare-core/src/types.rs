use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

/// Quick Share device form factor encoded in mDNS EndpointInfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceType {
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Laptop = 3,
}

impl DeviceType {
    pub fn from_u8(v: u8) -> Self {
        match v & 0x07 {
            1 => Self::Phone,
            2 => Self::Tablet,
            3 => Self::Laptop,
            _ => Self::Unknown,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Device discoverability mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    /// Visible to everyone on the LAN with plaintext device name in mDNS TXT.
    Everyone,
    /// Hidden from casual scanning (visibility bit set, no plaintext name advertised, or mDNS advertising paused).
    Hidden,
}

impl Default for Visibility {
    fn default() -> Self {
        Self::Everyone
    }
}

/// A discovered Quick Share device on the local network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerDevice {
    pub endpoint_id: String,
    pub name: String,
    pub device_type: DeviceType,
    pub visibility: Visibility,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub fullname: String,
    pub last_seen_ms: u64,
}

impl PeerDevice {
    /// Choose the best IP address to connect to (prefer IPv4 LAN addresses over IPv6 link-local).
    pub fn preferred_addr(&self) -> Option<IpAddr> {
        self.addresses
            .iter()
            .copied()
            .find(|a| a.is_ipv4() && !a.is_loopback())
            .or_else(|| self.addresses.iter().copied().find(|a| a.is_ipv4()))
            .or_else(|| self.addresses.first().copied())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferDirection {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Connecting,
    WaitingForConsent,
    Transferring,
    Completed,
    Rejected,
    Canceled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferFileInfo {
    pub payload_id: i64,
    pub name: String,
    pub size: u64,
    pub mime_type: String,
    pub parent_folder: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTextInfo {
    pub payload_id: i64,
    pub title: String,
    pub text_type: String,
    pub size: u64,
}

/// Metadata presented to the user when an incoming transfer arrives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingTransferRequest {
    pub transfer_id: String,
    pub peer_endpoint_id: String,
    pub peer_name: String,
    pub peer_device_type: DeviceType,
    pub pin_code: String,
    pub files: Vec<TransferFileInfo>,
    pub texts: Vec<TransferTextInfo>,
    pub total_bytes: u64,
    pub auto_accepted: bool,
}

/// Live transfer progress snapshot emitted during send/receive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub peer_name: String,
    pub state: TransferState,
    pub pin_code: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub speed_mbps: f64,
    pub current_file: Option<String>,
    pub files_completed: usize,
    pub total_files: usize,
    pub saved_paths: Vec<PathBuf>,
    pub received_texts: Vec<String>,
    pub error: Option<String>,
}

/// Persistent user configuration for RQShare.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RqShareConfig {
    pub device_name: String,
    pub device_type: DeviceType,
    pub visibility: Visibility,
    pub download_dir: PathBuf,
    pub auto_accept_trusted: bool,
    pub auto_start_discovery: bool,
    pub trusted_devices: HashSet<String>,
    /// Optional fixed listening port (0 = OS ephemeral port, recommended).
    pub listen_port: u16,
}

impl Default for RqShareConfig {
    fn default() -> Self {
        let host = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "RQShare Desktop".to_string());
        let download_dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));

        Self {
            device_name: host,
            device_type: DeviceType::Laptop,
            visibility: Visibility::Everyone,
            download_dir,
            auto_accept_trusted: false,
            auto_start_discovery: true,
            trusted_devices: HashSet::new(),
            listen_port: 0,
        }
    }
}

/// Events streamed from `RqShareEngine` to the UI / CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RqShareEvent {
    PeerDiscovered {
        peer: PeerDevice,
    },
    PeerLost {
        endpoint_id: String,
    },
    IncomingRequest {
        request: IncomingTransferRequest,
    },
    TransferProgress {
        progress: TransferProgress,
    },
    VisibilityChanged {
        visibility: Visibility,
    },
    DiscoveryStateChanged {
        running: bool,
        listen_port: u16,
        endpoint_id: String,
    },
    Error {
        message: String,
    },
}
