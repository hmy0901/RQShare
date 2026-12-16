//! Quick Share mDNS discovery (`_FC9F5ED42C8A._tcp.local.`).
//!
//! Handles encoding and decoding of Nearby Connections service instance names
//! and TXT `"n"` EndpointInfo records, plus async advertising & browsing via `mdns-sd`.

use crate::error::{Result, RqShareError};
use crate::types::{DeviceType, PeerDevice, Visibility};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rand::Rng;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

/// Official Google Quick Share / Nearby Share mDNS service type.
/// `FC9F5ED42C8A` is the first 6 bytes of `SHA-256("NearbySharing")` in uppercase hex.
pub const QUICK_SHARE_SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

/// Nearby Connections PCP value for `P2P_CLUSTER` used by Quick Share.
pub const PCP_P2P_CLUSTER: u8 = 0x23;

/// First 3 bytes of `SHA-256("NearbySharing")` embedded in the mDNS instance name.
pub const SERVICE_ID_HASH: [u8; 3] = [0xFC, 0x9F, 0x5E];

/// Generate a random 4-character alphanumeric Endpoint ID (e.g. `"RQ7K"`).
pub fn generate_endpoint_id() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..4)
        .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
        .collect()
}

/// Decoded mDNS service instance header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstanceHeader {
    pub pcp: u8,
    pub endpoint_id: String,
    pub service_id_hash: [u8; 3],
}

/// Encode the mDNS instance name for a Quick Share endpoint.
///
/// Format (10 bytes -> 14 Base64URL chars, no padding):
/// - byte 0: PCP (`0x23`)
/// - bytes 1..5: 4-byte ASCII Endpoint ID
/// - bytes 5..8: 3-byte Service ID hash (`0xFC, 0x9F, 0x5E`)
/// - bytes 8..10: reserved (`0x00, 0x00`)
pub fn encode_instance_name(endpoint_id: &str) -> Result<String> {
    let ep = endpoint_id.as_bytes();
    if ep.len() != 4 || !ep.iter().all(|b| b.is_ascii_alphanumeric()) {
        return Err(RqShareError::InvalidInput(format!(
            "Endpoint ID must be exactly 4 ASCII alphanumeric characters, got '{endpoint_id}'"
        )));
    }
    let mut raw = [0u8; 10];
    raw[0] = PCP_P2P_CLUSTER;
    raw[1..5].copy_from_slice(ep);
    raw[5..8].copy_from_slice(&SERVICE_ID_HASH);
    raw[8] = 0x00;
    raw[9] = 0x00;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

/// Decode a Quick Share mDNS instance name (either bare label or full `label._FC9F5ED42C8A._tcp.local.`).
pub fn decode_instance_name(instance_or_fullname: &str) -> Result<ServiceInstanceHeader> {
    let label = instance_or_fullname
        .split('.')
        .next()
        .unwrap_or(instance_or_fullname);
    let raw = URL_SAFE_NO_PAD
        .decode(label)
        .map_err(|e| RqShareError::Mdns(format!("Invalid base64url instance name '{label}': {e}")))?;

    if raw.len() < 8 {
        return Err(RqShareError::Mdns(format!(
            "Instance name payload too short: {} bytes",
            raw.len()
        )));
    }

    let pcp = raw[0];
    let endpoint_id = String::from_utf8(raw[1..5].to_vec())
        .map_err(|e| RqShareError::Mdns(format!("Invalid UTF-8 endpoint_id: {e}")))?;
    let service_id_hash = [raw[5], raw[6], raw[7]];

    Ok(ServiceInstanceHeader {
        pcp,
        endpoint_id,
        service_id_hash,
    })
}

/// Decoded Quick Share EndpointInfo carried inside mDNS TXT record `"n"` and `ConnectionRequestFrame.endpoint_info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointInfo {
    pub version: u8,
    pub visibility: Visibility,
    pub device_type: DeviceType,
    pub salt: [u8; 2],
    pub encrypted_metadata_key: [u8; 14],
    pub device_name: Option<String>,
}

impl EndpointInfo {
    /// Construct EndpointInfo for advertising or connection requests.
    pub fn new(device_name: impl Into<String>, device_type: DeviceType, visibility: Visibility) -> Self {
        let mut salt = [0u8; 2];
        rand::thread_rng().fill(&mut salt);
        let name = match visibility {
            Visibility::Everyone => Some(device_name.into()),
            Visibility::Hidden => None,
        };
        Self {
            version: 0,
            visibility,
            device_type,
            salt,
            encrypted_metadata_key: [0u8; 14],
            device_name: name,
        }
    }

    /// Encode to raw Quick Share EndpointInfo bytes.
    ///
    /// Wire layout:
    /// - byte 0: `(version << 5) | (hidden_bit << 4) | (device_type << 1)`
    /// - bytes 1..3: 2-byte salt
    /// - bytes 3..17: 14-byte encrypted metadata key (zeros when visible to everyone)
    /// - if visible and name present:
    ///   - byte 17: UTF-8 name length (u8, truncated to <= 64 bytes for mDNS safety)
    ///   - bytes 18..(18 + len): UTF-8 device name
    pub fn to_bytes(&self) -> Vec<u8> {
        let vis_bit: u8 = match self.visibility {
            Visibility::Everyone => 0,
            Visibility::Hidden => 1,
        };
        let header = ((self.version & 0x07) << 5)
            | ((vis_bit & 0x01) << 4)
            | ((self.device_type.as_u8() & 0x07) << 1);

        let mut buf = Vec::with_capacity(64);
        buf.push(header);
        buf.extend_from_slice(&self.salt);
        buf.extend_from_slice(&self.encrypted_metadata_key);

        if self.visibility == Visibility::Everyone {
            if let Some(ref name) = self.device_name {
                let truncated = truncate_utf8(name, 64);
                buf.push(truncated.len() as u8);
                buf.extend_from_slice(truncated.as_bytes());
            }
        }
        buf
    }

    /// Encode as Base64URL (no padding) string for mDNS TXT `"n"` attribute.
    pub fn to_txt_n_value(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.to_bytes())
    }

    /// Parse from raw EndpointInfo bytes. Tolerates trailing TLV / QR metadata bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 17 {
            return Err(RqShareError::Mdns(format!(
                "EndpointInfo too short: {} bytes (expected >= 17)",
                data.len()
            )));
        }

        let header = data[0];
        let version = (header >> 5) & 0x07;
        let vis_bit = (header >> 4) & 0x01;
        let device_type = DeviceType::from_u8((header >> 1) & 0x07);
        let visibility = if vis_bit == 0 {
            Visibility::Everyone
        } else {
            Visibility::Hidden
        };

        let mut salt = [0u8; 2];
        salt.copy_from_slice(&data[1..3]);
        let mut encrypted_metadata_key = [0u8; 14];
        encrypted_metadata_key.copy_from_slice(&data[3..17]);

        let device_name = if visibility == Visibility::Everyone && data.len() > 17 {
            let name_len = data[17] as usize;
            if data.len() >= 18 + name_len {
                let raw_name = &data[18..18 + name_len];
                Some(String::from_utf8_lossy(raw_name).into_owned())
            } else {
                // Fallback if truncated
                Some(String::from_utf8_lossy(&data[18..]).into_owned())
            }
        } else {
            None
        };

        Ok(Self {
            version,
            visibility,
            device_type,
            salt,
            encrypted_metadata_key,
            device_name,
        })
    }

    /// Decode from mDNS TXT `"n"` Base64URL value.
    pub fn from_txt_n_value(value: &str) -> Result<Self> {
        let bytes = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|e| RqShareError::Mdns(format!("Invalid base64url TXT 'n' record: {e}")))?;
        Self::from_bytes(&bytes)
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Collect non-loopback local IP addresses for mDNS service registration.
pub fn local_lan_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            let ip = iface.ip();
            match ip {
                IpAddr::V4(v4) if !v4.is_link_local() => ips.push(IpAddr::V4(v4)),
                IpAddr::V6(v6) if !v6.is_unicast_link_local() && !v6.is_loopback() => {
                    ips.push(IpAddr::V6(v6))
                }
                _ => {}
            }
        }
    }
    ips
}

/// Discovery event emitted by `DiscoveryService`.
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    PeerDiscovered(PeerDevice),
    PeerLost { endpoint_id: String },
}

/// Manages mDNS advertising and browsing for `_FC9F5ED42C8A._tcp.local.`.
pub struct DiscoveryService {
    daemon: ServiceDaemon,
    endpoint_id: String,
    registered_fullname: Arc<RwLock<Option<String>>>,
    peers: Arc<RwLock<HashMap<String, PeerDevice>>>,
    fullname_to_endpoint: Arc<RwLock<HashMap<String, String>>>,
    events_tx: broadcast::Sender<DiscoveryEvent>,
    browse_task: Arc<RwLock<Option<tokio::task::JoinHandle<()>>>>,
}

impl DiscoveryService {
    pub fn new(endpoint_id: String) -> Result<Self> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| RqShareError::Mdns(format!("Failed to initialize mDNS daemon: {e}")))?;
        let (events_tx, _) = broadcast::channel(128);
        Ok(Self {
            daemon,
            endpoint_id,
            registered_fullname: Arc::new(RwLock::new(None)),
            peers: Arc::new(RwLock::new(HashMap::new())),
            fullname_to_endpoint: Arc::new(RwLock::new(HashMap::new())),
            events_tx,
            browse_task: Arc::new(RwLock::new(None)),
        })
    }

    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DiscoveryEvent> {
        self.events_tx.subscribe()
    }

    /// Snapshot of currently discovered peers.
    pub fn peers(&self) -> Vec<PeerDevice> {
        self.peers
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Register (or update) this device's Quick Share mDNS advertisement.
    pub fn advertise(
        &self,
        device_name: &str,
        device_type: DeviceType,
        visibility: Visibility,
        port: u16,
    ) -> Result<()> {
        // Unregister any previous advertisement first
        self.stop_advertising();

        if visibility == Visibility::Hidden {
            info!("Visibility set to Hidden; mDNS advertisement paused");
            return Ok(());
        }

        let instance_name = encode_instance_name(&self.endpoint_id)?;
        let endpoint_info = EndpointInfo::new(device_name, device_type, visibility);
        let txt_n = endpoint_info.to_txt_n_value();

        let host_label = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .map(|s| s.trim_end_matches(".local").to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("rqshare-{}", self.endpoint_id.to_lowercase()));
        let host_fqdn = format!("{host_label}.local.");

        let mut properties = HashMap::new();
        properties.insert("n".to_string(), txt_n);

        let ips = local_lan_ips();
        let service_info = if ips.is_empty() {
            ServiceInfo::new(
                QUICK_SHARE_SERVICE_TYPE,
                &instance_name,
                &host_fqdn,
                "",
                port,
                Some(properties),
            )
            .map_err(|e| RqShareError::Mdns(format!("Failed to build ServiceInfo: {e}")))?
            .enable_addr_auto()
        } else {
            let ip_refs: Vec<IpAddr> = ips;
            ServiceInfo::new(
                QUICK_SHARE_SERVICE_TYPE,
                &instance_name,
                &host_fqdn,
                ip_refs.as_slice(),
                port,
                Some(properties),
            )
            .map_err(|e| RqShareError::Mdns(format!("Failed to build ServiceInfo: {e}")))?
        };

        let fullname = service_info.get_fullname().to_string();
        self.daemon
            .register(service_info)
            .map_err(|e| RqShareError::Mdns(format!("mDNS register failed: {e}")))?;

        if let Ok(mut reg) = self.registered_fullname.write() {
            *reg = Some(fullname.clone());
        }
        info!(
            endpoint_id = %self.endpoint_id,
            device_name = %device_name,
            port = port,
            fullname = %fullname,
            "Advertising Quick Share service via mDNS"
        );
        Ok(())
    }

    /// Stop advertising this device on mDNS.
    pub fn stop_advertising(&self) {
        let prev = self
            .registered_fullname
            .write()
            .ok()
            .and_then(|mut g| g.take());
        if let Some(fullname) = prev {
            if let Err(e) = self.daemon.unregister(&fullname) {
                warn!("Failed to unregister mDNS service {fullname}: {e}");
            }
        }
    }

    /// Start browsing for other Quick Share devices on the local network.
    pub fn start_browsing(&self) -> Result<()> {
        let receiver = self
            .daemon
            .browse(QUICK_SHARE_SERVICE_TYPE)
            .map_err(|e| RqShareError::Mdns(format!("mDNS browse failed: {e}")))?;

        let my_ep = self.endpoint_id.clone();
        let peers = Arc::clone(&self.peers);
        let fullname_map = Arc::clone(&self.fullname_to_endpoint);
        let events_tx = self.events_tx.clone();

        let handle = tokio::spawn(async move {
            while let Ok(event) = receiver.recv_async().await {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        let fullname = info.get_fullname().to_string();
                        let header = match decode_instance_name(&fullname) {
                            Ok(h) => h,
                            Err(e) => {
                                debug!("Ignoring non-QuickShare mDNS instance {fullname}: {e}");
                                continue;
                            }
                        };

                        if header.endpoint_id == my_ep {
                            continue;
                        }

                        let txt_n = info.get_property_val_str("n");
                        let endpoint_info = match txt_n {
                            Some(val) => match EndpointInfo::from_txt_n_value(val) {
                                Ok(ei) => ei,
                                Err(e) => {
                                    debug!("Failed to parse TXT 'n' for {fullname}: {e}");
                                    continue;
                                }
                            },
                            None => {
                                debug!("Missing TXT 'n' record for {fullname}");
                                continue;
                            }
                        };

                        let addresses: Vec<IpAddr> = info.get_addresses().iter().copied().collect();
                        if addresses.is_empty() {
                            continue;
                        }

                        let display_name = endpoint_info
                            .device_name
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("Quick Share ({})", header.endpoint_id));

                        let peer = PeerDevice {
                            endpoint_id: header.endpoint_id.clone(),
                            name: display_name,
                            device_type: endpoint_info.device_type,
                            visibility: endpoint_info.visibility,
                            addresses,
                            port: info.get_port(),
                            fullname: fullname.clone(),
                            last_seen_ms: now_ms(),
                        };

                        if let Ok(mut map) = fullname_map.write() {
                            map.insert(fullname, header.endpoint_id.clone());
                        }
                        if let Ok(mut pmap) = peers.write() {
                            pmap.insert(header.endpoint_id.clone(), peer.clone());
                        }
                        let _ = events_tx.send(DiscoveryEvent::PeerDiscovered(peer));
                    }
                    ServiceEvent::ServiceRemoved(_ty, fullname) => {
                        let ep_id = fullname_map
                            .write()
                            .ok()
                            .and_then(|mut m| m.remove(&fullname))
                            .or_else(|| decode_instance_name(&fullname).ok().map(|h| h.endpoint_id));

                        if let Some(ep_id) = ep_id {
                            if ep_id != my_ep {
                                if let Ok(mut pmap) = peers.write() {
                                    pmap.remove(&ep_id);
                                }
                                let _ = events_tx.send(DiscoveryEvent::PeerLost {
                                    endpoint_id: ep_id,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        if let Ok(mut slot) = self.browse_task.write() {
            if let Some(prev) = slot.replace(handle) {
                prev.abort();
            }
        }
        Ok(())
    }

    /// Stop advertising, browsing, and shut down the mDNS daemon cleanly.
    pub fn shutdown(&self) {
        self.stop_advertising();
        if let Ok(mut slot) = self.browse_task.write() {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        }
        let _ = self.daemon.stop_browse(QUICK_SHARE_SERVICE_TYPE);
        let _ = self.daemon.shutdown();
    }
}

impl Drop for DiscoveryService {
    fn drop(&mut self) {
        self.shutdown();
    }
}
