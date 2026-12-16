//! Quick Share mDNS discovery (`_FC9F5ED42C8A._tcp.local.`).
//!
//! Handles encoding and decoding of Nearby Connections service instance names
//! and TXT `"n"` EndpointInfo records, smart LAN interface selection (filtering
//! virtual/VPN/WSL2/Hyper-V/Tailscale/loopback adapters without dropping valid LAN NICs),
//! and non-blocking async mDNS control via `tokio::sync::mpsc`.

use crate::error::{Result, RqShareError};
use crate::types::{DeviceType, PeerDevice, Visibility};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mdns_sd::{DaemonEvent, IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, error, info, warn};

/// Official Google Quick Share / Nearby Share mDNS service type.
/// `FC9F5ED42C8A` is the first 6 bytes of `SHA-256("NearbySharing")` in uppercase hex.
pub const QUICK_SHARE_SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

/// Nearby Connections PCP value for `P2P_CLUSTER` used by Quick Share.
pub const PCP_P2P_CLUSTER: u8 = 0x23;

/// First 3 bytes of `SHA-256("NearbySharing")` embedded in the mDNS instance name.
pub const SERVICE_ID_HASH: [u8; 3] = [0xFC, 0x9F, 0x5E];

/// Upper bound for waiting on `mdns-sd` asynchronous unregister confirmation during toggles.
pub const UNREGISTER_TIMEOUT: Duration = Duration::from_millis(1500);

/// Shorter upper bound used during shutdown so quitting never stalls.
const SHUTDOWN_UNREGISTER_TIMEOUT: Duration = Duration::from_millis(500);

/// Upper bound for `mdns-sd` daemon shutdown confirmation.
const DAEMON_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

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
/// Format (10 bytes -> 14 Base64URL chars, no padding), verified against NearDrop and rquickshare:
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
        .unwrap_or(instance_or_fullname)
        .trim()
        .trim_end_matches('=');
    let raw = URL_SAFE_NO_PAD.decode(label).map_err(|e| {
        RqShareError::Mdns(format!("Invalid base64url instance name '{label}': {e}"))
    })?;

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
    ///
    /// Matches Google Nearby / NearDrop / rquickshare by filling all 16 bytes
    /// (`salt` + `encrypted_metadata_key`) with random bytes rather than all-zero keys.
    pub fn new(
        device_name: impl Into<String>,
        device_type: DeviceType,
        visibility: Visibility,
    ) -> Self {
        let mut rng = rand::thread_rng();
        let mut salt = [0u8; 2];
        let mut encrypted_metadata_key = [0u8; 14];
        rng.fill(&mut salt);
        rng.fill(&mut encrypted_metadata_key);
        let name = match visibility {
            Visibility::Everyone => Some(device_name.into()),
            Visibility::Hidden => None,
        };
        Self {
            version: 0,
            visibility,
            device_type,
            salt,
            encrypted_metadata_key,
            device_name: name,
        }
    }

    /// Encode to raw Quick Share EndpointInfo bytes.
    ///
    /// Wire layout (verified against Google Nearby `sharing/advertisement.cc`, NearDrop, rquickshare):
    /// - byte 0: `(version << 5) | (hidden_bit << 4) | (device_type << 1)`
    /// - bytes 1..3: 2-byte salt
    /// - bytes 3..17: 14-byte encrypted metadata key (random bytes for Everyone advertisements)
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

    /// Parse from raw EndpointInfo bytes. Tolerates trailing TLV / QR / vendor / capabilities bytes.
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
            if name_len == 0 {
                None
            } else if data.len() >= 18 + name_len {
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

    /// Decode from mDNS TXT `"n"` Base64URL value (tolerates optional `=` padding).
    pub fn from_txt_n_value(value: &str) -> Result<Self> {
        let trimmed = value.trim().trim_end_matches('=');
        let bytes = URL_SAFE_NO_PAD
            .decode(trimmed)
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

/// Build a clean RFC 1123 unique `.local.` hostname for this RQShare endpoint.
///
/// Using an endpoint-scoped hostname avoids mDNS A-record probe conflicts with Windows 11's
/// built-in `Dnscache` responder (which owns `<COMPUTERNAME>.local.` and advertises all virtual
/// WSL/Hyper-V/Tailscale IPs under it), macOS Bonjour, and Linux Avahi.
pub fn build_mdns_hostname(endpoint_id: &str) -> String {
    let clean: String = endpoint_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let suffix = if clean.is_empty() {
        "node".to_string()
    } else {
        clean
    };
    format!("rqshare-{suffix}.local.")
}

/// Raw network interface candidate gathered from the OS (or test fixtures).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInterfaceCandidate {
    pub name: String,
    pub ip: IpAddr,
    pub is_loopback: bool,
}

/// Classification tier used when selecting mDNS interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InterfaceTier {
    PhysicalLanV4 = 0,
    FallbackLanV4 = 1,
    Excluded = 2,
}

/// Diagnostic decision for an individual OS network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceDecision {
    pub name: String,
    pub ip: IpAddr,
    pub selected: bool,
    pub tier: InterfaceTier,
    pub reason: String,
}

/// Outcome of interface filtering for mDNS binding and advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceSelection {
    pub selected_ips: Vec<IpAddr>,
    pub used_fallback: bool,
    pub decisions: Vec<InterfaceDecision>,
}

fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_private_lan_v4(v4: Ipv4Addr) -> bool {
    v4.is_private()
}

fn name_has_token_or_numbered_prefix(lower: &str, prefix: &str) -> bool {
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        if token == prefix {
            return true;
        }
        if let Some(rest) = token.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

/// Detect known virtual, hypervisor, VPN, overlay, or non-LAN adapters by name.
fn virtual_interface_reason(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();

    // Windows Microsoft Wi-Fi Direct Virtual Adapter is named "Local Area Connection* <N>"
    if lower.contains("local area connection*") {
        return Some("Windows Wi-Fi Direct virtual adapter");
    }

    const SUBSTRING_RULES: &[(&str, &str)] = &[
        ("vethernet", "Hyper-V / WSL virtual switch"),
        ("hyper-v", "Hyper-V virtual adapter"),
        ("default switch", "Hyper-V Default Switch"),
        ("wsl", "WSL2 virtual adapter"),
        ("tailscale", "Tailscale VPN interface"),
        ("wireguard", "WireGuard VPN interface"),
        ("wintun", "Wintun VPN tunnel interface"),
        ("zerotier", "ZeroTier virtual network"),
        ("openvpn", "OpenVPN tunnel interface"),
        ("nordlynx", "NordVPN tunnel interface"),
        ("proton", "ProtonVPN tunnel interface"),
        ("mullvad", "Mullvad VPN tunnel interface"),
        ("cloudflare", "Cloudflare WARP interface"),
        ("warp", "WARP VPN interface"),
        ("hamachi", "Hamachi virtual network"),
        ("radmin", "Radmin VPN interface"),
        ("anyconnect", "Cisco AnyConnect VPN"),
        ("globalprotect", "GlobalProtect VPN"),
        ("forti", "FortiClient VPN"),
        ("pritunl", "Pritunl VPN"),
        ("vmware", "VMware virtual adapter"),
        ("vmnet", "VMware VMnet adapter"),
        ("virtualbox", "VirtualBox virtual adapter"),
        ("vbox", "VirtualBox virtual adapter"),
        ("docker", "Docker bridge/virtual adapter"),
        ("podman", "Podman virtual adapter"),
        ("virbr", "libvirt virtual bridge"),
        ("veth", "container veth pair"),
        ("bluetooth", "Bluetooth PAN adapter"),
        ("npcap", "Npcap virtual adapter"),
        ("loopback", "loopback adapter"),
        ("teredo", "Teredo tunneling interface"),
        ("isatap", "ISATAP tunneling interface"),
        ("6to4", "6to4 tunneling interface"),
        ("br-", "container bridge interface"),
        ("cni", "container CNI interface"),
        ("flannel", "Kubernetes flannel interface"),
        ("calico", "Kubernetes calico interface"),
        ("kube", "Kubernetes virtual interface"),
    ];

    for &(needle, reason) in SUBSTRING_RULES {
        if lower.contains(needle) {
            return Some(reason);
        }
    }

    const TOKEN_RULES: &[(&str, &str)] = &[
        ("vpn", "VPN interface"),
        ("wg", "WireGuard interface"),
        ("tun", "TUN virtual interface"),
        ("tap", "TAP virtual interface"),
        ("utun", "macOS/BSD utun tunnel"),
        ("ppp", "PPP tunnel interface"),
        ("bnep", "Bluetooth BNEP interface"),
        ("lxc", "LXC virtual interface"),
        ("lxd", "LXD virtual interface"),
        ("hns", "Windows HNS container switch"),
    ];

    for &(token, reason) in TOKEN_RULES {
        if name_has_token_or_numbered_prefix(&lower, token) {
            return Some(reason);
        }
    }

    // ZeroTier on Linux/macOS often uses `zt<hex>` (e.g. `zt0`, `ztabcd1234`)
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if let Some(rest) = token.strip_prefix("zt") {
            if rest.len() >= 4 && rest.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some("ZeroTier virtual interface");
            }
        }
    }

    None
}

fn is_preferred_physical_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("wlan")
        || lower.contains("wireless")
        || lower.contains("ethernet")
        || name.contains("乙太網路")
        || name.contains("無線")
        || lower.starts_with("en")
        || lower.starts_with("eth")
        || lower.starts_with("wl")
}

/// Select the best LAN IPv4 interfaces for mDNS advertising & browsing.
///
/// Prioritizes physical Wi-Fi / Ethernet IPv4 interfaces while excluding WSL2, Hyper-V,
/// Tailscale, VPN, loopback, link-local, and IPv6 interfaces (our Quick Share TCP listener
/// binds IPv4 `0.0.0.0`). If no Tier-0 physical interface matches, gracefully falls back to
/// non-loopback/non-link-local IPv4 interfaces so valid LAN networks are never accidentally
/// dropped completely.
pub fn select_mdns_interfaces(candidates: &[NetworkInterfaceCandidate]) -> InterfaceSelection {
    let mut tier0: Vec<(u8, String, Ipv4Addr)> = Vec::new();
    let mut tier1: Vec<(String, Ipv4Addr, String)> = Vec::new();
    let mut decisions: Vec<InterfaceDecision> = Vec::with_capacity(candidates.len());

    for c in candidates {
        if c.is_loopback || c.ip.is_loopback() {
            decisions.push(InterfaceDecision {
                name: c.name.clone(),
                ip: c.ip,
                selected: false,
                tier: InterfaceTier::Excluded,
                reason: "loopback interface".to_string(),
            });
            continue;
        }

        let v4 = match c.ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => {
                decisions.push(InterfaceDecision {
                    name: c.name.clone(),
                    ip: c.ip,
                    selected: false,
                    tier: InterfaceTier::Excluded,
                    reason: "IPv6 excluded (TCP listener is IPv4-only; avoids unreachable AAAA)"
                        .to_string(),
                });
                continue;
            }
        };

        if v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
            decisions.push(InterfaceDecision {
                name: c.name.clone(),
                ip: IpAddr::V4(v4),
                selected: false,
                tier: InterfaceTier::Excluded,
                reason: "non-routable / APIPA link-local IPv4".to_string(),
            });
            continue;
        }

        if let Some(reason) = virtual_interface_reason(&c.name) {
            tier1.push((c.name.clone(), v4, reason.to_string()));
            decisions.push(InterfaceDecision {
                name: c.name.clone(),
                ip: IpAddr::V4(v4),
                selected: false,
                tier: InterfaceTier::FallbackLanV4,
                reason: format!("deprioritized virtual/VPN adapter ({reason})"),
            });
            continue;
        }

        if is_cgnat_v4(v4) {
            let reason = "CGNAT 100.64.0.0/10 (likely Tailscale/VPN overlay)".to_string();
            tier1.push((c.name.clone(), v4, reason.clone()));
            decisions.push(InterfaceDecision {
                name: c.name.clone(),
                ip: IpAddr::V4(v4),
                selected: false,
                tier: InterfaceTier::FallbackLanV4,
                reason,
            });
            continue;
        }

        let rank = match (is_preferred_physical_name(&c.name), is_private_lan_v4(v4)) {
            (true, true) => 0,
            (false, true) => 1,
            (true, false) => 2,
            (false, false) => 3,
        };
        tier0.push((rank, c.name.clone(), v4));
        decisions.push(InterfaceDecision {
            name: c.name.clone(),
            ip: IpAddr::V4(v4),
            selected: true,
            tier: InterfaceTier::PhysicalLanV4,
            reason: if is_preferred_physical_name(&c.name) {
                "selected physical Wi-Fi/Ethernet IPv4 LAN interface".to_string()
            } else {
                "selected non-virtual IPv4 LAN interface".to_string()
            },
        });
    }

    let mut selected_ips = Vec::new();
    let mut seen = HashSet::new();
    let used_fallback;

    if !tier0.is_empty() {
        used_fallback = false;
        tier0.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.1.cmp(&b.1))
        });
        for (_, _, v4) in tier0 {
            let ip = IpAddr::V4(v4);
            if seen.insert(ip) {
                selected_ips.push(ip);
            }
        }
    } else if !tier1.is_empty() {
        used_fallback = true;
        tier1.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        for (_, v4, _) in &tier1 {
            let ip = IpAddr::V4(*v4);
            if seen.insert(ip) {
                selected_ips.push(ip);
            }
        }
        for d in &mut decisions {
            if d.tier == InterfaceTier::FallbackLanV4 && seen.contains(&d.ip) {
                d.selected = true;
                d.reason = format!(
                    "fallback-selected (no physical LAN IPv4 found): {}",
                    d.reason
                );
            }
        }
    } else {
        used_fallback = false;
    }

    InterfaceSelection {
        selected_ips,
        used_fallback,
        decisions,
    }
}

/// Inspect OS network interfaces and choose the optimal IPv4 LAN interfaces for mDNS.
pub fn inspect_local_mdns_interfaces() -> InterfaceSelection {
    let candidates: Vec<NetworkInterfaceCandidate> = match if_addrs::get_if_addrs() {
        Ok(ifaces) => ifaces
            .into_iter()
            .map(|iface| NetworkInterfaceCandidate {
                is_loopback: iface.is_loopback(),
                ip: iface.ip(),
                name: iface.name,
            })
            .collect(),
        Err(e) => {
            warn!("Failed to enumerate OS network interfaces via if_addrs: {e}");
            Vec::new()
        }
    };
    select_mdns_interfaces(&candidates)
}

/// Collect preferred non-loopback local IPv4 LAN addresses for mDNS service registration.
pub fn local_lan_ips() -> Vec<IpAddr> {
    inspect_local_mdns_interfaces().selected_ips
}

/// Sort peer addresses deterministically so LAN IPv4 is always preferred first.
pub fn sort_peer_addresses(addrs: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut list: Vec<IpAddr> = addrs.into_iter().collect();
    list.sort_by_key(|ip| match ip {
        IpAddr::V4(v4) if v4.is_private() && !v4.is_loopback() => (0u8, ip.to_string()),
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() && !is_cgnat_v4(*v4) => {
            (1u8, ip.to_string())
        }
        IpAddr::V4(v4) if !v4.is_loopback() => (2u8, ip.to_string()),
        IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unicast_link_local() => (3u8, ip.to_string()),
        IpAddr::V6(v6) if !v6.is_loopback() => (4u8, ip.to_string()),
        _ => (5u8, ip.to_string()),
    });
    list.dedup();
    list
}

/// Desired advertisement parameters sent to the background mDNS control loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertisementSpec {
    pub device_name: String,
    pub device_type: DeviceType,
    pub visibility: Visibility,
    pub port: u16,
}

/// Observed state of the local mDNS advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvertisementState {
    Stopped,
    Advertising {
        fullname: String,
        host_fqdn: String,
        port: u16,
        ips: Vec<IpAddr>,
        device_name: String,
    },
    Failed {
        error: String,
    },
}

/// Discovery event emitted by `DiscoveryService`.
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    PeerDiscovered(PeerDevice),
    PeerLost { endpoint_id: String },
    Error { message: String },
}

#[derive(Debug, Clone)]
struct RegisteredServiceMeta {
    fullname: String,
    host_fqdn: String,
    port: u16,
    ips: Vec<IpAddr>,
    device_name: String,
    txt_n: String,
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction over mDNS registration/unregistration so the async control loop can be
/// exhaustively regression-tested (rapid toggles, timeouts, failures, shutdown ordering).
trait AdvertisementBackend: Send + Sync + 'static {
    fn sync_interfaces(&self) -> InterfaceSelection;

    fn register<'a>(
        &'a self,
        endpoint_id: &'a str,
        spec: &'a AdvertisementSpec,
        selection: &'a InterfaceSelection,
    ) -> BoxFuture<'a, Result<RegisteredServiceMeta>>;

    fn unregister<'a>(&'a self, fullname: &'a str, timeout: Duration) -> BoxFuture<'a, Result<()>>;

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()>;
}

struct MdnsSdBackend {
    daemon: ServiceDaemon,
    applied_ips: Mutex<Option<Vec<IpAddr>>>,
}

impl MdnsSdBackend {
    fn new(daemon: ServiceDaemon) -> Self {
        Self {
            daemon,
            applied_ips: Mutex::new(None),
        }
    }

    fn apply_interface_selection(&self, selection: &InterfaceSelection) {
        let mut guard = match self.applied_ips.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.as_ref() == Some(&selection.selected_ips) {
            return;
        }

        info!(
            selected_ips = ?selection.selected_ips,
            used_fallback = selection.used_fallback,
            total_interfaces = selection.decisions.len(),
            "Configuring mDNS network interfaces"
        );
        for d in &selection.decisions {
            info!(
                iface = %d.name,
                ip = %d.ip,
                selected = d.selected,
                reason = %d.reason,
                "mDNS interface candidate"
            );
        }

        if selection.selected_ips.is_empty() {
            warn!(
                "No usable IPv4 LAN interface found; disabling IPv6 only and falling back to mdns-sd default IPv4"
            );
            if let Err(e) = self.daemon.disable_interface(IfKind::IPv6) {
                warn!("Failed to disable IPv6 on mDNS daemon: {e}");
            }
        } else {
            if let Err(e) = self.daemon.disable_interface(IfKind::All) {
                warn!("Failed to reset mDNS daemon interfaces: {e}");
            }
            for &ip in &selection.selected_ips {
                if let Err(e) = self.daemon.enable_interface(IfKind::Addr(ip)) {
                    warn!(ip = %ip, error = %e, "Failed to enable mDNS interface");
                }
            }
        }

        *guard = Some(selection.selected_ips.clone());
    }
}

impl AdvertisementBackend for MdnsSdBackend {
    fn sync_interfaces(&self) -> InterfaceSelection {
        let selection = inspect_local_mdns_interfaces();
        self.apply_interface_selection(&selection);
        selection
    }

    fn register<'a>(
        &'a self,
        endpoint_id: &'a str,
        spec: &'a AdvertisementSpec,
        selection: &'a InterfaceSelection,
    ) -> BoxFuture<'a, Result<RegisteredServiceMeta>> {
        Box::pin(async move {
            let instance_name = encode_instance_name(endpoint_id)?;
            let endpoint_info =
                EndpointInfo::new(&spec.device_name, spec.device_type, spec.visibility);
            let txt_n = endpoint_info.to_txt_n_value();
            let host_fqdn = build_mdns_hostname(endpoint_id);

            let mut properties = HashMap::new();
            properties.insert("n".to_string(), txt_n.clone());

            let ips = selection.selected_ips.clone();
            let service_info = if ips.is_empty() {
                ServiceInfo::new(
                    QUICK_SHARE_SERVICE_TYPE,
                    &instance_name,
                    &host_fqdn,
                    "",
                    spec.port,
                    Some(properties),
                )
                .map_err(|e| RqShareError::Mdns(format!("Failed to build ServiceInfo: {e}")))?
                .enable_addr_auto()
            } else {
                ServiceInfo::new(
                    QUICK_SHARE_SERVICE_TYPE,
                    &instance_name,
                    &host_fqdn,
                    ips.as_slice(),
                    spec.port,
                    Some(properties),
                )
                .map_err(|e| RqShareError::Mdns(format!("Failed to build ServiceInfo: {e}")))?
            };

            let fullname = service_info.get_fullname().to_string();
            let daemon = self.daemon.clone();
            tokio::task::spawn_blocking(move || daemon.register(service_info))
                .await
                .map_err(|e| RqShareError::Mdns(format!("mDNS register task join error: {e}")))?
                .map_err(|e| RqShareError::Mdns(format!("mDNS register failed: {e}")))?;

            Ok(RegisteredServiceMeta {
                fullname,
                host_fqdn,
                port: spec.port,
                ips,
                device_name: spec.device_name.clone(),
                txt_n,
            })
        })
    }

    fn unregister<'a>(&'a self, fullname: &'a str, timeout: Duration) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let fullname_owned = fullname.to_string();
            let daemon = self.daemon.clone();
            let rx = tokio::task::spawn_blocking(move || daemon.unregister(&fullname_owned))
                .await
                .map_err(|e| RqShareError::Mdns(format!("mDNS unregister task join error: {e}")))?
                .map_err(|e| RqShareError::Mdns(format!("mDNS unregister failed: {e}")))?;

            match tokio::time::timeout(timeout, rx.recv_async()).await {
                Ok(Ok(status)) => {
                    info!(fullname = %fullname, ?status, "mDNS service unregistered");
                    Ok(())
                }
                Ok(Err(e)) => {
                    warn!(fullname = %fullname, error = %e, "mDNS unregister status channel closed");
                    Ok(())
                }
                Err(_) => {
                    warn!(
                        fullname = %fullname,
                        timeout_ms = timeout.as_millis(),
                        "Timed out waiting for mDNS unregister confirmation; continuing cleanly"
                    );
                    Ok(())
                }
            }
        })
    }

    fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let daemon = self.daemon.clone();
            let res = tokio::task::spawn_blocking(move || {
                let _ = daemon.stop_browse(QUICK_SHARE_SERVICE_TYPE);
                daemon.shutdown()
            })
            .await;

            if let Ok(Ok(rx)) = res {
                let _ = tokio::time::timeout(DAEMON_SHUTDOWN_TIMEOUT, rx.recv_async()).await;
            }
        })
    }
}

enum ControlCommand {
    ApplyAdvertisement { seq: u64, spec: AdvertisementSpec },
    RefreshInterfaces,
    Shutdown { ack: Option<oneshot::Sender<()>> },
}

/// Manages mDNS advertising and browsing for `_FC9F5ED42C8A._tcp.local.`
/// using an asynchronous `tokio::sync::mpsc` background control loop.
pub struct DiscoveryService {
    daemon: Option<ServiceDaemon>,
    endpoint_id: String,
    ctrl_tx: mpsc::UnboundedSender<ControlCommand>,
    latest_seq: Arc<AtomicU64>,
    desired_spec: Arc<RwLock<Option<AdvertisementSpec>>>,
    adv_state: Arc<RwLock<AdvertisementState>>,
    last_interface_selection: Arc<RwLock<Option<InterfaceSelection>>>,
    peers: Arc<RwLock<HashMap<String, PeerDevice>>>,
    fullname_to_endpoint: Arc<RwLock<HashMap<String, String>>>,
    events_tx: broadcast::Sender<DiscoveryEvent>,
    browse_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    monitor_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    control_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl DiscoveryService {
    pub fn new(endpoint_id: String) -> Result<Self> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| RqShareError::Mdns(format!("Failed to initialize mDNS daemon: {e}")))?;

        let backend = Arc::new(MdnsSdBackend::new(daemon.clone()));
        let initial_selection = backend.sync_interfaces();
        let service = Self::build_with_backend(
            Some(daemon.clone()),
            endpoint_id,
            backend,
            Some(initial_selection),
        );

        // Monitor daemon-level events (Announce, Error, IpAdd, IpDel, NameChange) for diagnostics
        match daemon.monitor() {
            Ok(mon_rx) => {
                let ctrl_tx = service.ctrl_tx.clone();
                let events_tx = service.events_tx.clone();
                let mon_handle = tokio::spawn(async move {
                    while let Ok(ev) = mon_rx.recv_async().await {
                        match ev {
                            DaemonEvent::Announce(fullname, info) => {
                                info!(
                                    fullname = %fullname,
                                    announced_on = %info,
                                    "mDNS daemon announced Quick Share service"
                                );
                            }
                            DaemonEvent::Error(err) => {
                                error!(
                                    error = %err,
                                    "mDNS daemon error (check Windows Firewall / UDP 5353 / Private network profile)"
                                );
                                let _ = events_tx.send(DiscoveryEvent::Error {
                                    message: format!("mDNS 錯誤: {err}"),
                                });
                            }
                            DaemonEvent::IpAdd(ip) => {
                                info!(ip = %ip, "mDNS daemon detected added local IP; refreshing interfaces");
                                let _ = ctrl_tx.send(ControlCommand::RefreshInterfaces);
                            }
                            DaemonEvent::IpDel(ip) => {
                                info!(ip = %ip, "mDNS daemon detected removed local IP; refreshing interfaces");
                                let _ = ctrl_tx.send(ControlCommand::RefreshInterfaces);
                            }
                            DaemonEvent::NameChange(change) => {
                                warn!(?change, "mDNS daemon resolved a DNS name conflict");
                            }
                            other => {
                                debug!(?other, "mDNS daemon event");
                            }
                        }
                    }
                });
                if let Ok(mut slot) = service.monitor_task.lock() {
                    *slot = Some(mon_handle);
                }
            }
            Err(e) => {
                warn!("Failed to subscribe to mDNS daemon monitor: {e}");
            }
        }

        Ok(service)
    }

    #[cfg(test)]
    fn with_backend<B: AdvertisementBackend>(endpoint_id: String, backend: Arc<B>) -> Self {
        Self::build_with_backend(None, endpoint_id, backend, None)
    }

    fn build_with_backend<B: AdvertisementBackend>(
        daemon: Option<ServiceDaemon>,
        endpoint_id: String,
        backend: Arc<B>,
        initial_selection: Option<InterfaceSelection>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(128);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let latest_seq = Arc::new(AtomicU64::new(0));
        let desired_spec = Arc::new(RwLock::new(None));
        let adv_state = Arc::new(RwLock::new(AdvertisementState::Stopped));
        let last_interface_selection = Arc::new(RwLock::new(initial_selection));

        let control_handle = tokio::spawn(run_control_loop(
            endpoint_id.clone(),
            backend,
            ctrl_rx,
            Arc::clone(&latest_seq),
            Arc::clone(&desired_spec),
            Arc::clone(&adv_state),
            Arc::clone(&last_interface_selection),
            events_tx.clone(),
        ));

        Self {
            daemon,
            endpoint_id,
            ctrl_tx,
            latest_seq,
            desired_spec,
            adv_state,
            last_interface_selection,
            peers: Arc::new(RwLock::new(HashMap::new())),
            fullname_to_endpoint: Arc::new(RwLock::new(HashMap::new())),
            events_tx,
            browse_task: Mutex::new(None),
            monitor_task: Mutex::new(None),
            control_task: Mutex::new(Some(control_handle)),
        }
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

    /// Current observed advertisement state from the background mDNS control loop.
    pub fn advertisement_state(&self) -> AdvertisementState {
        self.adv_state
            .read()
            .map(|s| s.clone())
            .unwrap_or(AdvertisementState::Stopped)
    }

    /// Latest interface selection snapshot for diagnostics.
    pub fn interface_selection(&self) -> Option<InterfaceSelection> {
        self.last_interface_selection
            .read()
            .ok()
            .and_then(|s| s.clone())
    }

    /// Non-blocking request to register, update, or pause this device's Quick Share mDNS advertisement.
    ///
    /// Returns immediately; the background `tokio::sync::mpsc` control task performs actual
    /// mDNS unregister/register sequencing, coalescing rapid toggles in order.
    pub fn advertise(
        &self,
        device_name: &str,
        device_type: DeviceType,
        visibility: Visibility,
        port: u16,
    ) -> Result<()> {
        let spec = AdvertisementSpec {
            device_name: device_name.to_string(),
            device_type,
            visibility,
            port,
        };
        let seq = self.latest_seq.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut desired) = self.desired_spec.write() {
            *desired = Some(spec.clone());
        }
        self.ctrl_tx
            .send(ControlCommand::ApplyAdvertisement { seq, spec })
            .map_err(|_| {
                RqShareError::Mdns("mDNS discovery control task is no longer running".into())
            })?;
        Ok(())
    }

    /// Non-blocking request to stop advertising this device on mDNS.
    pub fn stop_advertising(&self) {
        let port = self
            .desired_spec
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.port))
            .unwrap_or(0);
        let device_name = self
            .desired_spec
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.device_name.clone()))
            .unwrap_or_default();
        let device_type = self
            .desired_spec
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.device_type))
            .unwrap_or(DeviceType::Laptop);

        let _ = self.advertise(&device_name, device_type, Visibility::Hidden, port);
    }

    /// Start browsing for other Quick Share devices on the local network.
    pub fn start_browsing(&self) -> Result<()> {
        let daemon = self
            .daemon
            .as_ref()
            .ok_or_else(|| RqShareError::Mdns("mDNS daemon not available".into()))?;

        let receiver = daemon
            .browse(QUICK_SHARE_SERVICE_TYPE)
            .map_err(|e| RqShareError::Mdns(format!("mDNS browse failed: {e}")))?;

        let my_ep = self.endpoint_id.clone();
        let peers = Arc::clone(&self.peers);
        let fullname_map = Arc::clone(&self.fullname_to_endpoint);
        let events_tx = self.events_tx.clone();

        info!(
            service_type = QUICK_SHARE_SERVICE_TYPE,
            endpoint_id = %my_ep,
            "Starting mDNS browsing for Quick Share peers"
        );

        let handle = tokio::spawn(async move {
            while let Ok(event) = receiver.recv_async().await {
                match event {
                    ServiceEvent::SearchStarted(ty) => {
                        info!(service_type = %ty, "mDNS search started");
                    }
                    ServiceEvent::ServiceFound(ty, fullname) => {
                        info!(
                            service_type = %ty,
                            fullname = %fullname,
                            "mDNS PTR found Quick Share service (resolving SRV/TXT/A)"
                        );
                    }
                    ServiceEvent::ServiceResolved(info) => {
                        let fullname = info.get_fullname().to_string();
                        let host = info.get_hostname().to_string();
                        let port = info.get_port();
                        let raw_addrs: Vec<IpAddr> = info.get_addresses().iter().copied().collect();
                        let txt_n = info.get_property_val_str("n");

                        debug!(
                            fullname = %fullname,
                            host = %host,
                            port = port,
                            raw_addrs = ?raw_addrs,
                            txt_properties = ?info.get_properties(),
                            "mDNS service resolved"
                        );

                        let header = match decode_instance_name(&fullname) {
                            Ok(h) => h,
                            Err(e) => {
                                warn!(
                                    fullname = %fullname,
                                    error = %e,
                                    "Ignoring non-QuickShare mDNS instance"
                                );
                                continue;
                            }
                        };

                        if header.pcp != PCP_P2P_CLUSTER
                            || header.service_id_hash != SERVICE_ID_HASH
                        {
                            warn!(
                                fullname = %fullname,
                                pcp = format!("0x{:02X}", header.pcp),
                                service_id_hash = ?header.service_id_hash,
                                "Ignoring mDNS instance with unexpected Quick Share header"
                            );
                            continue;
                        }

                        if header.endpoint_id == my_ep {
                            debug!(
                                endpoint_id = %my_ep,
                                fullname = %fullname,
                                "Ignoring self mDNS advertisement"
                            );
                            continue;
                        }

                        let endpoint_info = match txt_n {
                            Some(val) => match EndpointInfo::from_txt_n_value(val) {
                                Ok(ei) => ei,
                                Err(e) => {
                                    warn!(
                                        fullname = %fullname,
                                        txt_n = %val,
                                        error = %e,
                                        "Failed to decode TXT 'n' record from Quick Share peer"
                                    );
                                    continue;
                                }
                            },
                            None => {
                                warn!(
                                    fullname = %fullname,
                                    txt_properties = ?info.get_properties(),
                                    "Missing TXT 'n' record on resolved Quick Share peer"
                                );
                                continue;
                            }
                        };

                        let mut addresses = sort_peer_addresses(
                            raw_addrs.iter().copied().filter(|ip| !ip.is_loopback()),
                        );
                        if addresses.is_empty() {
                            addresses = sort_peer_addresses(raw_addrs.iter().copied());
                        }
                        if addresses.is_empty() {
                            warn!(
                                fullname = %fullname,
                                endpoint_id = %header.endpoint_id,
                                "Resolved Quick Share peer has no IP addresses; ignoring"
                            );
                            continue;
                        }

                        let display_name = endpoint_info
                            .device_name
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("Quick Share ({})", header.endpoint_id));

                        info!(
                            endpoint_id = %header.endpoint_id,
                            peer_name = %display_name,
                            device_type = ?endpoint_info.device_type,
                            visibility = ?endpoint_info.visibility,
                            version = endpoint_info.version,
                            host = %host,
                            port = port,
                            addresses = ?addresses,
                            fullname = %fullname,
                            "Discovered Quick Share peer via mDNS"
                        );

                        let peer = PeerDevice {
                            endpoint_id: header.endpoint_id.clone(),
                            name: display_name,
                            device_type: endpoint_info.device_type,
                            visibility: endpoint_info.visibility,
                            addresses,
                            port,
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
                            .or_else(|| {
                                decode_instance_name(&fullname).ok().map(|h| h.endpoint_id)
                            });

                        if let Some(ep_id) = ep_id {
                            if ep_id != my_ep {
                                info!(
                                    endpoint_id = %ep_id,
                                    fullname = %fullname,
                                    "Quick Share peer removed from mDNS"
                                );
                                if let Ok(mut pmap) = peers.write() {
                                    pmap.remove(&ep_id);
                                }
                                let _ =
                                    events_tx.send(DiscoveryEvent::PeerLost { endpoint_id: ep_id });
                            }
                        }
                    }
                    ServiceEvent::SearchStopped(ty) => {
                        info!(service_type = %ty, "mDNS search stopped");
                    }
                }
            }
        });

        if let Ok(mut slot) = self.browse_task.lock() {
            if let Some(prev) = slot.replace(handle) {
                prev.abort();
            }
        }
        Ok(())
    }

    /// Gracefully shut down advertising, browsing, and the mDNS daemon without blocking callers.
    pub async fn shutdown_async(&self) {
        self.abort_listener_tasks();
        let (ack_tx, ack_rx) = oneshot::channel();
        if self
            .ctrl_tx
            .send(ControlCommand::Shutdown { ack: Some(ack_tx) })
            .is_ok()
        {
            let _ = tokio::time::timeout(
                SHUTDOWN_UNREGISTER_TIMEOUT + DAEMON_SHUTDOWN_TIMEOUT + Duration::from_millis(500),
                ack_rx,
            )
            .await;
        }
        if let Ok(mut slot) = self.control_task.lock() {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        }
    }

    /// Non-blocking shutdown trigger suitable for synchronous `Drop` or UI quit handlers.
    pub fn shutdown(&self) {
        self.abort_listener_tasks();
        let _ = self.ctrl_tx.send(ControlCommand::Shutdown { ack: None });
    }

    fn abort_listener_tasks(&self) {
        if let Ok(mut slot) = self.browse_task.lock() {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        }
        if let Ok(mut slot) = self.monitor_task.lock() {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        }
    }
}

impl Drop for DiscoveryService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_control_loop<B: AdvertisementBackend>(
    endpoint_id: String,
    backend: Arc<B>,
    mut ctrl_rx: mpsc::UnboundedReceiver<ControlCommand>,
    latest_seq: Arc<AtomicU64>,
    desired_spec: Arc<RwLock<Option<AdvertisementSpec>>>,
    adv_state: Arc<RwLock<AdvertisementState>>,
    last_interface_selection: Arc<RwLock<Option<InterfaceSelection>>>,
    events_tx: broadcast::Sender<DiscoveryEvent>,
) {
    let mut active_fullname: Option<String> = None;

    while let Some(first_cmd) = ctrl_rx.recv().await {
        // Coalesce bursty rapid toggles: drain pending commands so only the newest
        // ApplyAdvertisement executes while never dropping a Shutdown command.
        let mut pending_apply: Option<(u64, AdvertisementSpec)> = None;
        let mut pending_refresh = false;
        let mut shutdown_acks: Vec<oneshot::Sender<()>> = Vec::new();
        let mut should_shutdown = false;

        let mut ingest = |cmd: ControlCommand| match cmd {
            ControlCommand::ApplyAdvertisement { seq, spec } => {
                if pending_apply
                    .as_ref()
                    .map(|(s, _)| seq >= *s)
                    .unwrap_or(true)
                {
                    pending_apply = Some((seq, spec));
                }
            }
            ControlCommand::RefreshInterfaces => {
                pending_refresh = true;
            }
            ControlCommand::Shutdown { ack } => {
                should_shutdown = true;
                if let Some(tx) = ack {
                    shutdown_acks.push(tx);
                }
            }
        };

        ingest(first_cmd);
        while let Ok(next_cmd) = ctrl_rx.try_recv() {
            ingest(next_cmd);
        }

        if should_shutdown {
            if let Some(fullname) = active_fullname.take() {
                let _ = backend
                    .unregister(&fullname, SHUTDOWN_UNREGISTER_TIMEOUT)
                    .await;
            }
            backend.shutdown().await;
            if let Ok(mut st) = adv_state.write() {
                *st = AdvertisementState::Stopped;
            }
            for tx in shutdown_acks {
                let _ = tx.send(());
            }
            break;
        }

        let target = if let Some((seq, spec)) = pending_apply {
            Some((Some(seq), spec))
        } else if pending_refresh {
            desired_spec
                .read()
                .ok()
                .and_then(|g| g.clone())
                .map(|spec| (None, spec))
        } else {
            None
        };

        if pending_refresh && target.is_none() {
            let selection = backend.sync_interfaces();
            if let Ok(mut sel_slot) = last_interface_selection.write() {
                *sel_slot = Some(selection);
            }
            continue;
        }

        let Some((cmd_seq, spec)) = target else {
            continue;
        };

        if let Some(seq) = cmd_seq {
            if seq < latest_seq.load(Ordering::SeqCst) {
                debug!(
                    seq,
                    latest = latest_seq.load(Ordering::SeqCst),
                    "Skipping superseded mDNS advertisement command"
                );
                continue;
            }
        }

        // Always refresh interface selection before re-advertising so NIC changes take effect
        let selection = backend.sync_interfaces();
        if let Ok(mut sel_slot) = last_interface_selection.write() {
            *sel_slot = Some(selection.clone());
        }

        // Unregister any active advertisement cleanly with bounded async timeout
        if let Some(fullname) = active_fullname.take() {
            if let Err(e) = backend.unregister(&fullname, UNREGISTER_TIMEOUT).await {
                warn!(fullname = %fullname, error = %e, "Failed to unregister previous mDNS service");
            }
        }

        // Check again if a newer command superseded this one while unregistering
        if let Some(seq) = cmd_seq {
            if seq < latest_seq.load(Ordering::SeqCst) {
                debug!(
                    seq,
                    latest = latest_seq.load(Ordering::SeqCst),
                    "Skipping register for superseded mDNS command after unregister"
                );
                continue;
            }
        }

        if spec.visibility == Visibility::Hidden {
            if let Ok(mut st) = adv_state.write() {
                *st = AdvertisementState::Stopped;
            }
            info!(
                endpoint_id = %endpoint_id,
                "Visibility set to Hidden; mDNS advertisement paused"
            );
            continue;
        }

        match backend.register(&endpoint_id, &spec, &selection).await {
            Ok(meta) => {
                active_fullname = Some(meta.fullname.clone());
                if let Ok(mut st) = adv_state.write() {
                    *st = AdvertisementState::Advertising {
                        fullname: meta.fullname.clone(),
                        host_fqdn: meta.host_fqdn.clone(),
                        port: meta.port,
                        ips: meta.ips.clone(),
                        device_name: meta.device_name.clone(),
                    };
                }
                info!(
                    endpoint_id = %endpoint_id,
                    device_name = %meta.device_name,
                    service_type = QUICK_SHARE_SERVICE_TYPE,
                    fullname = %meta.fullname,
                    host_fqdn = %meta.host_fqdn,
                    port = meta.port,
                    ips = ?meta.ips,
                    txt_n = %meta.txt_n,
                    "Advertising Quick Share service via mDNS"
                );
            }
            Err(err) => {
                active_fullname = None;
                let msg = format!("mDNS 廣播註冊失敗: {err}");
                if let Ok(mut st) = adv_state.write() {
                    *st = AdvertisementState::Failed {
                        error: err.to_string(),
                    };
                }
                error!(
                    endpoint_id = %endpoint_id,
                    port = spec.port,
                    ips = ?selection.selected_ips,
                    error = %err,
                    "Failed to register Quick Share mDNS service (verify Windows Firewall allows UDP 5353 & Private network profile)"
                );
                let _ = events_tx.send(DiscoveryEvent::Error { message: msg });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum MockOp {
        Register { name: String, port: u16 },
        Unregister { fullname: String },
        Shutdown,
    }

    struct MockBackend {
        ops: Mutex<Vec<MockOp>>,
        register_delay: Duration,
        unregister_delay: Duration,
        fail_next_register: AtomicBool,
        register_count: AtomicUsize,
        unregister_count: AtomicUsize,
    }

    impl MockBackend {
        fn new(register_delay: Duration, unregister_delay: Duration) -> Self {
            Self {
                ops: Mutex::new(Vec::new()),
                register_delay,
                unregister_delay,
                fail_next_register: AtomicBool::new(false),
                register_count: AtomicUsize::new(0),
                unregister_count: AtomicUsize::new(0),
            }
        }

        fn ops(&self) -> Vec<MockOp> {
            self.ops.lock().unwrap().clone()
        }
    }

    impl AdvertisementBackend for MockBackend {
        fn sync_interfaces(&self) -> InterfaceSelection {
            InterfaceSelection {
                selected_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))],
                used_fallback: false,
                decisions: vec![InterfaceDecision {
                    name: "Wi-Fi".into(),
                    ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                    selected: true,
                    tier: InterfaceTier::PhysicalLanV4,
                    reason: "mock".into(),
                }],
            }
        }

        fn register<'a>(
            &'a self,
            endpoint_id: &'a str,
            spec: &'a AdvertisementSpec,
            selection: &'a InterfaceSelection,
        ) -> BoxFuture<'a, Result<RegisteredServiceMeta>> {
            Box::pin(async move {
                if !self.register_delay.is_zero() {
                    tokio::time::sleep(self.register_delay).await;
                }
                if self.fail_next_register.swap(false, Ordering::SeqCst) {
                    return Err(RqShareError::Mdns("simulated register failure".into()));
                }
                self.register_count.fetch_add(1, Ordering::SeqCst);
                self.ops.lock().unwrap().push(MockOp::Register {
                    name: spec.device_name.clone(),
                    port: spec.port,
                });
                let instance = encode_instance_name(endpoint_id)?;
                let fullname = format!("{instance}.{QUICK_SHARE_SERVICE_TYPE}");
                let host_fqdn = build_mdns_hostname(endpoint_id);
                let txt_n = EndpointInfo::new(&spec.device_name, spec.device_type, spec.visibility)
                    .to_txt_n_value();
                Ok(RegisteredServiceMeta {
                    fullname,
                    host_fqdn,
                    port: spec.port,
                    ips: selection.selected_ips.clone(),
                    device_name: spec.device_name.clone(),
                    txt_n,
                })
            })
        }

        fn unregister<'a>(
            &'a self,
            fullname: &'a str,
            timeout: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.unregister_count.fetch_add(1, Ordering::SeqCst);
                self.ops.lock().unwrap().push(MockOp::Unregister {
                    fullname: fullname.to_string(),
                });
                let wait = self.unregister_delay;
                if !wait.is_zero() {
                    let _ = tokio::time::timeout(timeout, tokio::time::sleep(wait)).await;
                }
                Ok(())
            })
        }

        fn shutdown<'a>(&'a self) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                self.ops.lock().unwrap().push(MockOp::Shutdown);
            })
        }
    }

    async fn wait_for_state<F>(svc: &DiscoveryService, mut pred: F, timeout: Duration) -> bool
    where
        F: FnMut(&AdvertisementState) -> bool,
    {
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            if pred(&svc.advertisement_state()) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        pred(&svc.advertisement_state())
    }

    #[test]
    fn test_windows11_multi_nic_filtering_and_fallback() {
        let win11_ifaces = vec![
            NetworkInterfaceCandidate {
                name: "Loopback Pseudo-Interface 1".into(),
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                is_loopback: true,
            },
            NetworkInterfaceCandidate {
                name: "vEthernet (WSL (Hyper-V firewall))".into(),
                ip: IpAddr::V4(Ipv4Addr::new(172, 27, 16, 1)),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "vEthernet (Default Switch)".into(),
                ip: IpAddr::V4(Ipv4Addr::new(172, 23, 80, 1)),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "Tailscale".into(),
                ip: IpAddr::V4(Ipv4Addr::new(100, 96, 11, 85)),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "Local Area Connection* 10".into(),
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1)),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "VMware Network Adapter VMnet8".into(),
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 181, 1)),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "Wi-Fi".into(),
                ip: IpAddr::V6("fe80::1234:5678:9abc:def0".parse::<Ipv6Addr>().unwrap()),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "Wi-Fi".into(),
                ip: IpAddr::V6("2001:db8::50".parse::<Ipv6Addr>().unwrap()),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "Wi-Fi".into(),
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "乙太網路".into(),
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51)),
                is_loopback: false,
            },
        ];

        let sel = select_mdns_interfaces(&win11_ifaces);
        assert!(!sel.used_fallback);
        assert_eq!(
            sel.selected_ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51)),
            ]
        );

        // Non-virtual custom names containing substrings like "tun" must NOT be falsely excluded
        let custom_lan = vec![
            NetworkInterfaceCandidate {
                name: "Tunisia-LAN".into(),
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15)),
                is_loopback: false,
            },
            NetworkInterfaceCandidate {
                name: "tun0".into(),
                ip: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
                is_loopback: false,
            },
        ];
        let custom_sel = select_mdns_interfaces(&custom_lan);
        assert!(!custom_sel.used_fallback);
        assert_eq!(
            custom_sel.selected_ips,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15))]
        );

        // Fallback safety: if only a deprioritized IPv4 exists, never drop all LAN interfaces
        let only_fallback = vec![NetworkInterfaceCandidate {
            name: "Tailscale".into(),
            ip: IpAddr::V4(Ipv4Addr::new(100, 96, 11, 85)),
            is_loopback: false,
        }];
        let fb_sel = select_mdns_interfaces(&only_fallback);
        assert!(fb_sel.used_fallback);
        assert_eq!(
            fb_sel.selected_ips,
            vec![IpAddr::V4(Ipv4Addr::new(100, 96, 11, 85))]
        );
    }

    #[tokio::test]
    async fn test_rapid_visibility_toggles_nonblocking_and_converge_to_final_state() {
        let backend = Arc::new(MockBackend::new(
            Duration::from_millis(15),
            Duration::from_millis(15),
        ));
        let svc = DiscoveryService::with_backend("RQ11".into(), Arc::clone(&backend));

        // 50 rapid visibility flips must return immediately without blocking or deadlocking
        let start = std::time::Instant::now();
        for i in 0..50 {
            let vis = if i % 2 == 0 {
                Visibility::Everyone
            } else {
                Visibility::Hidden
            };
            svc.advertise(&format!("PC-{i}"), DeviceType::Laptop, vis, 42000)
                .expect("enqueue advertise");
        }
        // Final state: Everyone with "Final-PC"
        svc.advertise("Final-PC", DeviceType::Laptop, Visibility::Everyone, 42000)
            .expect("enqueue final Everyone");
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "51 visibility toggles took too long (should be non-blocking): {:?}",
            start.elapsed()
        );

        let converged = wait_for_state(
            &svc,
            |st| matches!(st, AdvertisementState::Advertising { device_name, .. } if device_name == "Final-PC"),
            Duration::from_secs(2),
        )
        .await;
        assert!(
            converged,
            "Expected Final-PC advertising state, got {:?}",
            svc.advertisement_state()
        );
        // Rapid burst should have been coalesced rather than executing all 51 registrations
        assert!(
            backend.register_count.load(Ordering::SeqCst) < 10,
            "Expected rapid toggles to coalesce"
        );

        // Toggle to Hidden and verify it converges to Stopped after unregistering
        svc.advertise("Final-PC", DeviceType::Laptop, Visibility::Hidden, 42000)
            .unwrap();
        let stopped = wait_for_state(
            &svc,
            |st| matches!(st, AdvertisementState::Stopped),
            Duration::from_secs(2),
        )
        .await;
        assert!(stopped);
        assert!(backend.unregister_count.load(Ordering::SeqCst) >= 1);

        svc.shutdown_async().await;
        assert_eq!(backend.ops().last(), Some(&MockOp::Shutdown));
    }

    #[tokio::test]
    async fn test_slow_unregister_respects_timeout_and_never_deadlocks() {
        // Simulate an unregister call that would hang for 10s if not bounded by timeout
        let backend = Arc::new(MockBackend::new(
            Duration::from_millis(5),
            Duration::from_secs(10),
        ));
        let svc = DiscoveryService::with_backend("RQ22".into(), Arc::clone(&backend));

        svc.advertise("First", DeviceType::Laptop, Visibility::Everyone, 42001)
            .unwrap();
        assert!(
            wait_for_state(
                &svc,
                |st| matches!(st, AdvertisementState::Advertising { device_name, .. } if device_name == "First"),
                Duration::from_secs(1),
            )
            .await
        );

        // Toggling to Hidden triggers unregister (which hits UNREGISTER_TIMEOUT = 1.5s, NOT 10s)
        let toggle_start = std::time::Instant::now();
        svc.advertise("First", DeviceType::Laptop, Visibility::Hidden, 42001)
            .unwrap();
        assert!(
            toggle_start.elapsed() < Duration::from_millis(50),
            "advertise() must return immediately even when unregister is slow"
        );

        let stopped = wait_for_state(
            &svc,
            |st| matches!(st, AdvertisementState::Stopped),
            Duration::from_secs(3),
        )
        .await;
        assert!(stopped, "Expected Hidden transition after bounded timeout");
        assert!(
            toggle_start.elapsed() < Duration::from_secs(4),
            "Timed-out unregister took unexpectedly long: {:?}",
            toggle_start.elapsed()
        );

        svc.shutdown_async().await;
    }

    #[tokio::test]
    async fn test_register_failure_updates_state_and_recovers_cleanly() {
        let backend = Arc::new(MockBackend::new(Duration::ZERO, Duration::ZERO));
        backend.fail_next_register.store(true, Ordering::SeqCst);
        let svc = DiscoveryService::with_backend("RQ33".into(), Arc::clone(&backend));
        let mut rx = svc.subscribe();

        svc.advertise("FailFirst", DeviceType::Laptop, Visibility::Everyone, 42002)
            .unwrap();
        let failed = wait_for_state(
            &svc,
            |st| matches!(st, AdvertisementState::Failed { .. }),
            Duration::from_secs(1),
        )
        .await;
        assert!(failed, "Expected AdvertisementState::Failed");

        let ev = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("error event received")
            .expect("broadcast ok");
        assert!(matches!(ev, DiscoveryEvent::Error { .. }));

        // Subsequent advertisement must recover without stale fullname issues
        svc.advertise("Recovered", DeviceType::Laptop, Visibility::Everyone, 42002)
            .unwrap();
        let recovered = wait_for_state(
            &svc,
            |st| matches!(st, AdvertisementState::Advertising { device_name, .. } if device_name == "Recovered"),
            Duration::from_secs(1),
        )
        .await;
        assert!(recovered, "Expected clean recovery after failure");

        svc.shutdown_async().await;
    }
}
