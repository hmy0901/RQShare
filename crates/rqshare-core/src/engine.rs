//! High-level `RqShareEngine` orchestrating TCP listener, mDNS discovery,
//! incoming transfer consent management, outgoing transfers, and live event streaming.

use crate::discovery::{
    generate_endpoint_id, AdvertisementState, DiscoveryEvent, DiscoveryService, InterfaceSelection,
    QUICK_SHARE_SERVICE_TYPE,
};
use crate::error::{Result, RqShareError};
use crate::framing::bind_tuned_listener;
use crate::transfer::{
    handle_incoming_connection, send_items_to_addr, send_items_to_peer, ConsentBroker,
    OutgoingItem, ProgressSink,
};
use crate::types::{PeerDevice, RqShareConfig, RqShareEvent, TransferProgress, Visibility};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, oneshot};
use tracing::{error, info, warn};

/// Runtime status snapshot of the engine.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EngineStatus {
    pub running: bool,
    pub endpoint_id: String,
    pub listen_port: u16,
    pub config: RqShareConfig,
}

/// Thread-safe controller for Quick Share discovery, receiving, and sending.
pub struct RqShareEngine {
    endpoint_id: String,
    config: Arc<RwLock<RqShareConfig>>,
    events_tx: broadcast::Sender<RqShareEvent>,
    discovery: Arc<Mutex<Option<Arc<DiscoveryService>>>>,
    listen_port: Arc<RwLock<u16>>,
    running: Arc<AtomicBool>,
    listener_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    discovery_forward_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    pending_consents: Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>,
    active_cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
}

impl RqShareEngine {
    pub fn new(config: RqShareConfig) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            endpoint_id: generate_endpoint_id(),
            config: Arc::new(RwLock::new(config)),
            events_tx,
            discovery: Arc::new(Mutex::new(None)),
            listen_port: Arc::new(RwLock::new(0)),
            running: Arc::new(AtomicBool::new(false)),
            listener_task: Arc::new(Mutex::new(None)),
            discovery_forward_task: Arc::new(Mutex::new(None)),
            pending_consents: Arc::new(Mutex::new(HashMap::new())),
            active_cancels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RqShareEvent> {
        self.events_tx.subscribe()
    }

    pub fn config(&self) -> RqShareConfig {
        self.config.read().unwrap().clone()
    }

    pub fn status(&self) -> EngineStatus {
        EngineStatus {
            running: self.running.load(Ordering::Relaxed),
            endpoint_id: self.endpoint_id.clone(),
            listen_port: *self.listen_port.read().unwrap(),
            config: self.config(),
        }
    }

    fn current_discovery(&self) -> Option<Arc<DiscoveryService>> {
        self.discovery.lock().ok().and_then(|g| g.clone())
    }

    pub fn peers(&self) -> Vec<PeerDevice> {
        self.current_discovery()
            .map(|d| d.peers())
            .unwrap_or_default()
    }

    pub fn advertisement_state(&self) -> AdvertisementState {
        self.current_discovery()
            .map(|d| d.advertisement_state())
            .unwrap_or(AdvertisementState::Stopped)
    }

    pub fn interface_selection(&self) -> Option<InterfaceSelection> {
        self.current_discovery()
            .and_then(|d| d.interface_selection())
    }

    /// Start the TCP listener and mDNS discovery (advertising + browsing).
    pub async fn start(&self) -> Result<u16> {
        if self.running.load(Ordering::Relaxed) {
            return Ok(*self.listen_port.read().unwrap());
        }

        let cfg = self.config();
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.listen_port);
        let listener = bind_tuned_listener(bind_addr)?;
        let actual_port = listener.local_addr()?.port();
        *self.listen_port.write().unwrap() = actual_port;
        self.running.store(true, Ordering::Relaxed);

        // Start mDNS discovery service (interface filtering + async background control loop)
        let disc = Arc::new(DiscoveryService::new(self.endpoint_id.clone())?);
        disc.start_browsing()?;
        disc.advertise(
            &cfg.device_name,
            cfg.device_type,
            cfg.visibility,
            actual_port,
        )?;
        let mut disc_rx = disc.subscribe();
        let selected_ips = disc
            .interface_selection()
            .map(|s| s.selected_ips)
            .unwrap_or_default();
        *self.discovery.lock().unwrap() = Some(Arc::clone(&disc));

        info!(
            endpoint_id = %self.endpoint_id,
            device_name = %cfg.device_name,
            visibility = ?cfg.visibility,
            tcp_bind = %SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), actual_port),
            service_type = QUICK_SHARE_SERVICE_TYPE,
            mdns_ips = ?selected_ips,
            "RQShare engine started"
        );

        // Forward mDNS peer & error events to engine broadcast channel
        let events_tx_disc = self.events_tx.clone();
        let fwd_handle = tokio::spawn(async move {
            while let Ok(ev) = disc_rx.recv().await {
                match ev {
                    DiscoveryEvent::PeerDiscovered(peer) => {
                        let _ = events_tx_disc.send(RqShareEvent::PeerDiscovered { peer });
                    }
                    DiscoveryEvent::PeerLost { endpoint_id } => {
                        let _ = events_tx_disc.send(RqShareEvent::PeerLost { endpoint_id });
                    }
                    DiscoveryEvent::Error { message } => {
                        let _ = events_tx_disc.send(RqShareEvent::Error { message });
                    }
                }
            }
        });
        *self.discovery_forward_task.lock().unwrap() = Some(fwd_handle);

        // Spawn incoming TCP accept loop
        let cfg_arc = Arc::clone(&self.config);
        let events_tx = self.events_tx.clone();
        let pending_consents = Arc::clone(&self.pending_consents);
        let active_cancels = Arc::clone(&self.active_cancels);
        let running_flag = Arc::clone(&self.running);

        let accept_handle = tokio::spawn(async move {
            info!(port = actual_port, "RQShare TCP receiver listening");
            while running_flag.load(Ordering::Relaxed) {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        info!(%peer_addr, "Accepted incoming Quick Share TCP connection");
                        let cfg_snap = cfg_arc.read().unwrap().clone();
                        let events_tx_conn = events_tx.clone();
                        let consents = Arc::clone(&pending_consents);
                        let cancels = Arc::clone(&active_cancels);

                        tokio::spawn(async move {
                            let cancel_flag = Arc::new(AtomicBool::new(false));
                            let cancel_for_req = Arc::clone(&cancel_flag);
                            let cancels_for_req = Arc::clone(&cancels);
                            let events_for_req = events_tx_conn.clone();
                            let transfer_id_slot = Arc::new(Mutex::new(Option::<String>::None));
                            let tid_slot_req = Arc::clone(&transfer_id_slot);

                            let broker = ConsentBroker {
                                on_request: Box::new(move |req, tx| {
                                    let tid = req.transfer_id.clone();
                                    if let Ok(mut s) = tid_slot_req.lock() {
                                        *s = Some(tid.clone());
                                    }
                                    if !req.auto_accepted {
                                        if let Ok(mut m) = consents.lock() {
                                            m.insert(tid.clone(), tx);
                                        }
                                    }
                                    if let Ok(mut c) = cancels_for_req.lock() {
                                        c.insert(tid, cancel_for_req);
                                    }
                                    let _ = events_for_req
                                        .send(RqShareEvent::IncomingRequest { request: req });
                                }),
                            };

                            let events_for_prog = events_tx_conn.clone();
                            let sink: ProgressSink = Arc::new(move |progress| {
                                let _ = events_for_prog
                                    .send(RqShareEvent::TransferProgress { progress });
                            });

                            if let Err(err) = handle_incoming_connection(
                                stream,
                                cfg_snap,
                                broker,
                                cancel_flag,
                                sink,
                            )
                            .await
                            {
                                warn!("Incoming connection ended with: {err}");
                                if !matches!(err, RqShareError::Rejected | RqShareError::Canceled) {
                                    let _ = events_tx_conn.send(RqShareEvent::Error {
                                        message: err.to_string(),
                                    });
                                }
                            }

                            if let Some(tid) =
                                transfer_id_slot.lock().ok().and_then(|mut s| s.take())
                            {
                                if let Ok(mut c) = cancels.lock() {
                                    c.remove(&tid);
                                }
                            }
                        });
                    }
                    Err(e) => {
                        if running_flag.load(Ordering::Relaxed) {
                            error!("TCP accept error: {e}");
                        }
                        break;
                    }
                }
            }
        });
        *self.listener_task.lock().unwrap() = Some(accept_handle);

        let _ = self.events_tx.send(RqShareEvent::DiscoveryStateChanged {
            running: true,
            listen_port: actual_port,
            endpoint_id: self.endpoint_id.clone(),
        });

        Ok(actual_port)
    }

    /// Stop the TCP listener and signal mDNS discovery shutdown without blocking the caller.
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(h) = self.listener_task.lock().unwrap().take() {
            h.abort();
        }
        if let Some(h) = self.discovery_forward_task.lock().unwrap().take() {
            h.abort();
        }
        let disc = self.discovery.lock().unwrap().take();
        if let Some(disc) = disc {
            disc.shutdown();
        }
        *self.listen_port.write().unwrap() = 0;
        let _ = self.events_tx.send(RqShareEvent::DiscoveryStateChanged {
            running: false,
            listen_port: 0,
            endpoint_id: self.endpoint_id.clone(),
        });
    }

    /// Gracefully stop the TCP listener and await bounded mDNS unregistration/shutdown.
    pub async fn stop_async(&self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(h) = self.listener_task.lock().unwrap().take() {
            h.abort();
        }
        if let Some(h) = self.discovery_forward_task.lock().unwrap().take() {
            h.abort();
        }
        let disc = self.discovery.lock().unwrap().take();
        if let Some(disc) = disc {
            disc.shutdown_async().await;
        }
        *self.listen_port.write().unwrap() = 0;
        let _ = self.events_tx.send(RqShareEvent::DiscoveryStateChanged {
            running: false,
            listen_port: 0,
            endpoint_id: self.endpoint_id.clone(),
        });
    }

    /// Update configuration and enqueue a live mDNS advertisement refresh without blocking.
    ///
    /// Never holds the `discovery` mutex while interacting with mDNS; the actual unregister/register
    /// work runs asynchronously in `DiscoveryService`'s `tokio::sync::mpsc` control task.
    pub fn update_config(&self, new_config: RqShareConfig) -> Result<()> {
        let prev_vis = self.config.read().unwrap().visibility;
        *self.config.write().unwrap() = new_config.clone();

        if self.running.load(Ordering::Relaxed) {
            let port = *self.listen_port.read().unwrap();
            if let Some(disc) = self.current_discovery() {
                disc.advertise(
                    &new_config.device_name,
                    new_config.device_type,
                    new_config.visibility,
                    port,
                )?;
            }
        }

        if prev_vis != new_config.visibility {
            let _ = self.events_tx.send(RqShareEvent::VisibilityChanged {
                visibility: new_config.visibility,
            });
        }
        Ok(())
    }

    /// Toggle or set device visibility (`Everyone` vs `Hidden`). Returns immediately.
    pub fn set_visibility(&self, visibility: Visibility) -> Result<()> {
        let mut cfg = self.config();
        cfg.visibility = visibility;
        self.update_config(cfg)
    }

    /// Respond to a pending incoming transfer consent request.
    pub fn respond_to_transfer(&self, transfer_id: &str, accept: bool) -> Result<()> {
        let sender = self
            .pending_consents
            .lock()
            .unwrap()
            .remove(transfer_id)
            .ok_or_else(|| RqShareError::SessionNotFound(transfer_id.to_string()))?;
        let _ = sender.send(accept);
        Ok(())
    }

    /// Cancel an active incoming or outgoing transfer.
    pub fn cancel_transfer(&self, transfer_id: &str) -> Result<()> {
        // Also reject if still awaiting consent
        if let Some(tx) = self.pending_consents.lock().unwrap().remove(transfer_id) {
            let _ = tx.send(false);
        }
        if let Some(flag) = self.active_cancels.lock().unwrap().get(transfer_id) {
            flag.store(true, Ordering::Relaxed);
            Ok(())
        } else {
            Err(RqShareError::SessionNotFound(transfer_id.to_string()))
        }
    }

    /// Add or remove a trusted device name for auto-accept.
    pub fn set_device_trusted(&self, device_name: String, trusted: bool) -> Result<()> {
        let mut cfg = self.config();
        if trusted {
            cfg.trusted_devices.insert(device_name);
        } else {
            cfg.trusted_devices.remove(&device_name);
        }
        self.update_config(cfg)
    }

    /// Send one or more files to a discovered peer by `endpoint_id`.
    pub async fn send_files_to_peer(
        &self,
        endpoint_id: &str,
        paths: Vec<PathBuf>,
    ) -> Result<TransferProgress> {
        let peer = self
            .peers()
            .into_iter()
            .find(|p| p.endpoint_id == endpoint_id)
            .ok_or_else(|| {
                RqShareError::SessionNotFound(format!("Peer endpoint '{endpoint_id}' not found"))
            })?;
        let items = paths.into_iter().map(OutgoingItem::File).collect();
        self.send_items_internal(peer, items).await
    }

    /// Send plain text or a URL to a discovered peer by `endpoint_id`.
    pub async fn send_text_to_peer(
        &self,
        endpoint_id: &str,
        title: String,
        content: String,
    ) -> Result<TransferProgress> {
        let peer = self
            .peers()
            .into_iter()
            .find(|p| p.endpoint_id == endpoint_id)
            .ok_or_else(|| {
                RqShareError::SessionNotFound(format!("Peer endpoint '{endpoint_id}' not found"))
            })?;
        let items = vec![OutgoingItem::Text { title, content }];
        self.send_items_internal(peer, items).await
    }

    /// Send items directly to an explicit `SocketAddr` (useful for CLI & loopback tests).
    pub async fn send_items_direct(
        &self,
        addr: SocketAddr,
        peer_name: String,
        items: Vec<OutgoingItem>,
    ) -> Result<TransferProgress> {
        let cfg = self.config();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let events_tx = self.events_tx.clone();
        let cancels = Arc::clone(&self.active_cancels);
        let cancel_clone = Arc::clone(&cancel_flag);
        let registered_tid = Arc::new(Mutex::new(Option::<String>::None));
        let reg_clone = Arc::clone(&registered_tid);

        let sink: ProgressSink = Arc::new(move |progress| {
            if let Ok(mut slot) = reg_clone.lock() {
                if slot.is_none() {
                    *slot = Some(progress.transfer_id.clone());
                    if let Ok(mut c) = cancels.lock() {
                        c.insert(progress.transfer_id.clone(), Arc::clone(&cancel_clone));
                    }
                }
            }
            let _ = events_tx.send(RqShareEvent::TransferProgress { progress });
        });

        let result = send_items_to_addr(
            addr,
            peer_name,
            self.endpoint_id.clone(),
            cfg,
            items,
            cancel_flag,
            sink,
        )
        .await;

        if let Some(tid) = registered_tid.lock().ok().and_then(|mut s| s.take()) {
            self.active_cancels.lock().unwrap().remove(&tid);
        }
        result
    }

    async fn send_items_internal(
        &self,
        peer: PeerDevice,
        items: Vec<OutgoingItem>,
    ) -> Result<TransferProgress> {
        let cfg = self.config();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let events_tx = self.events_tx.clone();
        let cancels = Arc::clone(&self.active_cancels);
        let cancel_clone = Arc::clone(&cancel_flag);
        let registered_tid = Arc::new(Mutex::new(Option::<String>::None));
        let reg_clone = Arc::clone(&registered_tid);

        let sink: ProgressSink = Arc::new(move |progress| {
            if let Ok(mut slot) = reg_clone.lock() {
                if slot.is_none() {
                    *slot = Some(progress.transfer_id.clone());
                    if let Ok(mut c) = cancels.lock() {
                        c.insert(progress.transfer_id.clone(), Arc::clone(&cancel_clone));
                    }
                }
            }
            let _ = events_tx.send(RqShareEvent::TransferProgress { progress });
        });

        let result = send_items_to_peer(
            &peer,
            self.endpoint_id.clone(),
            cfg,
            items,
            cancel_flag,
            sink,
        )
        .await;

        if let Some(tid) = registered_tid.lock().ok().and_then(|mut s| s.take()) {
            self.active_cancels.lock().unwrap().remove(&tid);
        }
        result
    }
}

impl Drop for RqShareEngine {
    fn drop(&mut self) {
        self.stop();
    }
}
