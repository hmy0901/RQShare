//! Tauri v2 desktop backend for RQShare.
//!
//! Bridges `rqshare-core` to the frontend via Tauri commands & event streams,
//! manages system tray background residency, native notifications, and config persistence.

use rqshare_core::{
    EngineStatus, PeerDevice, RqShareConfig, RqShareEngine, RqShareEvent, TransferProgress,
    Visibility,
};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_notification::NotificationExt;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

static DIAGNOSTIC_LOG_FILE: OnceLock<Arc<Mutex<File>>> = OnceLock::new();
const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Clone, Copy)]
struct TeeLogMakeWriter;

struct TeeLogWriter;

impl Write for TeeLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(buf);
        if let Some(file_mutex) = DIAGNOSTIC_LOG_FILE.get() {
            if let Ok(mut f) = file_mutex.lock() {
                let _ = f.write_all(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stderr().flush();
        if let Some(file_mutex) = DIAGNOSTIC_LOG_FILE.get() {
            if let Ok(mut f) = file_mutex.lock() {
                let _ = f.flush();
            }
        }
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TeeLogMakeWriter {
    type Writer = TeeLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        TeeLogWriter
    }
}

fn attach_diagnostic_log_file(log_path: &Path) {
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let truncate = std::fs::metadata(log_path)
        .map(|m| m.len() > MAX_LOG_FILE_BYTES)
        .unwrap_or(false);

    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }

    if let Ok(file) = opts.open(log_path) {
        let _ = DIAGNOSTIC_LOG_FILE.set(Arc::new(Mutex::new(file)));
        info!(path = %log_path.display(), "Diagnostic log file attached");
    }
}

struct AppState {
    engine: Arc<RqShareEngine>,
    config_path: PathBuf,
    tray_vis_everyone: OnceLock<CheckMenuItem<tauri::Wry>>,
    tray_vis_hidden: OnceLock<CheckMenuItem<tauri::Wry>>,
}

impl AppState {
    fn persist_config_blocking(config_path: PathBuf, cfg: RqShareConfig) {
        if let Some(parent) = config_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match serde_json::to_string_pretty(&cfg) {
            Ok(json) => {
                if let Err(e) = std::fs::write(&config_path, json) {
                    warn!("Failed to persist config to {:?}: {e}", config_path);
                }
            }
            Err(e) => warn!("Failed to serialize config: {e}"),
        }
    }

    fn persist_config_in_background(&self, cfg: RqShareConfig) {
        let path = self.config_path.clone();
        tauri::async_runtime::spawn_blocking(move || {
            Self::persist_config_blocking(path, cfg);
        });
    }

    /// Update system tray checkmarks without holding any lock and always on the OS main thread.
    ///
    /// Using `OnceLock` + `AppHandle::run_on_main_thread` prevents the Windows AB-BA deadlock
    /// where a Tokio task holds a tray mutex while `CheckMenuItem::set_checked` synchronously
    /// waits for the main thread, while the main thread is waiting on the same mutex.
    fn sync_tray_visibility(&self, app: &AppHandle, visibility: Visibility) {
        let everyone = self.tray_vis_everyone.get().cloned();
        let hidden = self.tray_vis_hidden.get().cloned();
        let _ = app.run_on_main_thread(move || {
            if let Some(item) = everyone {
                let _ = item.set_checked(visibility == Visibility::Everyone);
            }
            if let Some(item) = hidden {
                let _ = item.set_checked(visibility == Visibility::Hidden);
            }
        });
    }
}

fn load_config(config_path: &PathBuf) -> RqShareConfig {
    std::fs::read_to_string(config_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<RqShareConfig>(&raw).ok())
        .unwrap_or_default()
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[tauri::command]
fn get_status(state: State<'_, Arc<AppState>>) -> EngineStatus {
    state.engine.status()
}

#[tauri::command]
fn get_peers(state: State<'_, Arc<AppState>>) -> Vec<PeerDevice> {
    state.engine.peers()
}

#[tauri::command]
async fn start_discovery(state: State<'_, Arc<AppState>>) -> Result<u16, String> {
    state.engine.start().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn stop_discovery(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.engine.stop_async().await;
    Ok(())
}

#[tauri::command]
async fn set_visibility(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    visibility: Visibility,
) -> Result<EngineStatus, String> {
    state
        .engine
        .set_visibility(visibility)
        .map_err(|e| e.to_string())?;
    let cfg = state.engine.config();
    state.persist_config_in_background(cfg);
    state.sync_tray_visibility(&app, visibility);
    Ok(state.engine.status())
}

#[tauri::command]
async fn save_config(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    config: RqShareConfig,
) -> Result<EngineStatus, String> {
    let visibility = config.visibility;
    state
        .engine
        .update_config(config.clone())
        .map_err(|e| e.to_string())?;
    state.persist_config_in_background(config);
    state.sync_tray_visibility(&app, visibility);
    Ok(state.engine.status())
}

#[tauri::command]
async fn set_device_trusted(
    state: State<'_, Arc<AppState>>,
    device_name: String,
    trusted: bool,
) -> Result<EngineStatus, String> {
    state
        .engine
        .set_device_trusted(device_name, trusted)
        .map_err(|e| e.to_string())?;
    let cfg = state.engine.config();
    state.persist_config_in_background(cfg);
    Ok(state.engine.status())
}

#[tauri::command]
fn respond_transfer(
    state: State<'_, Arc<AppState>>,
    transfer_id: String,
    accept: bool,
) -> Result<(), String> {
    state
        .engine
        .respond_to_transfer(&transfer_id, accept)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_transfer(state: State<'_, Arc<AppState>>, transfer_id: String) -> Result<(), String> {
    state
        .engine
        .cancel_transfer(&transfer_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_files(
    state: State<'_, Arc<AppState>>,
    endpoint_id: String,
    paths: Vec<String>,
) -> Result<TransferProgress, String> {
    let path_bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    state
        .engine
        .send_files_to_peer(&endpoint_id, path_bufs)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_text(
    state: State<'_, Arc<AppState>>,
    endpoint_id: String,
    title: String,
    content: String,
) -> Result<TransferProgress, String> {
    state
        .engine
        .send_text_to_peer(&endpoint_id, title, content)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn open_download_dir(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let dir = state.engine.config().download_dir;
    let _ = std::fs::create_dir_all(&dir);

    #[cfg(target_os = "windows")]
    let res = std::process::Command::new("explorer").arg(&dir).spawn();
    #[cfg(target_os = "macos")]
    let res = std::process::Command::new("open").arg(&dir).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let res = std::process::Command::new("xdg-open").arg(&dir).spawn();

    res.map(|_| ()).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(TeeLogMakeWriter)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let config_dir = app
                .path()
                .app_config_dir()
                .unwrap_or_else(|_| PathBuf::from("."));
            attach_diagnostic_log_file(&config_dir.join("rqshare.log"));

            let config_path = config_dir.join("config.json");
            let initial_cfg = load_config(&config_path);
            let auto_start = initial_cfg.auto_start_discovery;
            let initial_vis = initial_cfg.visibility;

            let engine = Arc::new(RqShareEngine::new(initial_cfg));
            let state = Arc::new(AppState {
                engine: Arc::clone(&engine),
                config_path,
                tray_vis_everyone: OnceLock::new(),
                tray_vis_hidden: OnceLock::new(),
            });

            // Build native system tray menu (Windows Notification Area & macOS Menu Bar)
            let show_item = MenuItem::with_id(app, "show", "開啟主介面", true, None::<&str>)?;
            let vis_everyone = CheckMenuItem::with_id(
                app,
                "vis_everyone",
                "所有人可見",
                true,
                initial_vis == Visibility::Everyone,
                None::<&str>,
            )?;
            let vis_hidden = CheckMenuItem::with_id(
                app,
                "vis_hidden",
                "隱藏模式",
                true,
                initial_vis == Visibility::Hidden,
                None::<&str>,
            )?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "結束 RQShare", true, None::<&str>)?;

            let _ = state.tray_vis_everyone.set(vis_everyone.clone());
            let _ = state.tray_vis_hidden.set(vis_hidden.clone());

            let tray_menu = Menu::with_items(
                app,
                &[
                    &show_item,
                    &sep1,
                    &vis_everyone,
                    &vis_hidden,
                    &sep2,
                    &quit_item,
                ],
            )?;

            let state_for_menu = Arc::clone(&state);
            let mut tray_builder = TrayIconBuilder::with_id("rqshare-tray")
                .menu(&tray_menu)
                .tooltip("RQShare — 快速區域網路分享")
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, event| match event.id().as_ref() {
                    "show" => show_main_window(app),
                    "vis_everyone" => {
                        if let Err(e) = state_for_menu.engine.set_visibility(Visibility::Everyone) {
                            warn!("Failed to set visibility to Everyone from tray: {e}");
                        } else {
                            let cfg = state_for_menu.engine.config();
                            state_for_menu.persist_config_in_background(cfg);
                            state_for_menu.sync_tray_visibility(app, Visibility::Everyone);
                        }
                    }
                    "vis_hidden" => {
                        if let Err(e) = state_for_menu.engine.set_visibility(Visibility::Hidden) {
                            warn!("Failed to set visibility to Hidden from tray: {e}");
                        } else {
                            let cfg = state_for_menu.engine.config();
                            state_for_menu.persist_config_in_background(cfg);
                            state_for_menu.sync_tray_visibility(app, Visibility::Hidden);
                        }
                    }
                    "quit" => {
                        info!("Quitting RQShare from system tray");
                        state_for_menu.engine.stop();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _tray = tray_builder.build(app)?;

            app.manage(Arc::clone(&state));

            // Forward rqshare-core broadcast events to frontend & native OS notifications
            let app_handle = app.handle().clone();
            let state_for_events = Arc::clone(&state);
            let mut rx = engine.subscribe();
            tauri::async_runtime::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    match &ev {
                        RqShareEvent::IncomingRequest { request } => {
                            let count = request.files.len() + request.texts.len();
                            let summary = if request.files.len() == 1 && request.texts.is_empty() {
                                request.files[0].name.clone()
                            } else {
                                format!("{count} 個項目")
                            };
                            let body = format!(
                                "{} 想傳送 {} ({}) · 驗證碼 {}",
                                request.peer_name,
                                summary,
                                format_bytes_human(request.total_bytes),
                                request.pin_code
                            );
                            let _ = app_handle
                                .notification()
                                .builder()
                                .title("RQShare 收到傳送請求")
                                .body(body)
                                .show();
                            if !request.auto_accepted {
                                show_main_window(&app_handle);
                            }
                        }
                        RqShareEvent::VisibilityChanged { visibility } => {
                            state_for_events.sync_tray_visibility(&app_handle, *visibility);
                        }
                        _ => {}
                    }
                    let _ = app_handle.emit("rqshare://event", &ev);
                }
            });

            // Auto-start discovery & TCP receiver if enabled in settings
            if auto_start {
                let engine_start = Arc::clone(&engine);
                tauri::async_runtime::spawn(async move {
                    if let Err(e) = engine_start.start().await {
                        error!("Failed to auto-start RQShare discovery: {e}");
                    }
                });
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the main window minimizes to system tray so RQShare keeps receiving in background
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_peers,
            start_discovery,
            stop_discovery,
            set_visibility,
            save_config,
            set_device_trusted,
            respond_transfer,
            cancel_transfer,
            send_files,
            send_text,
            open_download_dir,
        ])
        .build(tauri::generate_context!())
        .expect("error while building RQShare Tauri application");

    app.run(|app_handle, event| {
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = event {
            show_main_window(app_handle);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (app_handle, event);
    });
}
