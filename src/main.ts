import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";

type DeviceType = "unknown" | "phone" | "tablet" | "laptop";
type Visibility = "everyone" | "hidden";
type TransferDirection = "incoming" | "outgoing";
type TransferState =
  | "connecting"
  | "waiting_for_consent"
  | "transferring"
  | "completed"
  | "rejected"
  | "canceled"
  | "failed";

interface PeerDevice {
  endpoint_id: string;
  name: string;
  device_type: DeviceType;
  visibility: Visibility;
  addresses: string[];
  port: number;
  fullname: string;
  last_seen_ms: number;
}

interface TransferFileInfo {
  payload_id: number;
  name: string;
  size: number;
  mime_type: string;
  parent_folder?: string | null;
}

interface TransferTextInfo {
  payload_id: number;
  title: string;
  text_type: string;
  size: number;
}

interface IncomingTransferRequest {
  transfer_id: string;
  peer_endpoint_id: string;
  peer_name: string;
  peer_device_type: DeviceType;
  pin_code: string;
  files: TransferFileInfo[];
  texts: TransferTextInfo[];
  total_bytes: number;
  auto_accepted: boolean;
}

interface TransferProgress {
  transfer_id: string;
  direction: TransferDirection;
  peer_name: string;
  state: TransferState;
  pin_code: string;
  bytes_transferred: number;
  total_bytes: number;
  speed_mbps: number;
  current_file?: string | null;
  files_completed: number;
  total_files: number;
  saved_paths: string[];
  received_texts: string[];
  error?: string | null;
}

interface RqShareConfig {
  device_name: string;
  device_type: DeviceType;
  visibility: Visibility;
  download_dir: string;
  auto_accept_trusted: boolean;
  auto_start_discovery: boolean;
  trusted_devices: string[];
  listen_port: number;
}

interface EngineStatus {
  running: boolean;
  endpoint_id: string;
  listen_port: number;
  config: RqShareConfig;
}

type RqShareEvent =
  | { kind: "peer_discovered"; peer: PeerDevice }
  | { kind: "peer_lost"; endpoint_id: string }
  | { kind: "incoming_request"; request: IncomingTransferRequest }
  | { kind: "transfer_progress"; progress: TransferProgress }
  | { kind: "visibility_changed"; visibility: Visibility }
  | { kind: "discovery_state_changed"; running: boolean; listen_port: number; endpoint_id: string }
  | { kind: "error"; message: string };

// Application State
let engineStatus: EngineStatus | null = null;
const peers = new Map<string, PeerDevice>();
let selectedPeerId: string | null = null;
let queuedPaths: string[] = [];
const pendingRequests = new Map<string, IncomingTransferRequest>();
const transfers = new Map<string, TransferProgress>();
let activeModalTransferId: string | null = null;
let visibilityRequestSeq = 0;

// DOM helpers
const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;

function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function deviceIcon(dt: DeviceType): string {
  switch (dt) {
    case "phone":
      return "📱";
    case "tablet":
      return "📲";
    case "laptop":
      return "💻";
    default:
      return "🖥️";
  }
}

function basename(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

let toastTimer: number | undefined;
function showToast(msg: string) {
  const el = $<HTMLDivElement>("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el.classList.add("hidden"), 2800);
}

// Rendering
function renderStatus() {
  if (!engineStatus) return;
  const { config, running, listen_port, endpoint_id } = engineStatus;

  $<HTMLDivElement>("device-subtitle").textContent = running
    ? `${config.device_name} · ID ${endpoint_id} · Port ${listen_port}`
    : `${config.device_name} · 探索已暫停`;

  const pill = $<HTMLButtonElement>("visibility-pill");
  const visLabel = $<HTMLSpanElement>("visibility-label");
  if (config.visibility === "everyone") {
    pill.classList.add("pill-active");
    visLabel.textContent = "所有人可見";
  } else {
    pill.classList.remove("pill-active");
    visLabel.textContent = "隱藏模式";
  }

  $<HTMLButtonElement>("toggle-discovery-btn").textContent = running ? "探索中（點擊暫停）" : "已暫停（點擊啟動）";
  $<HTMLDivElement>("engine-meta").textContent = `Endpoint: ${endpoint_id} · TCP Port: ${listen_port || "—"} · SO_RCVBUF/SNDBUF >= 1 MiB`;
}

function renderSettingsForm() {
  if (!engineStatus) return;
  const cfg = engineStatus.config;
  $<HTMLInputElement>("cfg-device-name").value = cfg.device_name;
  $<HTMLInputElement>("cfg-download-dir").value = cfg.download_dir;
  $<HTMLSelectElement>("cfg-visibility").value = cfg.visibility;
  $<HTMLInputElement>("cfg-auto-accept").checked = cfg.auto_accept_trusted;
  $<HTMLInputElement>("cfg-auto-discovery").checked = cfg.auto_start_discovery;

  const listEl = $<HTMLDivElement>("trusted-list");
  if (!cfg.trusted_devices || cfg.trusted_devices.length === 0) {
    listEl.innerHTML = `<span class="muted">尚無已信任的裝置</span>`;
  } else {
    listEl.innerHTML = cfg.trusted_devices
      .map(
        (name) => `
      <span class="chip">
        <span class="chip-name">${escapeHtml(name)}</span>
        <button class="chip-remove" data-untrust="${escapeHtml(name)}" title="移除信任">×</button>
      </span>`
      )
      .join("");
    listEl.querySelectorAll<HTMLButtonElement>("[data-untrust]").forEach((btn) => {
      btn.onclick = async () => {
        const target = btn.dataset.untrust!;
        engineStatus = await invoke<EngineStatus>("set_device_trusted", {
          deviceName: target,
          trusted: false,
        });
        renderSettingsForm();
        showToast(`已從信任清單移除「${target}」`);
      };
    });
  }
}

function renderPeers() {
  const container = $<HTMLDivElement>("peer-list");
  const list = Array.from(peers.values());

  if (selectedPeerId && !peers.has(selectedPeerId)) {
    selectedPeerId = null;
  }

  if (list.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="radar"></div>
        <p>正在搜尋同一區域網路中的手機與電腦…</p>
        <span class="muted">請確認對方已開啟 Quick Share 並設為「所有人可見」</span>
      </div>`;
  } else {
    container.innerHTML = list
      .map((p) => {
        const selected = p.endpoint_id === selectedPeerId ? "selected" : "";
        const ip = p.addresses[0] ?? "";
        return `
        <div class="peer-card ${selected}" data-peer-id="${escapeHtml(p.endpoint_id)}">
          <div class="peer-icon">${deviceIcon(p.device_type)}</div>
          <div class="peer-info">
            <div class="peer-name">${escapeHtml(p.name)}</div>
            <div class="peer-meta">${escapeHtml(p.endpoint_id)} · ${escapeHtml(ip)}:${p.port}</div>
          </div>
        </div>`;
      })
      .join("");

    container.querySelectorAll<HTMLDivElement>(".peer-card").forEach((card) => {
      card.onclick = () => {
        selectedPeerId = card.dataset.peerId ?? null;
        renderPeers();
        updateSendControls();
      };
    });
  }

  updateSendControls();
}

function renderQueuedFiles() {
  const container = $<HTMLDivElement>("queued-files");
  const clearBtn = $<HTMLButtonElement>("clear-queue-btn");

  if (queuedPaths.length === 0) {
    container.classList.add("hidden");
    clearBtn.classList.add("hidden");
    container.innerHTML = "";
  } else {
    container.classList.remove("hidden");
    clearBtn.classList.remove("hidden");
    container.innerHTML = queuedPaths
      .map(
        (p, idx) => `
      <span class="chip" title="${escapeHtml(p)}">
        <span class="chip-name">📄 ${escapeHtml(basename(p))}</span>
        <button class="chip-remove" data-remove-idx="${idx}">×</button>
      </span>`
      )
      .join("");
    container.querySelectorAll<HTMLButtonElement>("[data-remove-idx]").forEach((btn) => {
      btn.onclick = () => {
        const idx = Number(btn.dataset.removeIdx);
        queuedPaths.splice(idx, 1);
        renderQueuedFiles();
        updateSendControls();
      };
    });
  }
}

function updateSendControls() {
  const hint = $<HTMLParagraphElement>("selected-peer-hint");
  const sendFilesBtn = $<HTMLButtonElement>("send-files-btn");
  const sendTextBtn = $<HTMLButtonElement>("send-text-btn");
  const textVal = $<HTMLInputElement>("text-share-input").value.trim();

  const peer = selectedPeerId ? peers.get(selectedPeerId) : null;
  if (peer) {
    hint.textContent = `目標裝置：${peer.name} (${peer.endpoint_id})`;
  } else {
    hint.textContent = "請先從左側選擇目標裝置";
  }

  sendFilesBtn.disabled = !peer || queuedPaths.length === 0;
  sendFilesBtn.textContent =
    queuedPaths.length > 0 ? `傳送 ${queuedPaths.length} 個檔案` : "開始傳送檔案";
  sendTextBtn.disabled = !peer || textVal.length === 0;
}

function stateLabel(state: TransferState): string {
  switch (state) {
    case "connecting":
      return "連線中…";
    case "waiting_for_consent":
      return "等待對方確認…";
    case "transferring":
      return "傳輸中";
    case "completed":
      return "已完成";
    case "rejected":
      return "已拒絕";
    case "canceled":
      return "已取消";
    case "failed":
      return "傳輸失敗";
  }
}

function renderTransfers() {
  const listEl = $<HTMLDivElement>("transfers-list");
  const badge = $<HTMLSpanElement>("transfer-badge");

  const activeCount = Array.from(transfers.values()).filter(
    (t) =>
      t.state === "connecting" ||
      t.state === "waiting_for_consent" ||
      t.state === "transferring"
  ).length;
  const totalBadge = activeCount + pendingRequests.size;
  if (totalBadge > 0) {
    badge.textContent = String(totalBadge);
    badge.classList.remove("hidden");
  } else {
    badge.classList.add("hidden");
  }

  const items = Array.from(transfers.values()).reverse();
  if (items.length === 0) {
    listEl.innerHTML = `
      <div class="empty-state">
        <p>目前沒有進行中或已完成的傳輸</p>
        <span class="muted">關閉視窗時 RQShare 會縮進系統匣背景常駐接收</span>
      </div>`;
    return;
  }

  listEl.innerHTML = items
    .map((t) => {
      const pct =
        t.total_bytes > 0
          ? Math.min(100, (t.bytes_transferred / t.total_bytes) * 100)
          : t.state === "completed"
          ? 100
          : 0;
      const dirText = t.direction === "incoming" ? "來自" : "傳送至";
      const fillClass =
        t.state === "completed"
          ? "done"
          : t.state === "failed" || t.state === "rejected" || t.state === "canceled"
          ? "error"
          : "";
      const canCancel =
        t.state === "connecting" ||
        t.state === "waiting_for_consent" ||
        t.state === "transferring";
      const rateStr =
        t.speed_mbps > 0 ? `${t.speed_mbps.toFixed(1)} MB/s` : stateLabel(t.state);
      const pinStr = t.pin_code ? ` · PIN ${t.pin_code}` : "";

      const textsHtml =
        t.received_texts.length > 0
          ? t.received_texts
              .map(
                (txt) =>
                  `<div class="received-text-box"><strong>收到的文字：</strong>${escapeHtml(
                    txt
                  )}</div>`
              )
              .join("")
          : "";

      return `
      <div class="transfer-card">
        <div class="transfer-top">
          <div class="transfer-title">${dirText} ${escapeHtml(t.peer_name)}${escapeHtml(pinStr)}</div>
          <div class="inline-row">
            <span class="transfer-rate">${escapeHtml(rateStr)}</span>
            ${
              canCancel
                ? `<button class="btn btn-ghost btn-sm" data-cancel-id="${escapeHtml(
                    t.transfer_id
                  )}">取消</button>`
                : ""
            }
          </div>
        </div>
        <div class="progress-track">
          <div class="progress-fill ${fillClass}" style="width: ${pct.toFixed(1)}%"></div>
        </div>
        <div class="transfer-sub">
          <span>${escapeHtml(t.current_file ?? stateLabel(t.state))} (${t.files_completed}/${t.total_files})</span>
          <span>${formatBytes(t.bytes_transferred)} / ${formatBytes(t.total_bytes)} (${pct.toFixed(0)}%)</span>
        </div>
        ${textsHtml}
      </div>`;
    })
    .join("");

  listEl.querySelectorAll<HTMLButtonElement>("[data-cancel-id]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await invoke("cancel_transfer", { transferId: btn.dataset.cancelId });
        showToast("已請求取消傳輸");
      } catch (e) {
        showToast(`取消失敗: ${e}`);
      }
    };
  });
}

function showIncomingModal(req: IncomingTransferRequest) {
  activeModalTransferId = req.transfer_id;
  $<HTMLHeadingElement>("modal-peer-name").textContent = `${deviceIcon(req.peer_device_type)} ${req.peer_name}`;
  $<HTMLDivElement>("modal-pin").textContent = req.pin_code.split("").join(" ");
  $<HTMLInputElement>("modal-trust-checkbox").checked = false;

  const itemsEl = $<HTMLDivElement>("modal-items");
  const rows: string[] = [];
  for (const f of req.files) {
    rows.push(
      `<div class="modal-item-row"><span>📄 ${escapeHtml(f.name)}</span><span class="muted">${formatBytes(
        f.size
      )}</span></div>`
    );
  }
  for (const t of req.texts) {
    rows.push(
      `<div class="modal-item-row"><span>📝 ${escapeHtml(t.title)} (${escapeHtml(
        t.text_type
      )})</span><span class="muted">${formatBytes(t.size)}</span></div>`
    );
  }
  itemsEl.innerHTML = rows.join("");
  $<HTMLDivElement>("modal-total").textContent = `共 ${req.files.length + req.texts.length} 個項目 · 總計 ${formatBytes(
    req.total_bytes
  )}`;
  $<HTMLDivElement>("incoming-modal").classList.remove("hidden");
}

function closeIncomingModalAndShowNext() {
  activeModalTransferId = null;
  $<HTMLDivElement>("incoming-modal").classList.add("hidden");
  const next = pendingRequests.values().next().value as IncomingTransferRequest | undefined;
  if (next) {
    showIncomingModal(next);
  }
}

function switchTab(tabName: string) {
  document.querySelectorAll<HTMLButtonElement>(".tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll<HTMLElement>(".view").forEach((v) => {
    v.classList.toggle("active", v.id === `view-${tabName}`);
  });
}

async function init() {
  // Tab switching
  document.querySelectorAll<HTMLButtonElement>(".tab").forEach((btn) => {
    btn.onclick = () => switchTab(btn.dataset.tab!);
  });

  // Visibility quick toggle pill (handles rapid repeated clicks safely in order)
  $<HTMLButtonElement>("visibility-pill").onclick = async () => {
    if (!engineStatus) return;
    const next: Visibility =
      engineStatus.config.visibility === "everyone" ? "hidden" : "everyone";
    const reqSeq = ++visibilityRequestSeq;
    // Optimistically reflect target state so rapid clicks alternate deterministically
    engineStatus = {
      ...engineStatus,
      config: { ...engineStatus.config, visibility: next },
    };
    renderStatus();
    renderSettingsForm();

    try {
      const updated = await invoke<EngineStatus>("set_visibility", { visibility: next });
      if (reqSeq === visibilityRequestSeq) {
        engineStatus = updated;
        renderStatus();
        renderSettingsForm();
        showToast(
          updated.config.visibility === "everyone" ? "已設為所有人可見" : "已切換為隱藏模式"
        );
      }
    } catch (e) {
      if (reqSeq === visibilityRequestSeq) {
        try {
          engineStatus = await invoke<EngineStatus>("get_status");
          renderStatus();
          renderSettingsForm();
        } catch {
          // ignore secondary status fetch error
        }
        showToast(`切換可見性失敗: ${e}`);
      }
    }
  };

  // Toggle discovery
  $<HTMLButtonElement>("toggle-discovery-btn").onclick = async () => {
    if (!engineStatus) return;
    try {
      if (engineStatus.running) {
        await invoke("stop_discovery");
        peers.clear();
        renderPeers();
      } else {
        await invoke("start_discovery");
      }
      engineStatus = await invoke<EngineStatus>("get_status");
      renderStatus();
    } catch (e) {
      showToast(`操作失敗: ${e}`);
    }
  };

  // Click to pick files via native dialog
  const dropzone = $<HTMLDivElement>("dropzone");
  dropzone.onclick = async () => {
    const selected = await open({ multiple: true, directory: false });
    if (!selected) return;
    const arr = Array.isArray(selected) ? selected : [selected];
    for (const p of arr) {
      if (!queuedPaths.includes(p)) queuedPaths.push(p);
    }
    renderQueuedFiles();
    updateSendControls();
  };

  // Native Tauri v2 OS Drag & Drop file paths
  await getCurrentWebview().onDragDropEvent((event) => {
    if (event.payload.type === "over" || event.payload.type === "enter") {
      dropzone.classList.add("drag-over");
    } else if (event.payload.type === "leave") {
      dropzone.classList.remove("drag-over");
    } else if (event.payload.type === "drop") {
      dropzone.classList.remove("drag-over");
      for (const p of event.payload.paths) {
        if (!queuedPaths.includes(p)) queuedPaths.push(p);
      }
      renderQueuedFiles();
      updateSendControls();
      switchTab("send");
    }
  });

  $<HTMLButtonElement>("clear-queue-btn").onclick = () => {
    queuedPaths = [];
    renderQueuedFiles();
    updateSendControls();
  };

  $<HTMLInputElement>("text-share-input").oninput = () => updateSendControls();

  // Send files
  $<HTMLButtonElement>("send-files-btn").onclick = async () => {
    if (!selectedPeerId || queuedPaths.length === 0) return;
    const target = selectedPeerId;
    const filesToSend = [...queuedPaths];
    queuedPaths = [];
    renderQueuedFiles();
    updateSendControls();
    switchTab("transfers");
    try {
      await invoke<TransferProgress>("send_files", {
        endpointId: target,
        paths: filesToSend,
      });
      showToast("檔案傳送完成");
    } catch (e) {
      showToast(`傳送未完成: ${e}`);
    }
  };

  // Send text / URL
  $<HTMLButtonElement>("send-text-btn").onclick = async () => {
    const input = $<HTMLInputElement>("text-share-input");
    const content = input.value.trim();
    if (!selectedPeerId || !content) return;
    const target = selectedPeerId;
    input.value = "";
    updateSendControls();
    switchTab("transfers");
    try {
      await invoke<TransferProgress>("send_text", {
        endpointId: target,
        title: content.startsWith("http") ? "Shared URL" : "Shared Text",
        content,
      });
      showToast("文字傳送完成");
    } catch (e) {
      showToast(`傳送失敗: ${e}`);
    }
  };

  // Incoming modal Accept / Reject
  $<HTMLButtonElement>("modal-accept-btn").onclick = async () => {
    if (!activeModalTransferId) return;
    const req = pendingRequests.get(activeModalTransferId);
    const shouldTrust = $<HTMLInputElement>("modal-trust-checkbox").checked;
    pendingRequests.delete(activeModalTransferId);
    const tid = activeModalTransferId;
    closeIncomingModalAndShowNext();
    switchTab("transfers");

    if (shouldTrust && req) {
      engineStatus = await invoke<EngineStatus>("set_device_trusted", {
        deviceName: req.peer_name,
        trusted: true,
      });
      renderSettingsForm();
    }
    await invoke("respond_transfer", { transferId: tid, accept: true });
    renderTransfers();
  };

  $<HTMLButtonElement>("modal-reject-btn").onclick = async () => {
    if (!activeModalTransferId) return;
    const tid = activeModalTransferId;
    pendingRequests.delete(tid);
    closeIncomingModalAndShowNext();
    await invoke("respond_transfer", { transferId: tid, accept: false });
    renderTransfers();
  };

  // Open download directory
  $<HTMLButtonElement>("open-downloads-btn").onclick = async () => {
    try {
      await invoke("open_download_dir");
    } catch (e) {
      showToast(`無法開啟資料夾: ${e}`);
    }
  };

  // Pick download directory
  $<HTMLButtonElement>("pick-dir-btn").onclick = async () => {
    const picked = await open({ directory: true, multiple: false });
    if (typeof picked === "string") {
      $<HTMLInputElement>("cfg-download-dir").value = picked;
    }
  };

  // Save settings
  $<HTMLButtonElement>("save-settings-btn").onclick = async () => {
    if (!engineStatus) return;
    const updated: RqShareConfig = {
      ...engineStatus.config,
      device_name: $<HTMLInputElement>("cfg-device-name").value.trim() || "RQShare Desktop",
      download_dir: $<HTMLInputElement>("cfg-download-dir").value.trim(),
      visibility: $<HTMLSelectElement>("cfg-visibility").value as Visibility,
      auto_accept_trusted: $<HTMLInputElement>("cfg-auto-accept").checked,
      auto_start_discovery: $<HTMLInputElement>("cfg-auto-discovery").checked,
    };
    try {
      engineStatus = await invoke<EngineStatus>("save_config", { config: updated });
      renderStatus();
      renderSettingsForm();
      showToast("設定已儲存並套用");
    } catch (e) {
      showToast(`儲存失敗: ${e}`);
    }
  };

  // Subscribe to backend events
  await listen<RqShareEvent>("rqshare://event", (event) => {
    const payload = event.payload;
    switch (payload.kind) {
      case "peer_discovered":
        peers.set(payload.peer.endpoint_id, payload.peer);
        renderPeers();
        break;
      case "peer_lost":
        peers.delete(payload.endpoint_id);
        renderPeers();
        break;
      case "incoming_request":
        if (!payload.request.auto_accepted) {
          pendingRequests.set(payload.request.transfer_id, payload.request);
          if (!activeModalTransferId) {
            showIncomingModal(payload.request);
          }
        } else {
          showToast(`自動接受來自「${payload.request.peer_name}」的傳輸`);
          switchTab("transfers");
        }
        renderTransfers();
        break;
      case "transfer_progress":
        transfers.set(payload.progress.transfer_id, payload.progress);
        renderTransfers();
        break;
      case "visibility_changed":
        if (engineStatus) {
          engineStatus.config.visibility = payload.visibility;
          renderStatus();
          renderSettingsForm();
        }
        break;
      case "discovery_state_changed":
        if (engineStatus) {
          engineStatus.running = payload.running;
          engineStatus.listen_port = payload.listen_port;
          engineStatus.endpoint_id = payload.endpoint_id;
          renderStatus();
        }
        break;
      case "error":
        showToast(`錯誤: ${payload.message}`);
        break;
    }
  });

  // Hydrate initial state
  engineStatus = await invoke<EngineStatus>("get_status");
  const initialPeers = await invoke<PeerDevice[]>("get_peers");
  for (const p of initialPeers) {
    peers.set(p.endpoint_id, p);
  }
  renderStatus();
  renderSettingsForm();
  renderPeers();
  renderTransfers();
}

window.addEventListener("DOMContentLoaded", () => {
  init().catch((err) => console.error("RQShare init error:", err));
});
