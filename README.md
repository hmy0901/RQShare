# RQShare

**RQShare** 是一款以 Rust 與 Tauri v2 打造的跨平台（Windows 11 與 macOS）**Quick Share / Nearby Share** 桌面應用程式。專注於高穩定性、低資源佔用與極致區域網路吞吐量，旨在跑滿 Wi-Fi 6 / 有線區域網路的實體頻寬。

## ✨ 核心特色

- **原生高速傳輸引擎 (`rqshare-core`)**
  - TCP Socket 預調優：監聽端與連線端皆設定 `SO_RCVBUF` / `SO_SNDBUF` ≥ 1 MiB（優先請求 4 MiB → 2 MiB → 1 MiB）並啟用 `TCP_NODELAY` 與 TCP Keepalive。
  - **512 KiB 非同步串流管線**：透過 `tokio` 有界管線重疊磁碟 I/O、AES-256-CBC/HMAC-SHA256 加解密與網路緩衝寫入，避免小封包阻塞。
  - **完整協定與安全加密**：實作 mDNS `_FC9F5ED42C8A._tcp.local.` 廣播與探索、Protobuf `OfflineFrame` / `PayloadTransferFrame`、UKEY2 雙向安全握手、4 位數 PIN 安全驗證碼推導以及 `SecureMessage`（AES-256-CBC + HMAC-SHA256）端對端加密通道。
  - **安全寫檔與錯誤清理**：接收端先寫入暫存 `.rqpart` 檔並於完成後原子重新命名；取消或異常中斷時自動清理暫存檔，同時阻擋路徑穿越（Path Traversal）與檔名衝突。
- **輕量跨平台桌面應用 (`Tauri v2`)**
  - **系統匣背景常駐**：關閉主視窗自動縮進系統匣（Windows 通知區域 / macOS 選單列），右鍵可快速切換「所有人可見 / 隱藏模式」、開啟主介面或結束程式。
  - **收發一體極簡介面**：支援原生作業系統多檔拖放（Drag & Drop）、點擊選檔、純文字 / 網址分享、即時 MB/s 速率與進度條、系統原生通知與 4 位數驗證碼確認卡片。
  - **信任裝置與彈性設定**：自訂本機顯示名稱、預設儲存資料夾（預設為系統 Downloads）、已信任裝置自動接受與啟動自動探索。

## 🗂️ 專案結構

```text
RQShare/
├── crates/
│   ├── rqshare-core/     # Quick Share 核心協定、mDNS 探索、UKEY2 加密與高速串流引擎
│   └── rqshare-cli/      # 測試與診斷用命令列工具（scan / receive / send）
├── src/                  # 原生 TypeScript + HTML/CSS 輕量前端介面
├── src-tauri/            # Tauri v2 桌面端後端、系統匣、原生通知與設定持久化
└── .github/workflows/    # Windows x64 & macOS Universal 自動編譯與 Release Workflow
```

## 🔐 防火牆與區域網路權限設定

RQShare 使用 **mDNS (UDP 5353)** 進行區域網路裝置探索，並使用 **TCP 動態連接埠**進行高速點對點傳輸。首次啟動時請確認以下系統權限已放行：

### Windows 11 防火牆放行說明
1. 首次啟動 RQShare 時，Windows Defender 防火牆會彈出安全性警訊，請勾選 **「私人網路（例如我的家用或公司網路）」** 並點選 **「允許存取」**。
2. 請確認目前連線的 Wi-Fi 或乙太網路設定檔為 **「私人網路（Private）」**，而非「公用網路（Public）」，否則 Windows 預設會封鎖 mDNS 與入站 TCP 連線。
3. 若先前誤按拒絕，可開啟 **Windows 安全性 → 防火牆與網路保護 → 允許應用程式通過防火牆**，找到 `RQShare`（或 `rqshare.exe`）並勾選「私人」放行；或以系統管理員權限在 PowerShell 執行：
   ```powershell
   New-NetFirewallRule -DisplayName "RQShare (LAN)" -Direction Inbound -Program "$env:LOCALAPPDATA\RQShare\rqshare.exe" -Action Allow -Profile Private
   ```

### macOS 區域網路權限放行說明
1. 在 macOS Sequoia (15) 及更新版本中，首次啟動 RQShare 時系統會提示 **「RQShare 想要尋找並連線到本機網路上的裝置」**，請點選 **「允許（Allow）」**。
2. 如需事後調整，請前往 **系統設定 → 隱私權與安全性 → 本機網路（Local Network）**，開啟 **RQShare** 開關。
3. 若開啟了 macOS 內建防火牆（**系統設定 → 網路 → 防火牆**），請點選「選項」並確認 **RQShare** 設為 **「允許連入連線」**。
4. 若從 GitHub Releases 下載未經 Apple 公證的 `.dmg` / `.app`，首次開啟時若系統提示無法驗證開發者，可在終端機解除隔離屬性後再開啟：
   ```bash
   xattr -cr /Applications/RQShare.app
   ```

## 🛠️ 從源碼編譯

### 環境需求
- **Rust**（建議最新 stable，支援 Edition 2021；核心 Protobuf 編譯使用 `protoc-bin-vendored`，**無需**手動安裝 `protoc`）
- **Node.js 22+** 與 `npm`
- **Windows**：Visual Studio Build Tools（Desktop development with C++）與 WebView2
- **macOS**：Xcode Command Line Tools（`xcode-select --install`）
- **Linux**（開發檢查用）：`libwebkit2gtk-4.1-dev`、`libgtk-3-dev`、`libayatana-appindicator3-dev`、`librsvg2-dev`、`libssl-dev`、`patchelf`

### 建置與測試指令

```bash
# 1. 安裝前端相依套件
npm install

# 2. 執行核心協定單元測試與本機迴路（Loopback）加密傳輸測試
cargo test --workspace

# 3. 檢查整個 Cargo Workspace 與前端編譯
npm run build
cargo check --workspace

# 4. 啟動桌面端開發模式
npm run tauri dev

# 5. 打包正式安裝檔（Windows: .msi / .exe；macOS: .dmg / .app）
npm run tauri build
```

### 使用 `rqshare-cli` 測試工具

```bash
# 掃描區域網路 Quick Share 裝置
cargo run -p rqshare-cli -- scan --seconds 8

# 啟動接收模式（自動接受並輸出即時 MB/s）
cargo run -p rqshare-cli -- receive --auto-accept --out ./downloads

# 直接傳送檔案或純文字至指定位址或 Endpoint ID
cargo run -p rqshare-cli -- send --addr 127.0.0.1:41234 ./sample.bin --text "https://github.com/hmy0901/RQShare"
```

## 🚀 自動建置與發布

專案內建 [`.github/workflows/build-and-release.yml`](.github/workflows/build-and-release.yml)：
- 支援在 GitHub Actions 頁面手動觸發（`workflow_dispatch`），自動建置 **Windows x64**（`.msi`、NSIS `.exe` 安裝檔、免安裝攜帶版 `.exe`）與 **macOS Universal**（Apple Silicon + Intel 通用 `.dmg` 與 `.app.zip`）並上傳至 Workflow Artifacts。
- 推送 `v*` 標籤（例如 `git tag v0.1.0 && git push origin v0.1.0`）時，將自動建立 GitHub Release 並附加所有雙平台安裝套件。

## 📄 授權條款

本專案採用 [MIT License](LICENSE) 授權。