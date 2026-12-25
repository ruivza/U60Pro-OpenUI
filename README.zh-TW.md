# U60Pro-OpenUI

[简体中文](README.md) | 繁體中文 | [English](README.en.md) | [Technical Reference (EN)](docs/TECHNICAL.md)

**中興 U60 Pro（MU5250，CN B31 韌體）** 的第三方管理介面：包含一個更好用的網頁控制台和一個機身觸控螢幕選單（DevUI），
在原廠系統之上增加無線中繼、eSIM 管理、Wi-Fi 裝置管理、Clash / WireGuard / Tailscale 代理和加密 DNS 等實用功能，同時做了多項針對 B31 的安全與穩定性優化。
滿足下列前提後，可用主安裝腳本安裝；不等於已完成目前版本的乾淨原廠機驗收。

本倉庫基於 [wgltony/U60Pro-OpenUI](https://github.com/wgltony/U60Pro-OpenUI)（`v1.2.9`）二次開發，
延續 [acloudpeng/U60Pro-OpenUI](https://github.com/acloudpeng/U60Pro-OpenUI)、[MU5250-OpenUI](https://github.com/dklasens/MU5250-OpenUI) 以及[致謝](#致謝)中的工作。
如果你想了解底層架構、防火牆規則、加密 DNS 與安全加固等技術細節，請直接查看英文技術文件：[Technical Reference (EN)](docs/TECHNICAL.md)。

![網頁控制台首頁：即時速率曲線、快捷控制中心、直供電與代理狀態](docs/images/readme/zh/web-home.png)

| 服務 | 位址 |
| --- | --- |
| 網頁控制台 | `http://192.168.0.1:8080/` |
| 需要登入的 API | `http://192.168.0.1:9090/` |
| SSH（只接受金鑰） | `ssh -p 2222 root@192.168.0.1` |

> [!WARNING]
> 只在 `MU5250_HW1.0` + `CN_ZTE_MU5250V1.0.0B31` 上測試過。安裝會開啟 ADB、關閉韌體自動更新，
> 並修改裝置的開機腳本。動手之前請先讀[安全說明](docs/SAFETY.md)（英文）。

## 一條指令安裝

需要一台 Mac 或 Linux 電腦。**鎖定 B31 首次安裝必須連接 USB 資料傳輸線，並能透過網路存取路由器**（Wi-Fi 有助於維持網路連線）；只連 Wi-Fi 不夠。已有 root SSH 的更新可以只走 Wi-Fi。

**下載安裝檔案前**，先取得路由器管理員密碼和外部提供的備份金鑰後綴。倉庫不提供後綴；可向[本倉庫 Issues](https://github.com/ruivza/U60Pro-OpenUI/issues)或上游支援管道詢問目前取得指引，不要公開後綴或備份。無法取得就先停止；已知 B31 不能用簡單 `strings` 提取，離線工具也不能代為取得。

```bash
git clone https://github.com/ruivza/U60Pro-OpenUI.git
cd U60Pro-OpenUI
bash install.sh --dry-run     # 先試執行，不寫入裝置；會下載並產生本機材料
bash install.sh               # 安裝；加 --with-tailscale 同時安裝 Tailscale
```

腳本會檢查電腦上的工具，下載並校驗本倉庫的發行檔案及加密 DNS 元件（SmartDNS），裝置仍鎖定時先開啟 ADB（需要路由器管理員密碼和備份金鑰後綴），
然後一次性裝好下面所有功能（帶備份快照和失敗復原嘗試）。逐步說明和常見問題見[安裝教學](docs/INSTALL.zh.md)（簡體中文）。

鎖定首次安裝復原前，互動執行必須輸入 `YES` 確認 USB 資料傳輸線已接到本機；非互動執行須明確加 `--acknowledge-usb`。空的 `adb devices` 清單不是接線證明；若有多台裝置，用 `--adb-serial` 指定，等待及部署都沿用該選擇。

之後更新：`bash install.sh --update`（保留密碼，略過沒有變更的部分）。

## 介面一覽

截圖皆來自倉庫內建的示範資料（`web-app/tools/mock_agent.py` 和觸控螢幕的預覽建置），不含真實裝置資訊。
介面語言為簡體中文和英文，截圖使用簡體中文介面。

### 網頁控制台

| | |
| --- | --- |
| ![無線中繼](docs/images/readme/zh/web-relay.png)<br>**無線中繼**：本機 QR 碼匯入、連接上游 Wi-Fi、儲存多個網路、掃描附近熱點 | ![加密 DNS](docs/images/readme/zh/web-router-doh.png)<br>**網路 → 路由器（加密 DNS）**：本地 / 遠端 DoH 預設、引導 DNS、Clash DNS 策略與依需求接管 |
| ![Clash 設定精靈](docs/images/readme/zh/web-proxy-clash.png)<br>**Clash**：分步設定精靈、訂閱、節點、依裝置分流 | ![WireGuard](docs/images/readme/zh/web-proxy-wireguard.png)<br>**WireGuard**：匯入設定、依裝置分流、即時交握與通道狀態 |
| ![Tailscale](docs/images/readme/zh/web-proxy-tailscale.png)<br>**Tailscale**：網頁上登入、出口節點、遠端管理 | ![用戶端](docs/images/readme/zh/web-clients.png)<br>**用戶端**：Wi-Fi / USB-C / 網路線裝置，一鍵封鎖與解除 |
| ![訊號](docs/images/readme/zh/web-signal.png)<br>**訊號**：5G / LTE 載波聚合詳情、基地台資訊、頻段與基地台鎖定 | ![eSIM](docs/images/readme/zh/web-esim.png)<br>**eSIM**：切換、QR 碼下載、重新命名、刪除設定檔 |
| ![DevUI 設定](docs/images/readme/zh/web-devui.png)<br>**DevUI**：4 位 PIN 鎖屏與 OLED 預覽、遠端鎖屏、開啟方式、亮度與閒置設定 | ![系統監控與直供電](docs/images/readme/zh/web-system.png)<br>**系統 → 監控**：電池健康、直供電 / 限充轉直供電模式、溫度與資源監控 |
| ![系統設定與時區](docs/images/readme/zh/web-settings.png)<br>**系統 → 設定**：全球 POSIX 時區預設、一鍵同步瀏覽器時區、TLS 自動校時與 USB 模式 | ![工具](docs/images/readme/zh/web-tools.png)<br>**系統 → 工具**：路由器日誌、訊號與連線事件記錄（CSV 下載） |

### 觸控螢幕（DevUI）

| | | | |
| --- | --- | --- | --- |
| ![狀態首頁](docs/images/readme/zh/screen-menu.png)<br>第 1 頁：即時速率曲線、代理 / DoH 狀態與 KPI | ![控制中心](docs/images/readme/zh/screen-controls.png)<br>第 2 頁：滑動控制中心快捷入口 | ![PIN 鎖屏](docs/images/readme/zh/screen-pin-lock.png)<br>4 位 PIN 鎖屏（5 次輸錯退避） | ![電池與直供電](docs/images/readme/zh/screen-battery.png)<br>電池、充電上限與直供電模式 |
| ![訊號](docs/images/readme/zh/screen-signal.png)<br>訊號、網路模式與速率曲線 | ![無線中繼](docs/images/readme/zh/screen-relay.png)<br>無線中繼 | ![Clash](docs/images/readme/zh/screen-clash.png)<br>Clash 模式與節點 | ![WireGuard](docs/images/readme/zh/screen-wireguard.png)<br>WireGuard 通道 |
| ![Tailscale](docs/images/readme/zh/screen-tailscale.png)<br>Tailscale 出口節點 | ![eSIM](docs/images/readme/zh/screen-esim.png)<br>eSIM 設定檔切換 | ![已連線裝置](docs/images/readme/zh/screen-wifi-devices.png)<br>已連線裝置與封鎖管理 | ![概覽](docs/images/readme/zh/screen-overview.png)<br>概覽、USB 共享與 SSH / ADB |

## 功能

- **代理**：WireGuard、Clash、Tailscale 三選一轉送流量，切換前確認，失敗自動還原。每種都有分步設定精靈。
  - **Clash**：隨安裝一起部署，最多儲存 5 個訂閱，支援節點群組、測速、規則 / 全域 / 直連切換、依裝置分流、連線與日誌檢視，以及可選的自動加密 DNS 與 **Cloudflare 節點優選 IP**。見 [Clash 文件](docs/CLASH.md)。
  - **WireGuard**：匯入服務商的 `.conf` 設定，支援儲存多份設定、全部裝置或指定裝置走通道，以及可選的通道內加密 DNS。見 [WireGuard 文件](docs/WIREGUARD.md)。
  - **Tailscale**（`--with-tailscale`）：在網頁上用登入連結或驗證金鑰登入、登出；Tailscale 模式（經出口節點上網）；
    **遠端管理**（子網路由，在任何地方透過 tailnet 存取路由器和區域網路，可與 Clash / WireGuard 同時使用）；
    Clash 或 WireGuard 接管的裝置同樣能存取 tailnet。
- **無線中繼**：連上既有的 Wi-Fi（家裡、飯店、辦公室）當作上網通道，省下行動數據；上游斷線或無法上網時自動回到行動網路。
  支援網頁端本機掃碼匯入 Wi-Fi QR 碼（圖片不上傳），最多儲存 8 個網路依序連線，支援需要網頁驗證的熱點；每個網路可選「避開 DFS 頻道」（預設關閉）。
  本分支為規避已觀察到的 AP/STA 衝突，中繼時由守護暫停與上游同頻段的熱點，保留另一頻段；這是目前策略，不是對所有韌體或硬體能力的絕對結論。守護會提交 UCI，並在 `/data` 留持久復原標記；開啟前準備另一頻段或 USB 備用管理通道。
  見 [Wi-Fi 中繼文件](docs/WIFI-UPLINK.md)。
- **Wi-Fi 與用戶端**：2.4G / 5G 開關、發射功率；檢視已連線裝置，在網頁或觸控螢幕上封鎖 / 解除封鎖（依裝置名稱識別隨機 MAC）。
- **訊號與行動網路**：載波和基地台詳情、網路模式、頻段與基地台鎖定、APN、簡訊、流量統計、TTL（預設值或自訂 1–255）。
- **開發中的 IMEI / NV 交易**（原始碼安裝明確指定 `--with-imei`）：網頁訊號頁與 DevUI 訊號區塊共用檢查、預覽、二次確認、備份、復原與重開後驗證。**尚未實機驗收，標準發布包不含此功能**；不是任意 NV 編輯器。見[限制與操作說明](docs/IMEI.zh.md)。
- **eSIM**：管理 SIM 卡槽中可插拔 eUICC 卡（9eSIM、5ber、eSTK.me 等）上的設定檔，功能對標 Android 上的 EasyEUICC：
  網頁上切換、重新命名、刪除，用啟用碼或 QR 碼圖片下載，處理通知；觸控螢幕上切換。基於 lpac。見 [eSIM 文件](docs/ESIM.md)。
- **加密 DNS（選用）**：在網頁「網路 → 路由器」依需求開啟與設定，內建一鍵連通性測試，不用改原廠系統設定。
  - **本地加密 DNS**：加密路由器和區域網路裝置的網域解析，不影響原廠封鎖規則與區網裝置存取；上游不可用時自動切回一般 DNS 防斷線，開啟 Tailscale 出口節點或連接飯店／公共 Wi-Fi 驗證頁時也會自動避讓。
  - **搭配 Clash / WireGuard**：可選擇自動接管 Clash DNS（規則 / 全域 / 直連分流），或開啟 WireGuard 通道內加密 DNS。
  - 底層實作與網路架構詳見 [Technical Reference (EN)](docs/TECHNICAL.md)。
- **電池、直供電與系統**：支援三種供電模式（標準充電 / 充至 80% 自動轉直供電 / 純直供電並附低電量保護底線，拔掉 USB-C 電源 0 ms 自動切回電池不斷電）、全球 POSIX 時區與 TLS 自動校時、溫度與資源監控、停止廠商服務與釋放記憶體、關機與重新開機。
- **USB**：USB 網路共享開關，RNDIS / ECM 模式切換。
- **日誌與診斷**：路由器輪替日誌（中繼、Tailscale、封鎖事件），訊號記錄與連線事件記錄（CSV 下載），AT 主控台。
- **觸控選單（DevUI）**：裝置 320×480 螢幕上的 3 頁可滑動流暢介面，語言跟隨網頁，平滑字型與離線 Material 圖示。第 1 頁狀態首頁顯示目前上行、即時速率曲線、代理 / DoH 狀態與線上裝置數；第 2–3 頁為控制中心與功能入口，支援在網頁上自訂顯示項目，並提供 **4 位 PIN 鎖屏**（連續輸錯 5 次 5 分鐘退避、自動鎖屏、網頁遠端鎖屏/解鎖與鎖定態指令硬攔截）。見[螢幕文件](docs/SCREEN.md)。
- **有校驗的部署**：核對裝置身分和檔案校驗碼，保留快照並在觀測到部署失敗時嘗試復原；不是任何失敗都精確還原的保證。新快照包含目前 UCI / 自有 sidecar（含 `smartdns`）生命週期覆蓋，舊快照只有舊覆蓋範圍，見[回退邊界](docs/DEPLOYMENT.md#rollback-scope-and-limits)。
- **安全與日常體驗優化（相較上游 `v1.2.9`）**：
  - 後台網頁服務更抗異常請求，防暴力猜 PIN 與惡意網頁跨站存取；
  - 針對 B31 韌體修復多項實機問題：防止部分流量繞過代理／通道或意外斷線、自動校準開機時間偏差、修復簡訊 Emoji 和部分寄件人顯示亂碼、提升飯店 Wi-Fi 網頁驗證穩定性、避免誤切 B31 不支援的 USB 模式。
  - 完整安全改動與技術說明見 [Technical Reference (EN)](docs/TECHNICAL.md)。

原始碼、離線 / mock 測試與 CI 不等於目前乾淨原廠 B31 的首次安裝、冷啟動、故障復原驗收；實體 eSIM、無線頻段復原、DevUI 監督和 Windows 首次安裝仍需各自的實機證據。

設定不會上傳專案伺服器，但路由器與電腦都含私密材料：電腦保留加密原始復原備份，獨立 dry-run / 保留工作目錄可能留下解密設定；主安裝程式正常結束時清理暫存目錄（異常終止可能來不及清理）。不要公開這些材料，也不要假設原廠備份含 Tailscale 身分。詳見[隱私說明](docs/DEPLOYMENT.md#privacy-and-recovery-material)。

網頁預設為簡體中文，可切換為英文。見[控制台文件](docs/DASHBOARD.md)。

## DevUI 快速上手

1. 在控制台側欄開啟 **DevUI**，點選 **打开 DevUI 屏幕**。
2. 在裝置上直接進入，有兩種方式，都要先在網頁上開啟並儲存：
   - **開機自動開啟 DevUI**：開機後等原廠介面啟動完成再開啟，關機充電時不會開啟；
   - **連按四次開啟 DevUI**：2.5 秒內短按四次電源鍵，每兩次之間不超過 0.7 秒。
3. 短按電源鍵讓螢幕休眠或喚醒；長按約 1.5 秒彈出電源選單，可關機、重新開機或返回原廠介面（關機和重新開機會再確認一次）。
   閒置到設定的時間（預設 2 分鐘）後螢幕熄滅，DevUI 保留；也可以改為返回原廠介面。
4. 亮度、閒置時間（30–600 秒）、閒置後的動作、啟動頁和選單功能都在同一個網頁上設定。儲存後顯示和選單立即生效，
   啟動頁在下次開啟 DevUI 時生效。

開機開啟和連按快捷方式預設關閉。原廠鎖定畫面擋不住連按：鎖定時連按四次，同樣會開啟 DevUI。
螢幕上始終有 **原厂界面** 和 **返回**（左上角）。離開 DevUI 不影響網路。

## 裝置

| **型號** | 中興 U60 Pro（MU5250） |
| --- | --- |
| **硬體** | `MU5250_HW1.0` |
| **韌體** | `CN_ZTE_MU5250V1.0.0B31` |
| **晶片** | 高通 Snapdragon X75（SDX75 / SDXPINN），4 × Cortex-A55 @ 2.2 GHz |

以上是開發所用裝置的資訊，不代表相容其他型號、硬體版本或韌體。

## 更新

- **macOS / Linux**：`bash install.sh --update`。
- **Windows**：在倉庫目錄雙擊 `deploy-windows.cmd` 或執行 `.\scripts\windows\deploy.ps1`。它把已經裝好、在 2222 連接埠開著 SSH 的裝置更新到與倉庫版本對應的發行版本
  （agent、網頁、觸控螢幕、lpac、Clash 核心及 SmartDNS），保留原本的密碼。選項見 `Get-Help .\scripts\windows\deploy.ps1 -Detailed`。
  用 Windows 首次安裝未經測試。

請勿使用上游的桌面安裝程式（Open U60 Pro Installer）：它安裝的是上游版本，會覆蓋本分支新增的功能。本分支沒有經過驗收的桌面分發；舊 GUI / `setup.sh` 教學均以目前 `install.sh` 為準。

每個[發行版本](https://github.com/ruivza/U60Pro-OpenUI/releases)都列出檔案及其 SHA-256 校驗碼（SmartDNS 由安裝腳本透過 `scripts/prepare-smartdns.py` 依固定 SHA-256 單獨校驗下載）。

<details>
<summary><b>從原始碼建置與手動部署</b></summary>

`bash install.sh --from-source` 會在本機建置所有元件再安裝。需要：

- Rust，帶 `aarch64-unknown-linux-musl` 目標，以及 `cargo-zigbuild`；
- Zig 0.14.1；主安裝腳本與手動建置均使用 `cargo zigbuild`，不要求另裝 musl 交叉 GCC；
- Python 3；
- Node.js `^20.19.0 || >=22.12.0` 和 npm；
- Clash 核心需要 Go 或 Docker。

也可以手動建置：

```sh
cargo zigbuild --locked --release -p zte-agent --target aarch64-unknown-linux-musl
(cd web-app && npm ci && npm run build)
mkdir -p build && tar czf build/dashboard-dist.tar.gz -C web-app/dist .
ZIG=/path/to/zig sh screen/build.sh
ZIG=/path/to/zig python3 scripts/prepare-lpac.py
python3 scripts/prepare-mihomo.py
python3 scripts/prepare-geodata.py
python3 scripts/prepare-wireguard.py
python3 scripts/prepare-smartdns.py       # 加密 DNS（Local / Remote DoH）
python3 scripts/prepare-tailscale.py      # 選用
```

螢幕程式、lpac、Clash 核心、WireGuard 工具、SmartDNS 和 Tailscale 的下載都固定了校驗碼。這些指令都不會連線或修改你的裝置。

用 `deploy-components.py` 部署到已經裝好 OpenUI 的裝置：

```sh
python3 scripts/deploy-components.py \
  --gateway 192.168.0.1 \
  --ssh-key ~/.ssh/id_ed25519 \
  --agent target/aarch64-unknown-linux-musl/release/zte-agent \
  --dashboard build/dashboard-dist.tar.gz \
  --screen build/screen/openui-screen \
  --lpac build/lpac/lpac \
  --mihomo build/mihomo/mihomo --mihomo-geodata build/mihomo/geo \
  --wireguard-tools build/wireguard/wg \
  --smartdns build/smartdns/smartdns \
  --keep-credentials --skip-unchanged \
  --dry-run
```

- `--keep-credentials`：保留裝置上現有的 agent 密碼和 PIN。
- `--skip-unchanged`：略過裝置上已有、校驗碼相同的元件。
- 先看試執行的結果，沒問題再拿掉 `--dry-run`。替換螢幕程式之前，先讓螢幕回到原廠介面。
- 新的螢幕程式要先通過一次有人看守的檢查（約三分鐘），網頁上的螢幕入口才會開放：
  `python3 scripts/verify-screen.py --gateway 192.168.0.1 --port 2222 --ssh-key ~/.ssh/id_ed25519`。

其他選項見[部署文件](docs/DEPLOYMENT.md)和[螢幕文件](docs/SCREEN.md)（英文）。

</details>

<details>
<summary><b>本機示範與檢查</b></summary>

不需要裝置。分別在兩個終端機中執行：

```sh
python3 web-app/tools/mock_agent.py --port 19090 --wireguard-demo
```

```sh
cd web-app
npm ci
npm run demo
```

開啟 Vite 給出的網址，用任意非空密碼登入。兩個服務都只監聽本機，模擬資料只存在記憶體中。

```sh
cargo test --locked -p zte-agent -p process-runner
python3 -m unittest discover -s tests -v
python3 scripts/check-api-contract.py
python3 scripts/check-device-secrets.py
(cd web-app && npm run build && npm run lint && npm test)
sh screen/build.sh --preview      # 觸控螢幕的本機預覽與自我測試，渲染圖在 build/screen/
# 選用（Linux root / CAP_NET_ADMIN）：執行真實 netns 加密 DNS 端到端測試 tests/doh-netns.sh
```

</details>

## 文件

- [安裝教學](docs/INSTALL.zh.md)（簡體中文）/ [Install guide](docs/INSTALL.md)
- [開啟 ADB](docs/ADB.zh.md)（簡體中文）/ [Enabling ADB](docs/ADB.md)：原廠 B31 開啟 ADB 的原理和步驟
- **[Technical Reference (English)](docs/TECHNICAL.md)**：本倉庫的底層架構、防火牆與路由細節、加密 DNS、安全加固清單與測試方法（英文專業文件）
- 其他專題文件（英文）：[部署](docs/DEPLOYMENT.md)、[安全](docs/SAFETY.md)、[控制台](docs/DASHBOARD.md)、[觸控螢幕](docs/SCREEN.md)、
  [Clash](docs/CLASH.md)、[WireGuard](docs/WIREGUARD.md)、[Wi-Fi 中繼](docs/WIFI-UPLINK.md)、[eSIM](docs/ESIM.md)、
  [Agent API](docs/AGENT.md)、[操作手冊](docs/OPERATIONS.md)

## 致謝

- [wgltony/U60Pro-OpenUI](https://github.com/wgltony/U60Pro-OpenUI)：本分支的直接上游（基於 `v1.2.9`）。
- [acloudpeng/U60Pro-OpenUI](https://github.com/acloudpeng/U60Pro-OpenUI)：上游所延續的前序分支。
- [dklasens/MU5250-OpenUI](https://github.com/dklasens/MU5250-OpenUI)：OpenUI 的後端、控制台、安裝程式和部署基礎。
- [ZweiChen](https://github.com/czwstc)：前序延續分支，包括中英文觸控選單。
- [jesther-ai/open-u60-pro](https://github.com/jesther-ai/open-u60-pro)：最初的 U60 開源專案，以及 OpenUI 所依賴的裝置存取工作。
- [amenekowo/mu5250_tweaking](https://github.com/amenekowo/mu5250_tweaking)：MU5250 硬體研究，以及觸控面板使用的 Atomic DRM 範例。
- [33333s/u60pro-devui](https://github.com/33333s/u60pro-devui)：DevUI 選單使用的 HTML/CSS RGB565 渲染器。
- [scoltzero/u60pro-devui-remix](https://github.com/scoltzero/u60pro-devui-remix)：觸控選單中裝置控制的參考。
- [estkme-group/lpac](https://github.com/estkme-group/lpac) 和 [OpenEUICC](https://gitea.angry.im/PeterCxy/OpenEUICC)：
  本專案執行的 eSIM LPA，以及 eSIM 頁面所參照的應用程式。
- [SadykovIV/ZTE_U60Pro](https://github.com/SadykovIV/ZTE_U60Pro)：在 B31 上驗證過的 eSIM 切換流程。
- [SmartDNS](https://github.com/pymumu/smartdns)、[Clash.Meta / mihomo](https://github.com/chen08209/Clash.Meta)、[Tailscale](https://github.com/tailscale/tailscale)、
  [WireGuard](https://www.wireguard.com/)，以及 litehtml、FreeType 和 GNU Unifont。

原作者和授權聲明皆已保留。本倉庫不包含中興韌體、私人設定或原始參考壓縮檔。

## 版權與授權

各部分的版權歸各自作者：
- OpenUI：David Klasens 和 Jesther Silvestre；
- 上游延續的分支：ZweiChen、acloudpeng、wgltony；
- 本分支新增的內容：ruivza。

| 元件 | 授權 |
| --- | --- |
| OpenUI agent、控制台和通用工具 | [MIT](LICENSE)，保留 David Klasens 和 Jesther Silvestre 的聲明 |
| 單獨建置的螢幕程式和改編的 DRM 程式碼 | [GPL-3.0-or-later](screen/LICENSE) |
| 內嵌的 GNU Unifont OTF 字型 | [SIL Open Font License 1.1](screen/FONT-LICENSE) |
| lpac（單獨的 eSIM 程式） | [AGPL-3.0-only](licenses/lpac/)，其中 libeuicc 為 LGPL-2.1-only，cJSON 為 MIT |
| Clash 核心 mihomo（單獨的程式） | GPL-3.0，原始碼見 [chen08209/Clash.Meta](https://github.com/chen08209/Clash.Meta) 和 `scripts/mihomo-patches/` |
| SmartDNS（單獨的加密 DNS 程式） | [GPL-3.0](licenses/smartdns/NOTICE)，原始碼見 [pymumu/smartdns](https://github.com/pymumu/smartdns) |
| 相依套件與下載的工具 | 各自上游的授權 |

見 [NOTICE](NOTICE)、[螢幕程式聲明](screen/NOTICE)和[保留的上游授權](licenses/)。根目錄的 MIT 授權不會改變 GPL 螢幕程式碼或第三方字型的授權。
散布 GPL 螢幕程式時，必須附上對應的原始碼和相關聲明；螢幕程式的原始碼和建置腳本都在本倉庫中。
