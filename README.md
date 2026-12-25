# U60Pro-OpenUI

简体中文 | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [Technical Reference (EN)](docs/TECHNICAL.md)

**中兴 U60 Pro（MU5250，CN B31 固件）** 的第三方管理界面：包含一个更好用的网页控制台和一个机身触摸屏菜单（DevUI），
在原厂系统之上增加无线中继、eSIM 管理、Wi-Fi 设备管理、Clash / WireGuard / Tailscale 代理和加密 DNS 等实用功能，同时做了多项针对 B31 的安全与稳定性优化。
满足下列前提后，可用主安装脚本安装；不等于已完成当前版本的干净原厂机验收。

本仓库基于 [wgltony/U60Pro-OpenUI](https://github.com/wgltony/U60Pro-OpenUI)（`v1.2.9`）二次开发，
延续 [acloudpeng/U60Pro-OpenUI](https://github.com/acloudpeng/U60Pro-OpenUI)、[MU5250-OpenUI](https://github.com/dklasens/MU5250-OpenUI) 以及[致谢](#致谢)中的工作。
如果你想了解底层架构、防火墙规则、加密 DNS 和安全加固等技术细节，请直接查看英文技术文档：[Technical Reference (EN)](docs/TECHNICAL.md)。

![网页控制台首页：实时速率曲线、快捷控制中心、直供电与代理状态](docs/images/readme/zh/web-home.png)

| 服务 | 地址 |
| --- | --- |
| 网页控制台 | `http://192.168.0.1:8080/` |
| 需要登录的 API | `http://192.168.0.1:9090/` |
| SSH（只认密钥） | `ssh -p 2222 root@192.168.0.1` |

> [!WARNING]
> 只在 `MU5250_HW1.0` + `CN_ZTE_MU5250V1.0.0B31` 上测试过。安装会开启 ADB、关闭固件自动更新，
> 并改动设备的启动脚本。动手之前请先读 [安全说明](docs/SAFETY.md)（英文）。

## 一条命令安装

需要一台 Mac 或 Linux 电脑。**锁定 B31 首装必须连接 USB 数据线，并能通过网络访问路由器**（Wi-Fi 有助于保持网络连接）；只连 Wi-Fi 不够。已有 root SSH 的更新可以只走 Wi-Fi。

**下载安装文件前**，先取得路由器管理员密码和外部提供的备份密钥后缀。仓库不提供后缀；可向[本仓库 Issues](https://github.com/ruivza/U60Pro-OpenUI/issues)或上游支持渠道询问当前获取指引，不要公开后缀或备份。无法取得就先停止；已知 B31 不能用简单 `strings` 提取，离线工具也不能代为取得。

```bash
git clone https://github.com/ruivza/U60Pro-OpenUI.git
cd U60Pro-OpenUI
bash install.sh --dry-run     # 先试运行，不写入设备；会下载并生成本机材料
bash install.sh               # 安装；加 --with-tailscale 同时安装 Tailscale
```

脚本会检查电脑上的工具，下载并校验本仓库的发布文件及加密 DNS 组件（SmartDNS），设备还锁着时先开启 ADB（需要路由器管理员密码和备份密钥后缀），
然后一次性装好下面所有功能（带备份快照和失败恢复尝试）。逐步说明和常见问题见 [安装教程](docs/INSTALL.zh.md)。

锁定首装恢复前，交互运行必须输入 `YES` 确认 USB 数据线已接到本机；非交互运行须显式加 `--acknowledge-usb`。空的 `adb devices` 列表不是接线证明；若有多台设备，用 `--adb-serial` 指定，等待及部署都沿用该选择。

以后更新：`bash install.sh --update`（保留密码，跳过没变的部分）。

## 界面一览

截图都来自仓库自带的演示数据（`web-app/tools/mock_agent.py` 和触摸屏的预览构建），不含真实设备信息。

### 网页控制台

| | |
| --- | --- |
| ![无线中继](docs/images/readme/zh/web-relay.png)<br>**无线中继**：本地二维码导入、连接上游 Wi-Fi、保存多个网络、扫描附近热点 | ![加密 DNS](docs/images/readme/zh/web-router-doh.png)<br>**网络 → 路由器（加密 DNS）**：本地 / 远程 DoH 预设、引导 DNS、Clash DNS 策略与按需接管 |
| ![Clash 设置向导](docs/images/readme/zh/web-proxy-clash.png)<br>**Clash**：分步设置向导、订阅、节点、按设备分流 | ![WireGuard](docs/images/readme/zh/web-proxy-wireguard.png)<br>**WireGuard**：导入配置、按设备分流、实时握手与隧道状态 |
| ![Tailscale](docs/images/readme/zh/web-proxy-tailscale.png)<br>**Tailscale**：网页上登录、出口节点、远程管理 | ![客户端](docs/images/readme/zh/web-clients.png)<br>**客户端**：Wi-Fi / USB-C / 网线设备，一键拉黑和解除 |
| ![信号](docs/images/readme/zh/web-signal.png)<br>**信号**：5G / LTE 载波聚合详情、小区信息、频段与小区锁定 | ![eSIM](docs/images/readme/zh/web-esim.png)<br>**eSIM**：切换、二维码下载、重命名、删除配置文件 |
| ![DevUI 设置](docs/images/readme/zh/web-devui.png)<br>**DevUI**：4 位 PIN 锁屏与 OLED 预览、远程锁屏、打开方式、亮度和闲置设置 | ![系统监控与直供电](docs/images/readme/zh/web-system.png)<br>**系统 → 监控**：电池健康、直供电 / 限充转直供电模式、温度与资源监控 |
| ![系统设置与时区](docs/images/readme/zh/web-settings.png)<br>**系统 → 设置**：全球 POSIX 时区预设、一键同步浏览器时区、TLS 自动校时与 USB 模式 | ![工具](docs/images/readme/zh/web-tools.png)<br>**系统 → 工具**：路由器日志、信号与连接事件记录（CSV 下载） |

### 触摸屏（DevUI）

| | | | |
| --- | --- | --- | --- |
| ![状态主页](docs/images/readme/zh/screen-menu.png)<br>第 1 页：实时速率曲线、代理 / DoH 状态与 KPI | ![控制中心](docs/images/readme/zh/screen-controls.png)<br>第 2 页：滑动控制中心快捷入口 | ![PIN 锁屏](docs/images/readme/zh/screen-pin-lock.png)<br>4 位 PIN 锁屏（5 次输错退避） | ![电池与直供电](docs/images/readme/zh/screen-battery.png)<br>电池、充电上限与直供电模式 |
| ![信号](docs/images/readme/zh/screen-signal.png)<br>信号、网络制式与速率曲线 | ![无线中继](docs/images/readme/zh/screen-relay.png)<br>无线中继 | ![Clash](docs/images/readme/zh/screen-clash.png)<br>Clash 模式与节点 | ![WireGuard](docs/images/readme/zh/screen-wireguard.png)<br>WireGuard 隧道 |
| ![Tailscale](docs/images/readme/zh/screen-tailscale.png)<br>Tailscale 出口节点 | ![eSIM](docs/images/readme/zh/screen-esim.png)<br>eSIM 配置文件切换 | ![已连接设备](docs/images/readme/zh/screen-wifi-devices.png)<br>已连接设备与拉黑管理 | ![概览](docs/images/readme/zh/screen-overview.png)<br>概览、USB 共享与 SSH / ADB |

## 功能

- **代理**：WireGuard、Clash、Tailscale 三选一转发流量，切换前确认，失败自动恢复原状。每种都有分步设置向导。
  - **Clash**：随安装一起部署，最多保存 5 个订阅，支持节点分组、测速、规则 / 全局 / 直连切换、按设备分流、连接与日志查看，以及可选的自动加密 DNS 与 **Cloudflare 节点优选 IP**。见 [Clash 文档](docs/CLASH.md)。
  - **WireGuard**：导入服务商的 `.conf` 配置，支持保存多份配置、全部设备或指定设备走隧道，以及可选的隧道内加密 DNS。见 [WireGuard 文档](docs/WIREGUARD.md)。
  - **Tailscale**（`--with-tailscale`）：在网页上用登录链接或认证密钥登录、退出；Tailscale 模式（经出口节点上网）；
    **远程管理**（子网路由，在任何地方通过 tailnet 访问路由器和局域网，可与 Clash / WireGuard 同时使用）；
    Clash 或 WireGuard 接管的设备同样能访问 tailnet。
- **无线中继**：连上已有的 Wi-Fi（家里、酒店、办公室）当作上网通道，省下蜂窝流量；上游断开或不能上网时自动回到蜂窝网络。
  支持网页端本地扫码导入 Wi-Fi 二维码（不上传图片），可保存 8 个网络按顺序连接，支持需要网页认证的热点；每个网络可选“避开 DFS 信道”（默认关闭）。
  本分支为规避已观测到的 AP/STA 冲突，中继时由守护暂停与上游同频段的热点，保留另一频段；这是当前策略，不是对所有固件或硬件能力的绝对结论。守护会提交 UCI，并在 `/data` 留持久恢复标记；开启前准备另一频段或 USB 备用管理通道。
  见 [Wi-Fi 中继文档](docs/WIFI-UPLINK.md)。
- **Wi-Fi 与客户端**：2.4G / 5G 开关、发射功率；查看已连接设备，在网页或触摸屏上拉黑 / 解除拉黑（按设备名识别随机 MAC）。
- **信号与蜂窝**：载波和小区详情、网络制式、频段与小区锁定、APN、短信、流量统计、TTL（预设值或自定义 1–255）。
- **开发中的 IMEI / NV 事务**（源码安装显式 `--with-imei`）：网页信号页与 DevUI 信号块共享检查、预览、二次确认、备份、恢复及重启后验证。**未实机验收，标准发布包不含此功能**；不是任意 NV 编辑器。见[边界与操作说明](docs/IMEI.zh.md)。
- **eSIM**：管理 SIM 卡槽里可插拔 eUICC 卡（9eSIM、5ber、eSTK.me 等）上的配置文件，功能对标 Android 上的 EasyEUICC：
  网页上切换、重命名、删除，用激活码或二维码图片下载，处理通知；触摸屏上切换。基于 lpac。见 [eSIM 文档](docs/ESIM.md)。
- **加密 DNS（可选）**：在网页「网络 → 路由器」按需开启和配置，内置一键连通性测试，不用改原厂系统设置。
  - **本地加密 DNS**：加密路由器和局域网设备的域名解析，不影响原厂屏蔽规则与局域网设备访问；上游不可用时自动切回普通 DNS 防断网，开启 Tailscale 出口节点或连接酒店/公共 Wi-Fi 认证页时也会自动避让。
  - **搭配 Clash / WireGuard**：可选择自动接管 Clash DNS（规则 / 全局 / 直连分流），或开启 WireGuard 隧道内加密 DNS。
  - 底层实现与网络架构详见 [Technical Reference (EN)](docs/TECHNICAL.md)。
- **电池、直供电与系统**：支持三种供电模式（标准充电 / 充至 80% 自动转直供电 / 纯直供电并带低电量保护底线，拔掉 USB-C 电源 0 ms 自动切回电池不断电）、全球 POSIX 时区与 TLS 自动校时、温度和资源监控、清理厂商服务和释放内存、关机和重启。
- **USB**：USB 网络共享开关，RNDIS / ECM 模式切换。
- **日志与诊断**：路由器滚动日志（中继、Tailscale、拉黑事件），信号记录和连接事件记录（CSV 下载），AT 控制台。
- **触摸屏菜单（DevUI）**：设备 320×480 屏幕上的 3 页可滑动流畅界面，语言跟随网页，平滑字体与离线 Material 图标。第 1 页状态主页显示当前上行、实时速率曲线、代理 / DoH 状态与在线设备数；第 2–3 页为控制中心与功能入口，支持在网页上自定义显示项，并提供 **4 位 PIN 锁屏**（连续输错 5 次 5 分钟退避、自动锁屏、网页远程锁屏/解锁与锁定态命令硬拦截）。见[屏幕文档](docs/SCREEN.md)。
- **有校验的部署**：核对设备身份和文件校验和，保留快照并在观测到部署失败时尝试恢复；不是任何失败都精确恢复的保证。新快照包含当前 UCI / 自有 sidecar（含 `smartdns`）生命周期覆盖，旧快照只有旧覆盖范围，见[回退边界](docs/DEPLOYMENT.md#rollback-scope-and-limits)。
- **安全与日常体验优化（相比上游 `v1.2.9`）**：
  - 后台网页服务更抗异常请求，防暴力猜 PIN 和恶意网页跨站访问；
  - 针对 B31 固件修复多项实机问题：防止部分流量绕过代理/隧道或意外断流、自动校准开机时间偏差、修复短信 Emoji 和部分发件人显示乱码、提升酒店 Wi-Fi 网页认证稳定性、避免误切 B31 不支持的 USB 模式。
  - 完整安全改动与技术说明见 [Technical Reference (EN)](docs/TECHNICAL.md)。

源码、离线 / mock 测试与 CI 不等于当前干净原厂 B31 的首装、冷启动、故障恢复验收；实体 eSIM、无线频段恢复、DevUI 监督和 Windows 首装仍需各自的实机证据。

配置不会上传项目服务器，但路由器与电脑都含私密材料：电脑保留加密原始恢复备份，独立 dry-run / 保留工作目录可能留下解密配置；主安装器正常退出时清理临时目录（异常终止可能来不及清理）。不要公开这些材料，也不要假设原厂备份含 Tailscale 身份。详见[隐私说明](docs/DEPLOYMENT.md#privacy-and-recovery-material)。

网页默认简体中文，可切换为英文。见[控制台文档](docs/DASHBOARD.md)。

## DevUI 快速上手

1. 在控制台侧栏打开 **DevUI**，点击 **打开 DevUI 屏幕**。
2. 在设备上直接进入，有两种方式，都要先在网页上打开并保存：
   - **开机自动打开 DevUI**：开机后等原厂界面启动完成再打开，关机充电时不会打开；
   - **连按四次打开 DevUI**：2.5 秒内短按四次电源键，每两次之间不超过 0.7 秒。
3. 短按电源键让屏幕休眠或唤醒；长按约 1.5 秒弹出电源菜单，可关机、重启或返回原厂界面（关机和重启会再确认一次）。
   闲置到设定的时间（默认 2 分钟）后屏幕熄灭，DevUI 保留；也可以改成返回原厂界面。
4. 亮度、闲置时间（30–600 秒）、闲置后的操作、启动页和菜单功能都在同一个网页上设置。保存后显示和菜单立即生效，
   启动页在下次打开 DevUI 时生效。

开机打开和连按快捷方式默认关闭。原厂锁屏挡不住连按：锁屏时连按四次，同样会打开 DevUI。
屏幕上始终有 **原厂界面** 和 **返回**（左上角）。退出 DevUI 不影响网络。

## 设备

| **型号** | 中兴 U60 Pro（MU5250） |
| --- | --- |
| **硬件** | `MU5250_HW1.0` |
| **固件** | `CN_ZTE_MU5250V1.0.0B31` |
| **芯片** | 高通骁龙 X75（SDX75 / SDXPINN），4 × Cortex-A55 @ 2.2 GHz |

以上是开发所用设备的信息，不代表兼容其他型号、硬件版本或固件。

## 更新

- **macOS / Linux**：`bash install.sh --update`。
- **Windows**：在仓库目录双击 `deploy-windows.cmd` 或运行 `.\scripts\windows\deploy.ps1`。它把已经装好、在 2222 端口开着 SSH 的设备更新到与仓库版本对应的发布版本
  （agent、网页、触摸屏、lpac、Clash 内核及 SmartDNS），保留原来的密码。选项见 `Get-Help .\scripts\windows\deploy.ps1 -Detailed`。
  用 Windows 第一次安装没有测试过。

不要使用上游的桌面安装器（Open U60 Pro Installer）：它安装的是上游版本，会覆盖本分支新增的功能。本分支没有经过验收的桌面分发；旧 GUI / `setup.sh` 教程均以当前 `install.sh` 为准。

每个[发布版本](https://github.com/ruivza/U60Pro-OpenUI/releases)都列出文件及其 SHA-256 校验和（SmartDNS 由安装脚本通过 `scripts/prepare-smartdns.py` 按固定 SHA-256 单独校验下载）。

<details>
<summary><b>从源码构建和手动部署</b></summary>

`bash install.sh --from-source` 会在本机构建全部组件再安装。需要：

- Rust，带 `aarch64-unknown-linux-musl` 目标，以及 `cargo-zigbuild`；
- Zig 0.14.1；主安装脚本与手动构建均使用 `cargo zigbuild`，不要求另装 musl 交叉 GCC；
- Python 3；
- Node.js `^20.19.0 || >=22.12.0` 和 npm；
- Clash 内核需要 Go 或 Docker。

也可以手动构建：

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
python3 scripts/prepare-tailscale.py      # 可选
```

屏幕程序、lpac、Clash 内核、WireGuard 工具、SmartDNS 和 Tailscale 的下载都固定了校验和。这些命令都不会连接或改动你的设备。

用 `deploy-components.py` 部署到已经装好 OpenUI 的设备：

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

- `--keep-credentials`：保留设备上现有的 agent 密码和 PIN。
- `--skip-unchanged`：跳过设备上已有、校验和相同的组件。
- 先看试运行的结果，没问题再去掉 `--dry-run`。替换屏幕程序之前，先让屏幕回到原厂界面。
- 新的屏幕程序要先通过一次有人值守的检查（约三分钟），网页上的屏幕入口才会开放：
  `python3 scripts/verify-screen.py --gateway 192.168.0.1 --port 2222 --ssh-key ~/.ssh/id_ed25519`。

其他选项见 [部署文档](docs/DEPLOYMENT.md) 和 [屏幕文档](docs/SCREEN.md)（英文）。

</details>

<details>
<summary><b>本地演示和检查</b></summary>

不需要设备。分别在两个终端里运行：

```sh
python3 web-app/tools/mock_agent.py --port 19090 --wireguard-demo
```

```sh
cd web-app
npm ci
npm run demo
```

打开 Vite 给出的地址，用任意非空密码登录。两个服务都只监听本机，模拟数据只在内存里。

```sh
cargo test --locked -p zte-agent -p process-runner
python3 -m unittest discover -s tests -v
python3 scripts/check-api-contract.py
python3 scripts/check-device-secrets.py
(cd web-app && npm run build && npm run lint && npm test)
sh screen/build.sh --preview      # 触摸屏的本机预览和自测，渲染图在 build/screen/
# 可选（Linux root / CAP_NET_ADMIN）：运行真实 netns 加密 DNS 端到端测试 tests/doh-netns.sh
```

</details>

## 文档

- [安装教程](docs/INSTALL.zh.md)（中文）/ [Install guide](docs/INSTALL.md)
- [开启 ADB](docs/ADB.zh.md)（中文）/ [Enabling ADB](docs/ADB.md)：原厂 B31 开启 ADB 的原理和步骤
- **[Technical Reference (English)](docs/TECHNICAL.md)**：本仓库的底层架构、防火墙与路由细节、加密 DNS、安全加固清单和测试方法（英文专业文档）
- 其他专题文档（英文）：[部署](docs/DEPLOYMENT.md)、[安全](docs/SAFETY.md)、[控制台](docs/DASHBOARD.md)、[触摸屏](docs/SCREEN.md)、
  [Clash](docs/CLASH.md)、[WireGuard](docs/WIREGUARD.md)、[Wi-Fi 中继](docs/WIFI-UPLINK.md)、[eSIM](docs/ESIM.md)、
  [Agent API](docs/AGENT.md)、[操作手册](docs/OPERATIONS.md)

## 致谢

- [wgltony/U60Pro-OpenUI](https://github.com/wgltony/U60Pro-OpenUI)：本分支的直接上游（基于 `v1.2.9`）。
- [acloudpeng/U60Pro-OpenUI](https://github.com/acloudpeng/U60Pro-OpenUI)：上游所延续的前序分支。
- [dklasens/MU5250-OpenUI](https://github.com/dklasens/MU5250-OpenUI)：OpenUI 的后端、控制台、安装器和部署基础。
- [ZweiChen](https://github.com/czwstc)：前序延续分支，包括中英文触摸屏菜单。
- [jesther-ai/open-u60-pro](https://github.com/jesther-ai/open-u60-pro)：最初的 U60 开源项目，以及 OpenUI 所依赖的设备访问工作。
- [amenekowo/mu5250_tweaking](https://github.com/amenekowo/mu5250_tweaking)：MU5250 硬件研究，以及触摸屏面板使用的 Atomic DRM 示例。
- [33333s/u60pro-devui](https://github.com/33333s/u60pro-devui)：DevUI 菜单使用的 HTML/CSS RGB565 渲染器。
- [scoltzero/u60pro-devui-remix](https://github.com/scoltzero/u60pro-devui-remix)：触摸屏菜单中设备控制的参考。
- [estkme-group/lpac](https://github.com/estkme-group/lpac) 和 [OpenEUICC](https://gitea.angry.im/PeterCxy/OpenEUICC)：
  本项目运行的 eSIM LPA，以及 eSIM 页面所参照的应用。
- [SadykovIV/ZTE_U60Pro](https://github.com/SadykovIV/ZTE_U60Pro)：在 B31 上验证过的 eSIM 切换流程。
- [SmartDNS](https://github.com/pymumu/smartdns)、[Clash.Meta / mihomo](https://github.com/chen08209/Clash.Meta)、[Tailscale](https://github.com/tailscale/tailscale)、
  [WireGuard](https://www.wireguard.com/)，以及 litehtml、FreeType 和 GNU Unifont。

原作者和许可证声明都已保留。本仓库不包含中兴固件、私人配置或原始参考压缩包。

## 版权和许可证

各部分的版权归各自作者：
- OpenUI：David Klasens 和 Jesther Silvestre；
- 上游延续的分支：ZweiChen、acloudpeng、wgltony；
- 本分支新增的内容：ruivza。

| 组件 | 许可证 |
| --- | --- |
| OpenUI agent、控制台和通用工具 | [MIT](LICENSE)，保留 David Klasens 和 Jesther Silvestre 的声明 |
| 单独构建的屏幕程序和改编的 DRM 代码 | [GPL-3.0-or-later](screen/LICENSE) |
| 内嵌的 GNU Unifont OTF 字体 | [SIL Open Font License 1.1](screen/FONT-LICENSE) |
| lpac（单独的 eSIM 程序） | [AGPL-3.0-only](licenses/lpac/)，其中 libeuicc 为 LGPL-2.1-only，cJSON 为 MIT |
| Clash 内核 mihomo（单独的程序） | GPL-3.0，源码见 [chen08209/Clash.Meta](https://github.com/chen08209/Clash.Meta) 和 `scripts/mihomo-patches/` |
| SmartDNS（单独的加密 DNS 程序） | [GPL-3.0](licenses/smartdns/NOTICE)，源码见 [pymumu/smartdns](https://github.com/pymumu/smartdns) |
| 依赖和下载的工具 | 各自上游的许可证 |

见 [NOTICE](NOTICE)、[屏幕程序声明](screen/NOTICE)和[保留的上游许可证](licenses/)。根目录的 MIT 许可证不会改变 GPL 屏幕代码或第三方字体的许可。
分发 GPL 屏幕程序时，必须附带对应的源码和相关声明；屏幕程序的源码和构建脚本都在本仓库里。
