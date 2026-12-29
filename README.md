# Drop

> 自托管、端到端加密的私人“文件传输助手” —— 在你的电脑、手机和终端之间实时互传文字与大文件。  
> A self-hosted, end-to-end encrypted "send to my other devices" app (Web + PWA + CLI).

Drop 的使用体验类似微信的“文件传输助手”，但完全运行在你自己的服务器上，且**所有内容在离开设备前完成加密**：文字、文件名、文件正文、图片缩略图均由客户端用 AES-256-GCM 加密，服务器与 CDN 仅存储和转发密文。

- **零第三方依赖**：服务端与命令行客户端全部基于 Go 标准库，前端为原生 JS/CSS，单个轻量 `scratch` Docker 镜像即可运行
- **一个密码管全局**：像 Bitwarden 一样在本地用 PBKDF2 + HKDF 派生出“登录钥匙”和“加密钥匙”，服务器永远不知道你的密码
- **大文件友好**：默认 8 MB 分块加密上传（轻松绕过 Cloudflare 100 MB 单请求限制），通过 Service Worker 边下边解密，视频可直接在线播放和拖动进度条
- **全端覆盖**：桌面/手机浏览器、Android PWA（系统菜单直接“分享”到 Drop）、macOS / Linux / Windows 单文件命令行工具

---

## 目录

- [工作原理](#工作原理)
- [5 分钟快速部署](#5-分钟快速部署)
  - [第 1 步：准备目录并启动容器](#第-1-步准备目录并启动容器)
  - [第 2 步：配置 HTTPS 反向代理](#第-2-步配置-https-反向代理)
  - [第 3 步：初始化账号并获取初始密码](#第-3-步初始化账号并获取初始密码)
  - [第 4 步：首次登录并修改密码](#第-4-步首次登录并修改密码)
- [使用教程与场景演示](#使用教程与场景演示)
  - [网页端使用指南与快捷键](#网页端使用指南与快捷键)
  - [安卓手机 PWA 与系统“分享”](#安卓手机-pwa-与系统分享)
  - [命令行（CLI）安装与实战演示](#命令行cli安装与实战演示)
- [环境变量配置](#环境变量配置)
- [日常运维（更新、备份、重置密码）](#日常运维更新备份重置密码)
- [加密设计与安全边界](#加密设计与安全边界)
- [常见问题（FAQ）](#常见问题faq)
- [本地开发与测试](#本地开发与测试)

---

## 工作原理

```mermaid
flowchart LR
    subgraph Devices["你的设备（明文只在本地）"]
        W["网页 / PWA (WebCrypto + Service Worker)"]
        C["命令行 drop CLI (macOS / Linux / Windows)"]
    end

    P["HTTPS 反向代理 / CDN (Caddy / Nginx / Cloudflare)"]

    subgraph Server["Drop 容器（仅存密文与会话哈希）"]
        API["Go HTTP + SSE 服务"]
        DATA[("data/ 目录 (密文 + 会话哈希)")]
        API --- DATA
    end

    W -- "AES-256-GCM 密文 + Cookie" --> P
    C -- "AES-256-GCM 密文 + Bearer Token" --> P
    P -- "转发请求 + 覆盖 X-Real-IP" --> API
    API -- "SSE 实时推送密文事件" --> P --> W
```

所有已登录设备共享同一条时间线消息流：在电脑上粘贴一张截图，手机网页几乎瞬间同步出现；在 Linux 服务器终端管道丢出一段日志，回到 Mac 敲一句 `drop -p` 就直接进了剪贴板。

---

## 5 分钟快速部署

> **前置条件**：一台装有 Docker（含 Compose 插件）的服务器、一个域名，以及 HTTPS 反向代理（Caddy、Nginx 或 Cloudflare Tunnel）。  
> 浏览器仅在 **HTTPS**（或本地 `http://localhost`）环境下开放 WebCrypto 加密接口与 Service Worker。

### 第 1 步：准备目录并启动容器

```bash
git clone https://github.com/Mashiro-Rm202/Drop.git
cd Drop/deploy

# 容器默认以非 root 用户 10001:10001 运行，Linux 下先建好目录并赋权
mkdir -p data && chown 10001:10001 data

# 构建并后台启动（会自动执行单元测试，并同时编译好各平台 CLI 客户端）
docker compose up -d --build
```

默认情况下，容器仅监听宿主机的 `127.0.0.1:8080`，不会直接暴露到公网。

### 第 2 步：配置 HTTPS 反向代理

按你正在使用的反代任选一种配置。注意两点：
1. **显式覆盖真实 IP 请求头**（如 `X-Real-IP`），避免访客伪造请求头绕过登录限流或挤占同一个限流桶；
2. **为 `/api/events` 关闭缓冲**，确保 SSE 实时消息推送不卡顿。

<details>
<summary><b>方案 A：Caddy（推荐，自动申请 HTTPS 证书）</b></summary>

直接暴露在公网时：

```caddyfile
drop.example.com {
    handle /api/events {
        reverse_proxy 127.0.0.1:8080 {
            flush_interval -1
            header_up X-Real-IP {remote_host}
        }
    }
    handle {
        reverse_proxy 127.0.0.1:8080 {
            header_up X-Real-IP {remote_host}
        }
    }
}
```

若前面套了 Cloudflare CDN（并在 Caddy 全局配置了 `trusted_proxies` 与 `client_ip_headers CF-Connecting-IP`），将 `{remote_host}` 改为 `{client_ip}` 即可。

</details>

<details>
<summary><b>方案 B：Nginx</b></summary>

```nginx
server {
    listen 443 ssl http2;
    server_name drop.example.com;

    # 按你的证书路径配置 ssl_certificate / ssl_certificate_key
    # 与 DROP_CHUNK_MB=8 匹配，留出足够余量即可
    client_max_body_size 20m;

    location = /api/events {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 1h;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

</details>

<details>
<summary><b>方案 C：Cloudflare Tunnel（cloudflared）</b></summary>

1. 在 Cloudflare Zero Trust 控制台将 `drop.example.com` 指向 `http://127.0.0.1:8080`。
2. 在 `deploy/compose.yml` 的 `environment` 中将 `DROP_PROXY_HEADER` 改为 `CF-Connecting-IP`：
   ```yaml
   DROP_PROXY_HEADER: "CF-Connecting-IP"
   DROP_CHUNK_MB: "8"   # Cloudflare 免费版单次请求上限 100 MB
   ```
3. 执行 `docker compose up -d` 生效。

</details>

### 第 3 步：初始化账号并获取初始密码

容器运行后，执行一次初始化命令（**无需停服**）：

```bash
docker exec drop /drop -init
```

终端会在标准输出打印一串 **24 位高强度随机密码**（仅显示这一次，服务器不保存明文密码），请立即存入密码管理器。

> **小技巧**：`-init` 只把密码写到 `stdout`、提示信息写到 `stderr`，因此可直接通过管道复制，不在屏幕上留痕，例如：  
> `docker exec drop /drop -init | pbcopy`（macOS）或 `docker exec drop /drop -init | wl-copy`（Linux Wayland）。

### 第 4 步：首次登录并修改密码

1. 浏览器访问 `https://drop.example.com`，输入刚刚生成的密码（本机派生密钥需要 1～2 秒）。
2. 登录后点击右上角 **设置**，可以：
   - 修改当前设备名称（例如改为“家里 Mac”或“工作电脑”）；
   - 按需将初始密码改成自己的强密码（至少 10 位，越长越好）；
   - 查看命令行安装命令与已登录设备列表。

---

## 使用教程与场景演示

### 网页端使用指南与快捷键

打开网页即可像聊天窗口一样收发文字和文件：

| 操作 | 方式 / 快捷键 | 说明 |
|---|---|---|
| 发送文字 | `Enter`（换行 `Shift + Enter`） | 移动端点击右侧发送按钮；单条文字上限 1.4 MB |
| 发送截图 / 文件 | `Ctrl/⌘ + V` 全局粘贴 | 无需聚焦输入框，截图自动按时间命名 |
| 批量发送文件 | 拖入窗口 或 点左下角 `+` | 支持一次选择/拖入多个文件排队加密上传 |
| 快速复制文字 | 直接点击文字气泡 | 选中部分文字时不会误触；链接会自动高亮可点击 |
| 图片预览与复制 | 点击图片打开灯箱 | 自动生成去 EXIF 的加密缩略图；支持一键**复制图片**或查看原图 |
| 在线播放音视频 | 直接点击播放 | Service Worker 边下边解密，MP4/WebM 支持任意拖动进度条 |
| 本地搜索与筛选 | `/` 或 `Ctrl/⌘ + K`（`Esc` 关闭） | 全在浏览器本地匹配已加载的文字、文件名与设备名 |
| 保留重要文件 | 消息右上角点“永久保留” | 置顶后免受 `DROP_FILE_TTL_DAYS` 自动过期清理 |
| 设备管理 | 右上角 **设置 → 已登录的设备** | 查看每台设备的系统、IP 和最近活跃时间，可改名或随时踢出 |

> 网页登录状态默认保持 **400 天**（常用会自动续期），点击“退出本机登录”会同步清理本机 IndexedDB 中的加密密钥，并通知其他已打开的标签页一并退出。

---

### 安卓手机 PWA 与系统“分享”

安卓设备无需安装额外 App，通过 Chrome 安装为 PWA 后即可接管系统分享菜单：

1. 用安卓 **Chrome** 打开 `https://drop.example.com` 并完成登录（确保 Service Worker 已激活）。
2. 点击 Chrome 右上角菜单 → **添加到主屏幕 / 安装应用**。
3. 之后在相册、浏览器、微信或任意 App 里点击 **分享** → 选择 **Drop**。
4. 页面会自动打开并在底部弹出确认条（防止恶意网页伪造分享内容），点击 **发送** 即在本机加密后上传。

---

### 命令行（CLI）安装与实战演示

镜像构建时已内置五大平台的单文件命令行工具，直接从自己的 Drop 服务器下载即可（也可在网页“设置 → 命令行”中一键复制命令）：

#### 1. 下载安装

```bash
# macOS (Apple Silicon)；Intel Mac 请将 arm64 改为 amd64
# 使用 curl 下载可避免浏览器触发 macOS 的“未验证开发者”拦截
curl -fLo /usr/local/bin/drop https://drop.example.com/dl/drop-darwin-arm64 && chmod +x /usr/local/bin/drop

# Linux (amd64)；ARM 服务器请将 amd64 改为 arm64
curl -fLo /usr/local/bin/drop https://drop.example.com/dl/drop-linux-amd64 && chmod +x /usr/local/bin/drop
```

```powershell
# Windows (PowerShell)
curl.exe -fLo "$HOME\drop.exe" https://drop.example.com/dl/drop-windows-amd64.exe
# 之后可直接运行 $HOME\drop.exe，或将 $HOME 加入系统 PATH
```

#### 2. 登录（只需一次）

```bash
$ drop login https://drop.example.com
密码:
正在计算密钥…
已登录，设备名“MacBook-Pro”（可在网页设置里改名或让它退出）。
密钥保存在 /Users/you/Library/Application Support/drop/config.json
```

> 配置文件权限为 `0600`，仅当前用户可读。登录后会在网页端“已登录的设备”中显示，可随时远程让它退出。

#### 3. 常见使用场景演示

**场景 1：快速发文字或跨设备同步剪贴板**

```bash
# 直接发一段文字
drop -t "服务器重启完成，端口 8080 已就绪"

# 把当前电脑的剪贴板内容发出去（在另一台电脑/手机上立刻收到）
drop -c

# 取出最新一条文字：打印到终端并自动写入剪贴板
drop -p
```

> Linux 下剪贴板功能支持 Wayland（`wl-copy` / `wl-paste`）与 X11（`xclip` / `xsel`）；macOS 使用内置 `pbcopy` / `pbpaste`；Windows 使用内置 `clip.exe` / PowerShell。

**场景 2：把命令输出 / 日志通过管道直接发给自己**

```bash
# 发送容器最近 50 行日志到手机查看
docker logs --tail 50 myapp | drop

# 发送本机公网 IP 或配置文件片段
curl -s ifconfig.me | drop
cat ~/.ssh/id_ed25519.pub | drop
```

**场景 3：发送和拉取文件**

```bash
# 发送单个或多个文件（自动分块加密、显示进度条与速度，JPEG/PNG 自动生成去 EXIF 缩略图）
drop report.pdf
drop photo1.jpg photo2.png archive.zip

# 如果文件名以 "-" 开头，用 "--" 分隔
drop -- -weird-name.txt

# 下载最新的 1 个文件到当前目录（自动解密并恢复原始发送时间，重名自动编号不覆盖）
drop -g

# 下载最新的 3 个文件（支持 1～100）
drop -g 3
```

**场景 4：临时设备上用完即走**

```bash
# 通知服务器吊销该会话，并删除本机保存的 Token 与数据密钥
drop logout
```

---

## 环境变量配置

在 `deploy/compose.yml` 中通过 `environment` 调整：

| 变量 | 默认值 | 说明 |
|---|---|---|
| `DROP_ADDR` | `:8080` | 服务监听地址 |
| `DROP_DATA` | `./data`（镜像内 `/data`） | 数据存储目录 |
| `DROP_FILE_TTL_DAYS` | `30` | 文件自动保留天数，`0` 表示永久保留（单条消息仍可手动点“永久保留”） |
| `DROP_TEXT_TTL_DAYS` | `0` | 文字自动保留天数，`0` 表示永久保留 |
| `DROP_MAX_FILE_MB` | `20480` | 单个文件大小上限（默认 20 GB） |
| `DROP_MIN_FREE_MB` | `10240` | 磁盘剩余低于该值时拒绝新上传和长文本写入（默认 10 GB 安全水位） |
| `DROP_CHUNK_MB` | `8` | 上传分块大小（1–90 MB）。经过 Cloudflare 时必须小于 100 |
| `DROP_TRUST_PROXY` | `loopback,private` | 允许读取反代客户端 IP 头的来源，支持 `none`、`loopback`、`private` 或逗号分隔的 IP/CIDR |
| `DROP_PROXY_HEADER` | `X-Real-IP` | 反代传递真实客户端 IP 的请求头（Cloudflare Tunnel 可设为 `CF-Connecting-IP`） |

---

## 日常运维（更新、备份、重置密码）

### 升级到最新版本

```bash
cd Drop
git pull
cd deploy
docker compose up -d --build
```

容器更新后，已打开的网页会通过 SSE 收到新版本通知：页面空闲时自动刷新加载新静态资源，正在输入或传输时会在顶部弹出“发现新版本”提示条。命令行客户端可按前文 `curl` 命令重新下载覆盖。

### 数据备份与恢复

所有持久化数据都在 `data/` 目录下：

```text
data/
├── account.json   # 账号盐值、PBKDF2 迭代数、auth 哈希与被包裹的数据钥匙
├── messages.json  # 消息列表（正文与文件元数据均为密文）
├── sessions.json  # 已登录设备列表（仅存会话密钥的 SHA-256 哈希）
├── files/         # 加密文件正文与 .thumb 加密缩略图
└── tmp/           # 未完成上传的临时分块（重启自动清理）
```

为避免 `messages.json` 与 `files/` 状态不一致（例如备份了旧列表但复制了新文件，恢复时新文件会被当成孤儿清理），建议**停服备份**或使用文件系统快照：

```bash
cd Drop/deploy
docker compose stop drop
tar -czf drop-backup-$(date +%F).tar.gz data/
docker compose start drop
```

> **备份安全说明**：备份里的正文、文件名和缩略图全部为密文，且 `sessions.json` 只保存单向哈希，**无法通过备份伪造在线登录会话**。但 `account.json` 包含离线口令校验材料，且备份中存在设备名、IP、UA、时间戳与文件大小等明文元数据，因此仍建议配合强密码并对备份归档加密保存。

### 忘记密码（清空重置）

由于服务器不保存密码，**忘记密码无法找回已有数据**，只能停止服务后清空数据并重新生成账号（运行中执行 `-reset` 会被数据目录文件锁自动拒绝，防止误操作）：

```bash
cd Drop/deploy
docker compose stop drop
docker compose run --rm -T --no-deps drop -reset
docker compose up -d drop
```

---

## 加密设计与安全边界

```text
master   = PBKDF2-HMAC-SHA256(password, salt, 600000)   # 仅在设备本地计算
auth     = HKDF-SHA256(master, "drop-auth")             # 发给服务器登录，服务器只存 SHA-256(auth)
kek      = HKDF-SHA256(master, "drop-enc")              # 永不离开设备，用来解开数据钥匙
data key = 随机 32 字节（AES-256-GCM）                   # 服务器仅存被 kek 加密后的版本
```

- **消息信封**：`0x01 | 12 字节随机 nonce | AES-256-GCM 密文`，AAD 区分用途（`text` / `meta` / `thumb` / `wrap`）。
- **分块文件**：明文按 `chunkSize - 16` 切分，每块用独立派生 nonce（随机 96-bit base 与块序号 XOR）与 `AAD = "chunk:<i>:<n>"` 加密，服务器无法调换、截断或混拼分块。
- **会话凭证**：每个设备登录时颁发独立 256-bit 随机凭证，服务端仅存域分离 SHA-256 哈希；支持单设备即时吊销与按 IP（IPv6 `/64`）防爆破限流。
- **修改密码**：原子递增账号认证版本（`AuthVersion`）、立即踢出其他所有设备并轮换当前会话凭证；仅用新密码重新包裹同一把数据钥匙，历史文件无需重新加密。

### 它能防什么 / 不能防什么

| 场景 | 是否防护 | 说明 |
|---|---|---|
| 服务器磁盘、云盘快照或异地备份泄露 | **防护** | 正文/文件名均为密文，会话仅存哈希无法伪造登录（前提是密码足够强，避免 `account.json` 被离线爆破） |
| CDN / 反向代理 / 运营商嗅探流量 | **防护** | 全程 HTTPS + 端到端密文，中间层看不到内容与文件名 |
| 某台旧设备丢失或密码疑似泄露 | **部分防护** | 改密或踢出会立即阻断其访问在线 API；但如果该设备已被人提取本地数据钥匙，历史已获取密文仍可能被解开——彻底轮换数据钥匙需停服执行 `-reset` |
| 服务器或 CDN 已被攻击者完全接管 | **网页端不防** | 网页 JS 由服务器下发，被接管后攻击者可篡改 JS 窃密；已安装且可信的 CLI 运行时不加载服务端 JS，但从 `/dl/...` 下载更新二进制时仍需信任服务器（高敏场景请自行从源码编译） |
| 隐藏通信元数据 | **不防** | 服务器仍能看到客户端 IP、UA、设备/会话列表、活跃时间、消息数量、密文大小、发送时间、置顶与删除事件；且外层时间/设备名/顺序由服务器下发，被接管服务器无法伪造新明文，但可重放旧密文或篡改外层元数据 |
| 安卓首次未激活 SW 时直接系统分享 | **需注意** | 需先打开过网页登录以激活 Service Worker；若 SW 未激活，浏览器会把分享表单直接 POST 到 `/share`（服务端不会保存并提示重试，但明文已发往网络/反代） |

---

## 常见问题（FAQ）

<details>
<summary><b>1. 打开网页后提示加密接口不可用，或视频无法在线播放/拖动？</b></summary>

浏览器只允许在 **HTTPS**（或本机 `http://localhost`）下使用 `crypto.subtle` 和 Service Worker。请确认你是通过 HTTPS 域名访问，而不是直接用 `http://服务器IP:8080`。首次登录后刷新或等待 1 秒让 Service Worker 接管即可开启流式解密播放。

</details>

<details>
<summary><b>2. 上传大文件时报错 413 Request Entity Too Large？</b></summary>

Drop 默认按 `DROP_CHUNK_MB=8`（8 MB）分块上传。若报错 413，通常是反代（如 Nginx 默认 `client_max_body_size 1m`）限制过小：将 Nginx 的 `client_max_body_size` 调至略大于 `DROP_CHUNK_MB`（例如 `20m`）即可。使用 Cloudflare 免费版时，确保 `DROP_CHUNK_MB` 小于 `100`。

</details>

<details>
<summary><b>3. Linux 启动容器后日志报错 permission denied 写不了 /data？</b></summary>

容器以 UID/GID `10001:10001` 非 root 运行。在宿主机执行 `chown -R 10001:10001 ./data` 后重启容器即可。

</details>

<details>
<summary><b>4. 一次可以上传多个文件吗？能直接拖文件夹吗？</b></summary>

支持一次多选、多拖或多个文件一起粘贴，它们会进入待发队列依次自动加密上传（单文件内部并发 3 个分块）。暂不支持直接上传文件夹，请先压缩为 `.zip` 再发送。

</details>

<details>
<summary><b>5. 明明别人输错密码，怎么我也被提示“尝试次数过多，请 15 分钟后再试”？</b></summary>

说明反向代理没有正确传递真实客户端 IP，导致所有访客都被 Drop 识别成了代理 IP（共用同一个限流桶）。请检查反代是否按前文配置了 `header_up X-Real-IP` / `proxy_set_header X-Real-IP`，以及 `DROP_TRUST_PROXY` 和 `DROP_PROXY_HEADER` 是否与实际代理网络一致。

</details>

<details>
<summary><b>6. 为什么我用浏览器打开后不需要每次重新输入密码？安全吗？</b></summary>

登录后，服务端通过 `HttpOnly; Secure; SameSite=Lax` Cookie 维持会话，同时浏览器将解开的数据钥匙以 **不可导出（non-extractable）的 `CryptoKey`** 形式存入本机 IndexedDB。只要在任意设备上将该设备踢出或修改密码，本机下次访问会立即 401 并清除本地密钥。在公共电脑上使用后，请点击“设置 → 退出本机登录”。

</details>

---

## 本地开发与测试

需要 **Go 1.24+**（推荐 Go 1.25）。项目无任何第三方模块依赖：

```text
main.go          HTTP 路由、核心接口、静态资源内容哈希与优雅关闭
account.go       账号管理、PBKDF2/HKDF 密钥派生、改密码、-init/-reset
auth.go          会话随机凭证哈希校验、原子按 IP/IPv6 限流
sessions.go      设备会话管理、原子落盘（writeFileAtomic）
store.go         消息存储与内存索引
upload.go        分块上传、磁盘预留与幂等 finish
hub.go           SSE 实时广播与连接限制
lock_unix.go     数据目录独占文件锁（防止运行中误触发 -reset）
icon.go          内置 PNG 图标生成
web/             原生前端页面（index.html / app.js / app.css）、加解密（shared.js）、Service Worker（sw.js）
cmd/drop/        跨平台命令行客户端（含独立单测）
deploy/          示例 Docker Compose 配置
```

本地启动调试（`http://localhost` 下浏览器允许 WebCrypto 与 Service Worker）：

```bash
# 1. 初始化本地测试账号（记住输出的密码）
DROP_DATA=./data go run . -init

# 2. 启动服务（默认监听 :8080）
DROP_DATA=./data go run .

# 3. 运行静态检查与全部单元测试（服务端 + CLI）
go vet ./...
GOOS=windows go vet ./cmd/drop
go test -race -count=1 ./...
```

## 许可证

[MIT](LICENSE)
