<div align="center">

# ZipZapper

**Self-Hosted Private Hub for Cloud Files, Notes, Real-Time Chat & Voice Calls**

Turn any PC, home server, Mac, Linux box, or Android phone into a fast, encrypted local hub over Wi-Fi, LAN, Tailscale, or VPN — zero cloud subscriptions, zero third-party telemetry.

[**English**](README.md) · [**Русский**](README.ru.md)

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Backend-Flask%20%2B%20SSE-000000?logo=flask&logoColor=white)
![TLS](https://img.shields.io/badge/Transport-TLS%201.3%20%2B%20TOFU-2ea44f)
![Modes](https://img.shields.io/badge/Auth-Open%20Login%20%7C%20Invite%20%2B%202FA-6366f1)
![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android%20%7C%20iOS-0ea5e9)
![License](https://img.shields.io/badge/License-MIT-blue)

</div>

---

## Table of Contents

- [Highlights](#highlights)
- [Two Operating Modes](#two-operating-modes)
- [Zero-Click Quick Start](#zero-click-quick-start)
- [Web Interface & Themes](#web-interface--themes)
- [Native & Mobile Clients](#native--mobile-clients)
- [Configuration (`.env`)](#configuration-env)
- [Interactive Admin Console](#interactive-admin-console)
- [Network, Mobile Access & WebRTC](#network-mobile-access--webrtc)
- [Security Model & Backups](#security-model--backups)
- [Manual Setup & Packaging](#manual-setup--packaging)
- [Project Structure](#project-structure)
- [Troubleshooting](#troubleshooting)

---

## Highlights

| Module | Capabilities |
| --- | --- |
| **Shared Cloud Drive** | Parallel chunked uploads with resume, HTTP `Range` (`206`) media streaming, inline image/video/audio viewer, collapsible ZIP/7z/RAR folder trees, **All / My** filters, comments, share tokens, owner/admin write ACLs |
| **Notes & Notebooks** | Nested & **private whitelisted notebooks**, drag-and-drop or move-button sorting, auto-saved local drafts with unsaved-exit confirmation, media attachments, fixed cards with overflow hover tooltips & adaptive 1-col CTA |
| **Messenger & Calls** | Global room + private DMs, 30-day ephemeral chat attachments, collapsible archive/torrent previews, live typing indicators & unread counters, jump-to-unread control, replies, edits, reactions, pins, stickers, screenshot paste, P2P WebRTC voice calls |
| **Adaptive Security & Quotas** | Zero-Docker encrypted session vault (`Fernet + HMAC`, Windows `icacls` / POSIX `0600`), homoglyph/lookalike username guard, IP-bound bans, hardware auto-tuning (`minimal_safe` -> `extreme_server`), `15 GB` per-user quotas (with unlimited toggles), RAM-first anti-zip-bomb/SFX/polyglot shield, Windows Defender helper & **VirusTotal** (`<= 200 MB`) widget |
| **Unified UX Everywhere** | **Dark**, **AMOLED** (`#000000` true black), and **Light** themes, **Lite Mode**, **EN / RU** localization, unified GPU slide-in sidebars, slim cross-browser scrollbars & scroll-synced card hover effects across all pages |
| **True Cross-Platform** | One-click launchers for **Windows**, **Linux**, **macOS**, and **Android (Termux)**; native shells for **Desktop (Electron)**, **Android (WebView)**, and **Android / iOS (Flutter)** + Safari PWA |

---

## Two Operating Modes

ZipZapper adapts to how you run your network. Switch modes anytime in `.env` or live in the server console without losing data:

| Feature | Open Hub Mode (`AUTH_MODE=login` — **Default**) | Strict Security Mode (`AUTH_MODE=password`) |
| --- | --- | --- |
| **Best for** | Home Wi-Fi, family/friends LAN, instant multi-device file & note sharing | Shared offices, semi-trusted VLANs, strict account & DM isolation |
| **Sign-in flow** | Enter username only — accounts are created automatically on first login | One-time invite code (`gen`) + Argon2id password + optional 2FA & login approval |
| **Default `E2EE_REQUIRED` (`auto`)** | **`off`** — skips redundant browser JS AES-GCM overhead; multi-device DMs work immediately across phones and PCs | **`on`** — browser AES-256-GCM shared vault (`vault_aes.key`) + ECDH P-256 / ECDSA P-256 end-to-end encrypted DMs |
| **Transport & Disk Protection** | TLS 1.3 in transit + Fernet (`ZIPZAPPER_DB_KEY`) encrypted metadata & messages on disk | TLS 1.3 + Fernet on disk + client-side AES-256-GCM chunks & E2EE DM ratchets |
| **Shared Hub Permissions** | Everyone can browse/stream/download; only the author or an admin can edit/delete | Everyone can browse/stream/download; only the author or an admin can edit/delete |

> Need passwordless login **with** client-side encryption, or password login **without** E2EE overhead? Set `E2EE_REQUIRED=1` or `E2EE_REQUIRED=0` explicitly in `.env` (or run `e2ee on` / `e2ee off` in the server console).

---

## Zero-Click Quick Start

ZipZapper uses one universal cross-platform entrypoint: [`panel.py`](panel.py). On first launch it automatically creates `.venv` (outside Termux), installs and caches `requirements.txt` (by SHA-256), pre-configures `.env` with fresh cryptographic keys, generates a modern `cryptography.x509` TLS 1.3 certificate (`cert.pem` / `key.pem`), starts the server in the background using the fast built-in local session store (no Docker Desktop required!), and opens the **Interactive Terminal Control Panel**.

| Operating System | Command |
| --- | --- |
| **Windows 10 / 11** | `python panel.py --autostart` |
| **Linux** | `python3 panel.py --autostart` |
| **macOS** | `python3 panel.py --autostart` |
| **Android (Termux)** | `python panel.py --autostart` |

Right after startup, the interactive terminal dashboard displays live status, all Localhost / Wi-Fi / Tailscale / VPN links, and numbered one-key controls:

```text
====================================================================
  ZIPZAPPER HUB — CONTROL PANEL (Windows / Linux / macOS / Android)
====================================================================
  Server        : ● RUNNING (PID 14820 | HTTPS :47821 | TLS 1.3)
  Hardware tune : AUTO -> STANDARD (32MB×6 | RAM/CPU detected)
  Session store : Built-in local session store (no Docker/Redis needed)
  Auth mode     : OPEN HUB — username only (no password/invite)
  Client E2EE   : Auto -> OFF
  Users         : 1 | Admins: masya
  Disk & quotas : Free 205.0 GB | Quota: 15 GB per user (admins unlimited)
--------------------------------------------------------------------
  Access URLs (browser / phone / native app):
    • This device (Localhost)    : https://127.0.0.1:47821
    • Home network (Wi-Fi/LAN)   : https://192.168.1.42:47821
    • Tailscale / VPN            : https://100.x.x.x:47821
====================================================================
  [1]  Stop / Start server
  [2]  Restart server
  [3]  Open hub in browser (https://127.0.0.1:47821)
  [4]  Switch sign-in mode (Username-only / Password + Invite)
  [5]  Configure E2EE encryption (Auto / On / Off)
  [6]  Admins, storage quotas (15 GB / unlimited) & bans
  [7]  Generate invite code (for password mode)
  [8]  Network, port, Firewall, TLS, VirusTotal & Docker Redis
  [9]  View server logs (server.log)
  [10] Factory reset hub (Wipe all data)
  [L]  Language / Язык: Русский <-> English
  [0]  Exit
====================================================================
```

1. **Open the `[Wi-Fi / LAN]` URL** on your PC, phone, or tablet (do **not** open `127.0.0.1` on another device).
2. **Accept the self-signed TLS certificate once** in your browser (or let the native Android / Desktop / Flutter app pin its SHA-256 fingerprint via TOFU).
3. **Sign in**:
   - In **`AUTH_MODE=login`** (default): type any username and enter immediately.
   - In **`AUTH_MODE=password`**: type `gen` in the server console to generate a one-time `INV-...` invite code, then register in the browser.

---

## Web Interface & Themes

| Route | Template | Purpose |
| --- | --- | --- |
| `/` | [`templates/index.html`](templates/index.html) | Cloud files, drag-and-drop chunked uploader, media player, nested notebooks & notes |
| `/chat` | [`templates/chat.html`](templates/chat.html) | Global chat, private DMs, stickers, voice messages, WebRTC calls |
| `/security` | [`templates/security.html`](templates/security.html) | Active sessions, 2FA codes, trusted devices, login approvals, password management |
| `/` (signed out) | [`templates/login.html`](templates/login.html) | Sign-in / invite registration screen with TLS SHA-256 fingerprint badge |

### Global Appearance & Performance Sync

Changes made on **any** page automatically apply across `/`, `/chat`, `/security`, `/login`, and open tabs:

- **3 Themes**: `Dark` (`#05070a`), `AMOLED` (`#000000` pure black for OLED phones/monitors), and `Light` (`#f1f5f9`).
- **Lite Mode (Weak-Device Mode)**: Disables heavy backdrop blurs, decorative glow shadows, and non-essential animations for smooth 60 FPS scrolling on older phones, tablets, and integrated GPUs.
- **Mobile, macOS & iOS Ready**: **MacBooks (`macOS`)** run the full ZipZapper server (`python3 panel.py --autostart` on Apple Silicon & Intel, with `<= 825`-day TLS certs accepted by Apple Safari). On **iPhone / iPad (`iOS`)**, Apple sandbox rules prevent hosting a persistent background Python daemon without jailbreak, so iOS connects as a client to a Mac/PC/Linux hub via **Safari / PWA** (`safe-area-inset`, touch layout, WebRTC) or the [`mobile/`](mobile/) **Flutter** scaffold.

---

## Native & Mobile Clients

### 1. Desktop App — Windows, Linux & macOS ([`desktop-webview-app/`](desktop-webview-app/))

Clean Electron shell without browser chrome, featuring multi-subnet LAN/Tailscale/VPN discovery (ports `47821` and `5000`), native macOS menu & clipboard shortcuts, and DER X.509 SHA-256 + SPKI certificate pinning (TOFU). Portable Windows `.exe` builder: `desktop-webview-app/build-win-exe.ps1`.

```bash
cd desktop-webview-app
npm install
npm start
```

Details: [`desktop-webview-app/README.md`](desktop-webview-app/README.md).

### 2. Android WebView App ([`android-app/`](android-app/))

Lightweight native Kotlin wrapper with fast parallel Wi-Fi/VPN scanner, automatic TOFU + SPKI SSL pinning (no WebView SSL warning screens), camera/microphone/file upload support, hardware Back navigation, and Dark / AMOLED / Light discovery UI.

- Build in Android Studio (`Open -> android-app/`) or run `./gradlew assembleRelease`.
- Details: [`android-app/README.md`](android-app/README.md).

### 3. Flutter Cross-Platform Client — Android & iOS ([`mobile/`](mobile/))

Lightweight Flutter scaffold supporting **Android** and **iOS** ([`mobile/ios/Runner/Info.plist`](mobile/ios/Runner/Info.plist) included), mDNS + subnet discovery on port `47821`, synchronous RFC 6234 SHA-256 DER X.509 pinning, shared vault AES-256-GCM file transfers, Dual Auth (`login` & `password`), Dark / AMOLED / Light themes, and Lite Mode.

```bash
cd mobile
flutter create . --platforms=ios,android
flutter pub get
flutter run
```

Details: [`mobile/README.md`](mobile/README.md).

---

## Configuration (`.env`)

`bootstrap.py` automatically creates `.env` from [`.env.example`](.env.example) and populates random cryptographic keys (`ZIPZAPPER_*`). Never commit `.env` to version control.

### Core & Mode Settings

| Variable | Default | Description |
| --- | --- | --- |
| `AUTH_MODE` | `login` | `login` = passwordless username sign-in; `password` = invite + Argon2id password + 2FA |
| `E2EE_REQUIRED` | `auto` | `auto` (`0` in `login` mode, `1` in `password` mode), `1` = enforce client E2EE, `0` = server Fernet + TLS |
| `LAN_MODE` | `1` | Enables high-speed LAN chunk sizes and relaxed local rate limits for private/VPN IPs |
| `BIND_ADDR` | `0.0.0.0` | Network interface to bind (`0.0.0.0` listens on all local/VPN interfaces) |
| `BIND_PORT` | `47821` | HTTPS server port |
| `REDIS_URL` | `redis://127.0.0.1:6379/0` | Local Redis URL (falls back to in-process store if unreachable) |
| `SESSION_COOKIE_SECURE` | `true` | Restricts session cookies to HTTPS |
| `SESSION_LIFETIME_HOURS` | `168` | Session lifetime in hours (7 days) |

### Performance & Upload Tuning

| Variable | Default | Description |
| --- | --- | --- |
| `HW_PRESET` | `auto` | Hardware profile (`auto`, `minimal_safe`, `mobile_low`, `standard`, `high_perf`, `enthusiast`, `workstation`, `extreme_server`) editable in `panel.py` `[8] -> [7]` |
| `CHUNK_SIZE_MB` | `32` | Desktop upload chunk size in MB |
| `PARALLEL_UPLOADS` | `8` | Parallel chunk streams on desktop |
| `MOBILE_CHUNK_SIZE_MB` | `8` | Mobile upload chunk size in MB |
| `MOBILE_PARALLEL_UPLOADS` | `2` | Parallel chunk streams on mobile |
| `STREAM_BUFFER_SIZE` | `1048576` | Streaming read buffer in bytes (1 MB) |
| `SYNC_MIN_INTERVAL_SEC` | `0` | Minimum client sync interval (`0` = instant in LAN) |
| `DEFAULT_USER_QUOTA_GB` | `15` | Per-user storage quota in GB (admins always have unlimited storage) |
| `QUOTA_UNLIMITED_ALL` | `0` | Set to `1` (or toggle in `panel.py` `[6]`) to grant unlimited storage to all users |
| `VIRUSTOTAL_API_KEY` | optional | VirusTotal API v3 key for `<= 200 MB` cloud scans (falls back to 8-engine local deep scan when unset) |
| `STALE_PART_MAX_AGE_HOURS` | `48` | Cleanup threshold for unfinished chunk uploads |

### Security, TLS & WebRTC

| Variable | Default | Description |
| --- | --- | --- |
| `TRUSTED_DEVICE_DAYS` | `30` | Remembered 2FA device lifetime in days |
| `TWOFA_OFFLINE_GRACE_SEC` | `86400` | Offline inactivity window (seconds, 24h default) after which abandoned/incognito sessions stop blocking 2FA login |
| `LOGIN_DENY_COOLDOWN_SEC` | `86400` | IP cooldown after an active user clicks **Deny** on a login attempt |
| `PENDING_LOGIN_TTL_SEC` | `600` | Expiration time for pending login approval prompts |
| `CERT_PATH` / `KEY_PATH` | `cert.pem` / `key.pem` | Paths to TLS certificate and private key |
| `REGEN_TLS_CERT` | `0` | Set to `1` to force regenerating self-signed TLS cert on next start |
| `WEBRTC_STUN_URLS` | optional | Comma-separated STUN servers for WebRTC |
| `WEBRTC_TURN_URL` | optional | TURN server URL (`turn:host:3478`) for cross-subnet/NAT calls |
| `WEBRTC_TURN_USER` / `WEBRTC_TURN_CRED` | optional | `coturn` credentials (auto-hardened by `bootstrap.py` if weak) |

---

## Interactive Admin Console

`panel.py` submenus also expose `[6]` user quota toggles, IP ban management (`[10]`), host private/shared notebook management (`[11]`), user password resets (`[12]`), clearing stale 2FA sessions (`[13]`), and `[8]` hardware profile presets (`[7]`) + VirusTotal API key (`[6]`).

| Command | Description |
| --- | --- |
| `help` | Show all available console commands and active hub policy |
| `auth` / `auth login` / `auth password` | View or switch authentication mode live (`login` vs `password`) |
| `e2ee` / `e2ee auto` / `e2ee on` / `e2ee off` | View or switch encryption policy live (`auto`, `1`, `0`) |
| `gen` | Generate a one-time registration invite code (`INV-...`) for `password` mode |
| `admin <user>` / `unadmin <user>` | Grant or revoke administrator privileges |
| `ban <user> [reason]` / `unban <user>` | Ban user and terminate active sessions immediately, or lift ban |
| `mute <user> <dur> [reason]` / `unmute <user>` | Mute user in global chat (`30s`, `10m`, `2h`, `1d`) or unmute |
| `deluser <user>` | Delete user account, sessions, and associated profile state |
| `wipe` | Full factory reset (wipes uploads, notes, users, Redis keys & TLS certs, then restarts) |
| `exit` | Gracefully stop the server |

---

## Network, Mobile Access & WebRTC

- **Same Wi-Fi / LAN**: Connect phones and laptops to the `[Wi-Fi / LAN] https://192.168.x.x:47821` address printed at startup.
- **Tailscale / ZeroTier / Radmin VPN**: Install your mesh VPN on the host and clients; `bootstrap.py` detects `100.64.0.0/10` and `26.0.0.0/8` interfaces automatically.
- **Firewall Rules** (if automatic LAN rule creation was skipped without admin rights):
  - **Windows (PowerShell as Admin)**:
    ```powershell
    netsh advfirewall firewall add rule name="ZipZapper HTTPS" dir=in action=allow protocol=TCP localport=47821
    ```
  - **Linux (`ufw`)**:
    ```bash
    sudo ufw allow 47821/tcp
    ```
- **Voice Calls (WebRTC)**: Direct peer-to-peer audio in private DMs over LAN, or relayed through your own `coturn` instance across NATs. Full setup guide: [`docs/WEBRTC.md`](docs/WEBRTC.md).

---

## Security Model & Backups

| Layer | Protection |
| --- | --- |
| **Transport** | TLS 1.3 (`cert.pem` / `key.pem`), `Strict-Transport-Security`, CSP, `X-Frame-Options: DENY`, CSRF tokens |
| **Certificate Pinning** | SHA-256 fingerprint displayed on login + DER X.509 TOFU pinning in Desktop, Android, and Flutter clients |
| **At-Rest Storage** | User DB, metadata, notes, and server-stored messages encrypted via Fernet (`ZIPZAPPER_DB_KEY`) |
| **Client-Side E2EE (`E2EE_REQUIRED=1`)** | Shared Vault AES-256-GCM chunked file encryption + ECDH P-256 / ECDSA P-256 signed & ratcheted DMs |
| **Access Control** | Shared read access for hub members; owner-or-admin enforcement on edits and deletions; brute-force IP lockouts |

Detailed threat model and architecture notes: [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) · [`docs/REGRESSION_GUARDRAILS.md`](docs/REGRESSION_GUARDRAILS.md).

### Backing Up Your Hub

Copy these paths while the server is stopped to preserve your entire hub state (including pinned TLS identity):

- `.env` — master secrets and configuration
- `cert.pem` & `key.pem` — TLS certificate & private key
- `server_data/` — encrypted user accounts, chat history, metadata, and `vault_aes.key`
- `uploads/` — stored cloud files
- `notes_data/` — notebooks and notes

---

## Manual Setup & Packaging

```bash
python -m venv .venv

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
python bootstrap.py --autostart
```

### Sanity Check (No Server Required)

```bash
python scripts/smoke_check.py
```

### Build Portable Release Archive (Windows PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/sync-dist.ps1
```

Produces a clean `dist/ZipZapper/` folder and `dist/ZipZapper.zip` ready to copy to any machine.

---

## Project Structure

```text
ZipZapper/
├── app.py                      # Flask HTTPS server, REST API, SSE stream & local control API
├── panel.py                    # Universal launcher & interactive terminal dashboard (Windows / Linux / macOS / Termux)
├── bootstrap.py                # Zero-click provisioning (.venv, pip cache, .env, firewall, LAN URLs)
├── requirements.txt            # Pinned Python dependencies
├── .env.example                # Default configuration template
├── templates/
│   ├── index.html              # Cloud drive, media viewer & nested notebooks
│   ├── chat.html               # Real-time messenger & WebRTC calls
│   ├── security.html           # Sessions, 2FA, trusted devices & login approvals
│   └── login.html              # Sign-in / invite registration & cert fingerprint view
├── desktop-webview-app/        # Electron desktop client (Windows, Linux, macOS)
├── android-app/                # Native Android Kotlin WebView client
├── mobile/                     # Flutter mobile client (Android & iOS)
├── scripts/
│   ├── install-windows.ps1     # Background Docker/Redis helper for Windows
│   ├── install-unix.sh         # Background Redis helper for Linux, macOS & Termux
│   ├── smoke_check.py          # Fast offline syntax, template & config verification
│   └── sync-dist.ps1           # Portable dist/ZipZapper.zip packager
└── docs/
    ├── SECURITY_MODEL.md       # Threat model, auth/encryption modes & operational hardening
    ├── WEBRTC.md               # LAN/VPN voice calls & coturn configuration
    └── REGRESSION_GUARDRAILS.md# Pre-release verification checklist
```

---

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Python 3.10+ not found` | Install Python 3.10+ (enable **Add Python to PATH** on Windows, or `brew install python` on macOS) |
| Phone cannot reach hub | Ensure both devices share Wi-Fi/VPN, use the `192.168.x.x` LAN IP (never `127.0.0.1`), and allow TCP `47821` in firewall |
| Browser blocks Web Crypto | Always open `https://...` — browsers disable Web Crypto on plain HTTP origins |
| Redis / Docker not installed | No action needed: ZipZapper automatically falls back to its built-in thread-safe local session store, or install Redis for multi-worker scaling |
| Certificate changed warning in app | Expected after `wipe` or `REGEN_TLS_CERT=1`; verify the new SHA-256 fingerprint and tap **Trust & update** |
| Voice call fails across subnets | Configure `WEBRTC_TURN_URL`, `WEBRTC_TURN_USER`, and `WEBRTC_TURN_CRED` in `.env` (see [`docs/WEBRTC.md`](docs/WEBRTC.md)) |

---

## License

Released under the **MIT License**. Built for self-hosters who want their cloud, notes, and chats to live on their own hardware.
