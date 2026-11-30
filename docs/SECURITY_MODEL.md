# ZipZapper Security Model

ZipZapper is designed as a self-hosted private hub for home networks, trusted LANs, and private mesh VPNs (such as Tailscale or Radmin VPN).

## Intended Trust Model

- The host machine running `app.py` is physically controlled by the operator.
- Network access is scoped to a home Wi-Fi/LAN, VLAN, or private VPN — not exposed raw to the public internet without a hardened reverse proxy.
- Browser, Desktop Electron (`Windows / Linux / macOS`), Android WebView, and Flutter (`Android / iOS`) clients verify the server's TLS certificate via Trust-On-First-Use (TOFU) SHA-256 DER pinning.
- `.env`, `cert.pem`, `key.pem`, `server_data/`, `uploads/`, and `notes_data/` are treated as sensitive runtime state on the host.

## Two Authentication & Encryption Profiles

ZipZapper supports two primary operating modes, controlled by `AUTH_MODE` and `E2EE_REQUIRED` in `.env` (or live via `auth` and `e2ee` in the server console):

### 1. Open Hub Mode (`AUTH_MODE=login`, `E2EE_REQUIRED=auto` -> `0`, default)

- **Authentication**: Passwordless sign-in by username only (no invite code or password prompt). Accounts are provisioned automatically on first sign-in.
- **Transport & Storage**: All traffic runs over HTTPS/TLS 1.3. Server metadata, notes, global chat, and direct messages on disk are encrypted at rest with `ZIPZAPPER_DB_KEY` (Fernet).
- **Why `E2EE_REQUIRED` defaults to `0` here**: Without per-account secrets or registration ceremonies, browser-side JS AES-GCM adds CPU/memory overhead on mobile devices without meaningful extra threat resistance against a rogue LAN peer who can already log in freely, while server-side Fernet allows seamless multi-device DM history out of the box.

### 2. Strict Security Mode (`AUTH_MODE=password`, `E2EE_REQUIRED=auto` -> `1`)

- **Authentication**: Invite-only registration (`gen`), Argon2id password hashing, brute-force IP lockouts, optional 6-digit 2FA, trusted-device tokens (`TRUSTED_DEVICE_DAYS`), and real-time login approval/deny (`LOGIN_DENY_COOLDOWN_SEC`).
- **Shared Cloud Vault (`vault_aes.key`)**: Files, descriptions, comments, and notes are encrypted client-side using AES-256-GCM chunks. All authenticated hub members receive the shared vault key from `/api/crypto/vault_key` so everyone on the hub can preview, stream, and download shared files. Per-user password-derived file keys were intentionally removed so shared cloud collaboration never breaks across users or password resets.
- **Direct Messages (True E2EE)**: Private DMs use client-side ECDH P-256 key agreement, AES-256-GCM message ratchets, and ECDSA P-256 signatures stored in IndexedDB. The server stores only ciphertext for E2EE DMs.

> `E2EE_REQUIRED` can also be forced explicitly to `1` or `0` regardless of `AUTH_MODE`.

## Shared Hub Access Control (ACL)

- **Read / Stream / Download**: Any signed-in hub member can view and download shared cloud files and notes (or public share-token links where generated).
- **Write / Edit / Delete**: Mutating operations on files, file descriptions, comments, notes, and notebooks are strictly restricted to the resource's original **owner** or a hub **administrator** (`admin <username>`).

## Always-On Protections (All Modes)

- **Zero-Docker Hardened Session Vault**: Works on Windows, Linux, macOS, and Android (Termux) without Docker or external Redis. Server-side sessions are JSON-serialized (never `pickle`), encrypted with `ZIPZAPPER_DB_KEY` (Fernet) in `server_data/sessions_vault.dat`, signed with HMAC (`URLSafeTimedSerializer`), and protected by OS file ACLs (`icacls` on Windows, `0600`/`0700` on POSIX).
- **Zero Unsolicited Third-Party Calls ("Wi-Fi Cable" Mode)**: No external fonts, CDNs, trackers, or default Google STUN servers; outbound OpenGraph scraping is disabled by default (`ALLOW_EXTERNAL_OG_PREVIEW=0`).
- **Upload Threat & Archive/Image Shield**:
  - Blocks nested archives (archive-inside-archive by both extension and inner magic bytes).
  - Blocks zip-bombs via entry limits (`10,000`), uncompressed size cap (`4 GB`), compression ratio detection, overlapping ZIP header-offset detection (`zbsm`), and streaming byte-counted extraction.
  - Blocks self-extracting archives (SFX), RLO filename spoofing, and executables disguised under non-executable extensions.
  - Validates raster image magic bytes, Pillow `50 MP` decompression-bomb limits, polyglot archive tails, and active SVG scripts, plus serves `/v/<token>` with `X-Content-Type-Options: nosniff` and a `sandbox` CSP.
- **Optional VirusTotal Widget (`<= 200 MB`)**: Computes SHA-256 locally on the hub first and queries VirusTotal only when explicitly triggered by the user.
- **HTTPS / TLS 1.3** with `Strict-Transport-Security`, strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
- **CSRF validation** on mutating HTTP endpoints.
- **DER X.509 SHA-256 fingerprint pinning** in Android WebView, Desktop Electron, and Flutter clients, plus visible fingerprint verification on `/login`.
- **Fernet encryption at rest** (`ZIPZAPPER_DB_KEY`) for server state in `server_data/`.

## Important Non-Guarantees

- **Global chat** is encrypted on disk with Fernet, not peer-to-peer E2EE; every hub user can read global chat.
- **Shared cloud files** are readable by all signed-in hub users by design. In `AUTH_MODE=login`, anyone who can reach the hub port can sign in with a free username — use `AUTH_MODE=password` on networks shared with untrusted peers.
- A full OS compromise of the server host exposes `.env`, `server_data/`, and `vault_aes.key` (though E2EE DMs in `E2EE_REQUIRED=1` mode still keep private ECDH keys on client devices).

## Operational Hardening Checklist

1. Keep Redis bound strictly to `127.0.0.1` (never expose TCP `6379` to LAN or WAN).
2. Enable full-disk encryption (BitLocker, LUKS, FileVault) on the host machine.
3. Restrict filesystem permissions on `.env`, `key.pem`, `server_data/`, `uploads/`, and `notes_data/`.
4. Verify the TLS SHA-256 fingerprint on first connection when pinning in native apps.
5. Keep `/v/<token>` Range streaming and chunked upload metadata formats backward-compatible when extending media pipelines.
