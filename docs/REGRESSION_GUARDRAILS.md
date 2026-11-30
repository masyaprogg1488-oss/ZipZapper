# ZipZapper Regression Guardrails

Use this checklist after any security, WebView, upload, chat, theme, or storage change.

## Never Change Without A Migration Plan

- `/v/<token>` media streaming response shape, HTTP `Range` (`206`) handling, and `decrypt=1` behavior.
- E2EE upload chunk metadata layout (`e2ee_meta`) and `vault_aes.key` compatibility.
- DM E2EE payload envelope (`e2ee_payload`), ECDSA signature verification, and ratchet state layout.
- WebRTC offer/answer/ICE signaling envelope format.

## Automated Pre-Flight

- Run `python scripts/smoke_check.py` and confirm `SMOKE OK`.

## Functional Smoke Checklist

### Auth Modes & Encryption Policy

- `AUTH_MODE=login`: sign in with username only; verify `/api/config` reports `e2ee_required: false` under `E2EE_REQUIRED=auto`.
- `AUTH_MODE=password`: register with one-time `gen` invite; verify Argon2id login, rate-limiting on bad passwords, 2FA/session listing on `/security`, and `e2ee_required: true` under `E2EE_REQUIRED=auto`.
- Logout clears server session and sensitive client session/sent-plaintext caches.

### UX Sync (Themes, Lite Mode, Localization, Mobile)

- Cycle `Dark -> AMOLED -> Light` on any page and confirm all pages (`/`, `/chat`, `/security`, `/login`) reflect the chosen theme.
- Toggle `Lite Mode` and `EN / RU` and confirm cross-page persistence.
- Check mobile viewport (`<= 540px`) and notched safe-area headers on `/` and `/chat` — note cards render cleanly without horizontal cramping or header overlap.

### Cloud Streaming, Notes & ACLs

- Upload image, audio, and video files; preview and seek media (`206 Partial Content` Range requests) and download files.
- Create/edit nested notebooks, notes, note attachments, file descriptions, and file comments.
- Confirm User B can view/download shared items, while only User A (owner) or an admin can edit or delete User A's items.

### Messenger (`chat.html`)

- Send, edit, reply, forward, react, pin, copy, and delete messages in Global chat and DMs (both `E2EE_REQUIRED=0` and `E2EE_REQUIRED=1`).
- Verify gallery media preview, forward, and delete actions.

### Native Clients

- **Desktop Electron (`Windows / Linux / macOS`)**: discover `:47821` (or `:5000`) hub, verify DER SHA-256 TOFU prompt, confirm external origins open outside the app shell, and verify macOS keyboard shortcuts (`Cmd+C/V/A/Q`).
- **Android WebView**: scan LAN/VPN, verify TOFU cert pinning, test camera/microphone permissions, file uploads, and hardware Back navigation.
- **Flutter (`Android / iOS`)**: discover or enter `:47821` hub, verify DER SHA-256 pinning, sign in under both `login` and `password` modes, and test file upload/download.
