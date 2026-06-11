# ZipZapper Desktop WebView (Windows/Linux)

Native desktop shell (without browser UI bars) for your existing web app.

## What it does

- opens a clean app window (no address bar, no browser tabs)
- shows a local start screen for server discovery
- scans LAN for open `:5000` hosts
- supports manual IP connect
- handles self-signed certs with TOFU fingerprint pinning:
  - first connect: ask before trusting + save fingerprint
  - next connects: auto-accept same fingerprint
  - fingerprint changed: ask user to trust/update
- exposes the native bridge only to the local discovery page
- blocks navigation outside the selected `https://...:5000` local server

## Run

```bash
cd desktop-webview-app
npm install
npm start
```

## Files

- `src/main/main.js` - Electron main process, window + cert handling + IPC
- `src/main/discovery.js` - subnet scan for port 5000
- `src/main/preload.js` - secure bridge for UI
- `src/ui/loading.html` - local discovery UI (Secure Hub style)
- `src/shared/cert-store.js` - persisted fingerprints + last server

## Fingerprint store location

- Windows: `%APPDATA%/ZipZapperDesktop/cert-store.json`
- Linux: `$XDG_CONFIG_HOME/ZipZapperDesktop/cert-store.json` or `~/.config/ZipZapperDesktop/cert-store.json`

Allowed hosts are localhost, RFC1918 private LAN addresses, Tailscale
`100.64.0.0/10`, and Radmin `26.0.0.0/8`, always on HTTPS port `5000`.
