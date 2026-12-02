# ZipZapper Desktop (Windows / Linux / macOS)

Native Electron desktop wrapper for your ZipZapper hub — clean standalone window without browser address bars, automatic LAN/VPN discovery, and DER X.509 SHA-256 certificate pinning (TOFU).

## Features

- **Single Portable `.exe` on Windows**: Packages into one standalone `ZipZapper.exe` (`electron-builder --win portable`) with no installer or extra DLL folders.
- **Cross-platform desktop support**: Windows, Linux, and macOS (native macOS menus + `Ctrl+Shift+O` / `Cmd+Shift+O` and **Change server** sidebar button).
- **Multi-network discovery**: Scans localhost, active Wi-Fi/Ethernet subnets (prioritized ahead of VM/WSL bridges), Tailscale (`100.64.0.0/10`), and VPN (`26.0.0.0/8`) interfaces on ports `47821` and `5000`, plus manual `host:port` connection.
- **Resilient reconnect & TOFU TLS pinning**: Computes exact DER X.509 SHA-256 fingerprints (`crypto.X509Certificate`), saves pinned stores atomically, prevents blank black screens if an IP goes offline, and auto-allows WebRTC microphone/clipboard permissions.
- **Unified UX**: Local discovery screen (`src/ui/loading.html`) supports **Dark**, **AMOLED**, and **Light** themes as well as **EN / RU** localization.

## Run from Source

```bash
cd desktop-webview-app
npm install
npm start
```

## Build Single Portable `ZipZapper.exe` (Windows)

```powershell
cd desktop-webview-app
powershell -ExecutionPolicy Bypass -File .\build-win-exe.ps1
```

Outputs a single self-contained file: `desktop-webview-app/dist/ZipZapper.exe`.

## Certificate Store Locations

- **Windows**: `%APPDATA%/ZipZapperDesktop/cert-store.json`
- **macOS**: `~/Library/Application Support/ZipZapperDesktop/cert-store.json`
- **Linux**: `$XDG_CONFIG_HOME/ZipZapperDesktop/cert-store.json` (or `~/.config/ZipZapperDesktop/cert-store.json`)
