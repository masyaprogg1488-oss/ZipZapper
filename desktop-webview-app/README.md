# ZipZapper Desktop (Windows / Linux / macOS)

Native Electron desktop wrapper for your ZipZapper hub — clean standalone window without browser address bars, automatic LAN/VPN discovery, and DER X.509 SHA-256 certificate pinning (TOFU).

## Features

- **Cross-platform desktop support**: Windows, Linux, and macOS (including native macOS application/edit menus so `Cmd+C`, `Cmd+V`, `Cmd+A`, and `Cmd+Q` work seamlessly).
- **Multi-network discovery**: Scans localhost, all active Wi-Fi/Ethernet subnets, Tailscale (`100.64.0.0/10`), and VPN (`26.0.0.0/8`) interfaces on ports `47821` and `5000`, plus manual `host:port` connection.
- **TOFU TLS pinning**: Computes exact DER X.509 SHA-256 fingerprints (`crypto.X509Certificate`), asks for confirmation on first connect or certificate rotation, and auto-accepts matching fingerprints thereafter.
- **Unified UX**: Local discovery screen (`src/ui/loading.html`) supports **Dark**, **AMOLED**, and **Light** themes as well as **EN / RU** localization.
- **Sandboxed navigation**: Exposes preload IPC only to the local discovery screen and restricts in-app navigation to your selected private/VPN HTTPS server.

## Run

```bash
cd desktop-webview-app
npm install
npm start
```

## Certificate Store Locations

- **Windows**: `%APPDATA%/ZipZapperDesktop/cert-store.json`
- **macOS**: `~/Library/Application Support/ZipZapperDesktop/cert-store.json`
- **Linux**: `$XDG_CONFIG_HOME/ZipZapperDesktop/cert-store.json` (or `~/.config/ZipZapperDesktop/cert-store.json`)
