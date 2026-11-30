# ZipZapper — Android WebView App

Native Android shell for your self-hosted ZipZapper hub. Automatically discovers your server over Wi-Fi, LAN, Tailscale, or VPN, pins self-signed TLS certificates via TOFU, and provides full camera, microphone, and file-upload support.

---

## Features

| Feature | Detail |
| --- | --- |
| **LAN & VPN discovery** | Scans local subnets and VPN interfaces on ports `47821` (default) and `5000` (legacy) in parallel, plus manual `host:port` entry |
| **TOFU certificate pinning** | Extracts DER X.509 SHA-256 fingerprints in `ZZWebViewClient`; pins trusted LAN certs on first connect and prompts on fingerprint changes |
| **Unified themes & Lite Mode** | Discovery UI (`loading.html`) supports **Dark**, **AMOLED** (`#000000`), **Light**, and **Lite Mode** synced with the web app |
| **Native media & permissions** | Camera, microphone (for voice messages and WebRTC calls), file picker, trusted downloads, and natural hardware **Back** navigation |
| **Strict origin isolation** | Native JS bridge is exposed exclusively to the bundled `loading.html` discovery page and restricted to private/LAN/VPN HTTPS hosts |

---

## Project Structure

```text
android-app/
├── app/src/main/
│   ├── java/com/zipzapper/app/
│   │   ├── MainActivity.kt        # WebView lifecycle, permissions, back stack & JS bridge
│   │   ├── ServerDiscovery.kt     # Parallel subnet/VPN scanner (ports 47821 & 5000)
│   │   ├── HubPorts.kt            # Default & allowed hub port constants
│   │   ├── CertManager.kt         # TOFU SHA-256 DER fingerprint store
│   │   ├── ZZWebViewClient.kt     # TLS pinning & origin enforcement
│   │   ├── TrustedDownloader.kt   # Authenticated HTTPS downloads with pinned cert
│   │   └── VoiceRecordHelper.kt   # Native microphone helper
│   └── assets/loading.html        # Discovery UI (Dark / AMOLED / Light + Lite Mode)
├── build.gradle
└── settings.gradle
```

---

## Building

### Requirements

- **Android Studio** Hedgehog (2023.1+) or newer
- **JDK 17**
- **Android SDK** API 34

### Debug Run

1. Open Android Studio -> **Open** -> select `android-app/`.
2. Wait for Gradle sync to complete.
3. Connect an Android device or emulator and press **Run**.

### Release APK

```bash
./gradlew assembleRelease
```

To sign release builds automatically, copy `keystore.properties.example` to `keystore.properties` (excluded from git) and fill in your keystore path and credentials.
