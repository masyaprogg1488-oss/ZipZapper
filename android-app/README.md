# ZipZapper — Android WebView App

Android shell for the ZipZapper messenger.
It discovers your self-hosted server on the local network, connects via HTTPS,
and handles self-signed TLS certificates automatically.

---

## Features

| Feature | Detail |
| --- | --- |
| **Server discovery** | Scans the Wi-Fi subnet for port 5000 (~5–15 s, up to 32 parallel probes). Progress bar updates smoothly (v1.1 fix). |
| **TOFU certificate pinning** | LAN hosts (192.168.x.x, etc.) auto-trust on first connect. Public/non-LAN hosts still show a fingerprint dialog. Cert changed → confirmation dialog. |
| **Connection errors** | Timeouts, SSL reject, and network errors return to discovery with a visible message (no infinite white screen). |
| **No SSL warning pages** | `onReceivedSslError` is overridden in `ZZWebViewClient`; the scary WebView SSL error page never appears for your own server. |
| **Beautiful discovery UI** | `loading.html` matches the dark theme of the web app. States: home → scanning → server picker → error + manual IP entry. |
| **Full WebView feature set** | JavaScript, DOM storage, file uploads, microphone, camera, media playback without gesture. The Android bridge is available only on the local discovery screen. |

---

## Project structure

```text
android-app/
├── app/
│   └── src/main/
│       ├── java/com/zipzapper/app/
│       │   ├── MainActivity.kt       # orchestrates discovery + WebView
│       │   ├── ServerDiscovery.kt    # LAN port scanner
│       │   ├── CertManager.kt        # TOFU fingerprint storage
│       │   └── ZZWebViewClient.kt    # SSL override + navigation
│       ├── assets/
│       │   └── loading.html          # discovery / scan UI
│       └── res/…
├── build.gradle
└── settings.gradle
```

---

## Building

### Requirements

- **Android Studio** Hedgehog (2023.1) or later
- **JDK 17** (bundled with Android Studio)
- **Android SDK** API 34

### Steps

1. Open Android Studio → **Open** → select this `android-app/` folder.
2. Wait for Gradle sync to finish (it downloads dependencies automatically).
3. Connect an Android device (USB debugging on) **or** start an emulator.
4. Press **Run ▶**.

### Generating a release APK

```bash
./gradlew assembleRelease
```

The unsigned APK will be at:
`app/build/outputs/apk/release/app-release-unsigned.apk`

Sign it with `apksigner` or via Android Studio's **Build → Generate Signed Bundle/APK**.

---

## How TLS / certificate pinning works

1. Your Flask server (`app.py`) uses a **self-signed certificate**.
2. Android's WebView normally blocks self-signed certs with an error page.
3. `ZZWebViewClient.onReceivedSslError()` intercepts the error **before** that page is shown.
4. It extracts the certificate's SHA-256 fingerprint (via `SslCertificate.saveState()` DER bytes).
5. **First connect (LAN)** → fingerprint stored automatically; optional dialog for non-LAN hosts.
6. **Subsequent connects** → fingerprint compared; if it matches, `handler.proceed()` is called silently.
7. **Fingerprint mismatch** (e.g. the server regenerated its self-signed cert) → an `AlertDialog` is shown. The user taps "Trust & update" to accept the new cert, or "Cancel" to abort.

This gives you the convenience of zero-friction self-signed certs while still
detecting unexpected certificate replacements.

Connections are restricted to HTTPS servers on port `5000` in localhost,
private LAN ranges, Tailscale `100.64.0.0/10`, or Radmin `26.0.0.0/8`.

---

## Changing the server port

Edit `ServerDiscovery.kt`:

```kotlin
private const val PORT = 5000   // ← change here
```

---

## Permissions used

| Permission | Why |
| --- | --- |
| `INTERNET` | Network access |
| `ACCESS_WIFI_STATE` / `ACCESS_NETWORK_STATE` | Subnet detection |
| `RECORD_AUDIO` | Voice messages in the web app |
| `CAMERA` | Photo/video in the web app |
| `READ_MEDIA_*` / `READ_EXTERNAL_STORAGE` | File attachment picker |

---

## Customising the app icon

Replace the vector drawables in
`app/src/main/res/drawable/ic_launcher_foreground.xml` and
`app/src/main/res/drawable/ic_launcher_background.xml`
or drop PNG files into the `mipmap-*` density folders as usual.
