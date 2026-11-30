# ZipZapper Mobile — Flutter Client (Android & iOS)

Cross-platform native mobile client for **Android** and **iOS** connecting to your self-hosted ZipZapper hub.

## Features

- **Android & iOS ready**: Includes iOS local-network, mDNS Bonjour (`_zipzapper._tcp`, `_localdrive._tcp`), camera, microphone, and photo library declarations in [`ios/Runner/Info.plist`](ios/Runner/Info.plist).
- **Automatic hub discovery**: Combines mDNS discovery with parallel LAN subnet scanning on port `47821` (default) and `5000`, plus manual URL entry.
- **Dual authentication modes**: Detects server `/api/auth/policy` automatically — signs in with username only (`AUTH_MODE=login`) or username + password (`AUTH_MODE=password`).
- **DER X.509 SHA-256 TOFU pinning**: Synchronous RFC 6234 SHA-256 fingerprint verification persisted in `flutter_secure_storage`.
- **Shared Vault crypto**: Fetches `vault_aes.key` via `/api/crypto/vault_key` when `e2ee_required` is enabled and uses web-compatible chunked AES-256-GCM (`lib/crypto/file_e2e.dart`), or uploads directly over TLS when `e2ee_required` is off.
- **Unified UX**: **Dark**, **AMOLED** (`#000000`), and **Light** themes, **Lite Mode**, and **EN / RU** localization.

## Setup & Run

```bash
cd mobile
flutter pub get
flutter run
```

For iOS builds on macOS with Xcode installed:

```bash
cd mobile
flutter build ios
```
