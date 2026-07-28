# ZipZapper Mobile (Flutter)

Cross-platform client for the ZipZapper LAN hub.

## Features

- Session login (same API as web)
- TLS fingerprint pinning (`flutter_secure_storage`)
- mDNS hub discovery (`_localdrive._tcp`, `_zipzapper._tcp`)
- E2E file crypto compatible with web (`lib/crypto/file_e2e.dart`)

## Setup

```bash
cd mobile
flutter pub get
flutter run
```

Set hub URL manually or tap **Find hub** on the same LAN.

## E2E uploads

Unlock **E2E Vault** with your master password, then use the same chunked AES-GCM format as the web client (`encrypted=1`, `e2ee_meta` JSON).

See [`../docs/openapi.yaml`](../docs/openapi.yaml) for API details.

## mDNS on server (optional)

Advertise the hub with Avahi/Bonjour so mobile clients auto-discover:

```
_zipzapper._tcp.local
```

Register port 5000 (HTTPS) on the machine running `app.py`.
