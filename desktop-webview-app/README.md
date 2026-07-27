# ZipZapper

**Your Private Cloud in the Local Network / Ваше приватное облако в локальной сети** — files, notes, and a messenger running on your own hardware.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-2.2%2B-000000?logo=flask&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-sessions%20%26%20SSE-DC382D?logo=redis&logoColor=white)
![TLS](https://img.shields.io/badge/Transport-TLS%201.3-2ea44f)
![E2E](https://img.shields.io/badge/E2E-AES--GCM%20%2B%20ECDH%20%2B%20Ratchet-2ea44f)
![WebRTC](https://img.shields.io/badge/WebRTC-LAN%20Only-2ea44f)
![License](https://img.shields.io/badge/License-MIT-blue)

<details>
  <summary><b>🇺🇸 English Version</b></summary>

ZipZapper turns your PC, server, or Android phone into a private enterprise-grade hub: shared cloud storage, notebooks, and chat via Wi-Fi / LAN / VPN — without third-party clouds. Your data stays with you; direct messages (DM), signaling, and files are encrypted end-to-end on clients.

## Core Features
*   **Enterprise-Grade Security:** Trust-On-First-Use (TOFU) TLS certificate pinning calculated from strict DER hashing. Session cookies are strictly tied to the client's IP address.
*   **True End-to-End Encryption:** Messages, file chunks, and WebRTC (SDP/ICE) signaling are encrypted locally. It uses AES-256-GCM (with prepended randomized IVs), ECDH P-256, and dynamic key rotation (ratcheting) every 100 messages or 5 minutes.
*   **Chunked Uploads:** High-speed parallel chunk uploads featuring OS-level file locking (`fcntl`/`msvcrt`), out-of-order chunk writing, and `Content-Length` validation to prevent memory bombs.
*   **Real-time SSE via Redis:** Optimized real-time Server-Sent Events utilizing Redis Pub/Sub, robust 20-second heartbeats, and client-side reconnect logic.
*   **LAN-only WebRTC:** P2P Audio/Video calls explicitly locked down to LAN (`iceServers: []`) enforcing `DTLS-SRTP` (`rtcpMuxPolicy: 'require'`).
*   **Cross-platform & UI/UX:** Smooth Telegram-like UI utilizing `DocumentFragment` batch rendering to eliminate scroll jitter. Features a `Lite-mode` for low-end hardware, automated `bleach`/`DOMPurify` input sanitization, and fallback cryptography (`@noble/curves`) for older iOS Safari browsers.

## Table of Contents
- [Why ZipZapper](#why-zipzapper)
- [Quick Start](#quick-start)
- [Requirements](#requirements)
- [First Run: Certificate, Invite, Login](#first-run-certificate-invite-login)
- [Web Interface](#web-interface)
- [Security Center](#security-center)
- [Server Configuration (.env)](#server-configuration-env)
- [Network and Phone Access](#network-and-phone-access)
- [Admin Console](#admin-console)
- [Clients: Browser, Android, Desktop](#clients-browser-android-desktop)
- [Voice Calls (WebRTC)](#voice-calls-webrtc)
- [Security Model](#security-model)
- [Backup and Reset](#backup-and-reset)
- [Manual Run and Development](#manual-run-and-development)
- [Project Structure](#project-structure)
- [Useful APIs](#useful-apis)
- [Troubleshooting](#troubleshooting)
- [Additional Documentation](#additional-documentation)

---

## Why ZipZapper

| Feature | Description |
| --- | --- |
| **Cloud** | Upload large files in chunks, previews, archives, comments, token sharing |
| **Notes** | Nested notebooks, attachments, collaborative editing via banners |
| **Messenger** | Global chat + private DM with E2E, reactions, replies, pins, stickers, calls |
| **Security** | TLS 1.3, 2FA, sessions, trusted devices, login confirmation |

</details>

<details open>
  <summary><b>🇷🇺 Русская Версия</b></summary>

ZipZapper превращает ПК, сервер или Android-телефон в приватный enterprise-хаб: общее облако, блокноты и чат по Wi‑Fi / LAN / VPN — без сторонних серверов. Данные остаются у вас; DM-переписка, файлы и звонки шифруются end-to-end на клиентах.

## Основные возможности (Enterprise фичи)
*   **Продвинутая Безопасность:** Trust-On-First-Use (TOFU) TLS-пиннинг, где отпечатки вычисляются из строгих бинарных DER сертификатов (x509-certificate). Включены Rate-лимиты и Secure Cookies (Strict samesite), которые также жестко привязаны к IP-адресу пользователя (защита от Spoofing'а).
*   **Честное E2E Шифрование:** Сообщения, чанки файлов и WebRTC сигналы (SDP/ICE) шифруются локально. Используется AES-256-GCM (со случайно генерируемыми локальными IV для каждого сообщения/чанка), ключи ECDH P-256 (format: `raw`), а также ротация ключей (Ratchet) каждые 100 сообщений или 5 минут.
*   **Чанковая Загрузка (Chunked Uploads):** Параллельная загрузка с использованием файловых блокировок ОС (`fcntl`/`msvcrt`). Сервер правильно записывает несинхронные (out-of-order) чанки через `f.seek()` и строго валидирует размеры (`Content-Length`), чтобы не допустить memory-бомб.
*   **Real-time SSE через Redis:** Полноценный стриминг на базе Redis Pub/Sub (вместо in-memory очередей), с 20-секундными heartbeats и таймаут-реконнектами на стороне клиента.
*   **WebRTC только для LAN:** P2P Аудио/Видео звонки настроены на строгую приватность без сторонних STUN/TURN серверов (`iceServers: []`) и требуют шифрования (`rtcpMuxPolicy: 'require'`).
*   **Кросс-платформенность и UI/UX:** Максимально плавный UI (подобно Telegram) с батч-рендерингом элементов чата через `DocumentFragment`, чтобы избежать "прыгающего" скролла. Добавлен `Lite-mode` для слабых устройств, санитизация данных (`bleach` / `DOMPurify`), а также поддержка iOS Safari (резервный фоллбэк на `@noble/curves`).



</details>
