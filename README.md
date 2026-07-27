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


## Quick Start

### 1. Download and Run (Automated)

**Windows:**
1. Download `zipzapper-windows-x64.zip` from Releases.
2. Unpack the folder and run `auto.bat`.
3. Open `https://localhost:47821` in your browser.

**Linux / macOS:**
```bash
git clone https://github.com/your/zipzapper.git
cd zipzapper
./auto.sh
```

### 2. Manual Run
See [Manual Run and Development](#manual-run-and-development).

---

## Requirements

*   **Python 3.10+** (developed on 3.12).
*   **Redis** (required for sessions and SSE): `sudo apt install redis` or `docker run -d -p 6379:6379 redis`.
*   Modern browser (Chrome 120+, Safari 16.4+, Firefox 120+) with Web Crypto API support.
*   **Optional:** `ffmpeg` or `opencv-python` for video previews.

---

## First Run: Certificate, Invite, Login

1.  **TLS Certificate:** On the first run, `app.py` generates a self-signed `cert.pem` and `key.pem`. Your browser will warn you. Click "Advanced" -> "Proceed".
    *   *The Android and Desktop apps use TOFU (Trust-On-First-Use) to pin this certificate automatically.*
2.  **Generate Invite:** In the server console (where Python is running), type `gen` and press Enter.
    *   Output: `[SUCCESS]: Generated invite: INV-A1B2C3D4...`
3.  **Registration:** Enter the invite code on the website and create a strong password. This password will be used for both account access and generating your E2E keys.

---

## Web Interface

*   **File Cloud:** Upload multiple files at once. Files are chunked and streamed directly to disk.
*   **Notes:** Create text notes or attach files. Uses a markdown-like syntax.
*   **Global Chat:** Public room for all connected users.
*   **Direct Messages (DM):** Click on a user in the chat list. All DM messages, files, and voice calls are **End-to-End Encrypted**.
*   **Gallery:** Click on images/videos in chat to view them in a lightbox. Supports downloading decrypted payloads directly.

---

## Security Center

Accessible via the shield icon in the header:
*   **Active Sessions:** View and revoke active web and mobile sessions.
*   **Trusted Devices:** Manage devices that skip 2FA.
*   **Login Confirmations:** Approve or deny login attempts from new devices in real-time.
*   **Password Change:** Re-encrypts your local keystore securely.

---

## Server Configuration (.env)

The server automatically creates a `.env` file and secures the database keys.

```env
BIND_ADDR=0.0.0.0
BIND_PORT=47821
REDIS_URL=redis://localhost:6379

# Network Mode
LAN_MODE=1              # 1 = Relaxed limits (LAN), 0 = Strict limits (WAN)
TRUSTED_PROXY=0         # 1 = Trust X-Forwarded-For if behind Nginx

# Storage Limits
CHUNK_SIZE_MB=32        # Default chunk size for uploads
```

---

## Network and Phone Access

To access the hub from your phone on the same Wi-Fi:
1.  Check the server console on startup, it will print your local IP (e.g., `https://192.168.1.55:47821`).
2.  If the connection times out on Windows, make sure the port is open in the Firewall:
    `netsh advfirewall firewall add rule name="ZipZapper" dir=in action=allow protocol=TCP localport=47821`
3.  For remote access, use a mesh VPN like **Tailscale**, **ZeroTier**, or **Radmin VPN**.

---

## Admin Console

Type commands directly into the terminal running `python3 app.py`:

*   `help` — Show commands
*   `gen` — Generate invite code
*   `ban <user> <reason>` — Ban user and kick them out of all sessions
*   `unban <user>` — Remove ban
*   `mute <user> <time> <reason>` — Mute in global chat (e.g. 10m, 1h)
*   `admin <user>` — Grant admin rights (can delete any global message)
*   `deluser <user>` — Permanently wipe account, files, and chat history
*   `wipe` — Factory reset (deletes all data, DBs, and TLS certs)

---

## Clients: Browser, Android, Desktop

### Android App (`/android-app`)
*   Native Kotlin WebView wrapper.
*   **TOFU TLS Pinning:** Securely pins the self-signed certificate upon first connection.
*   Supports background downloads, camera/microphone permissions for WebRTC, and hardware-accelerated media.

### Desktop App (`/desktop-webview-app`)
*   Electron-based wrapper.
*   Presents a clean, app-like window with system tray integration.

---

## Voice Calls (WebRTC)

ZipZapper supports secure P2P voice calling:
*   **LAN-Only:** STUN/TURN servers are completely disabled by default (`iceServers: []`) to prevent IP leaking to the outside internet.
*   **Encryption:** The WebRTC signaling process (SDP Offers, Answers, ICE Candidates) is E2E encrypted using the same DM AES keys. The audio stream itself is encrypted using mandatory DTLS-SRTP.

---

## Security Model

1.  **End-to-End Encryption (E2E):** DMs use AES-256-GCM. Keys are exchanged via ECDH (P-256) and verified using SPKI fingerprints. Keys are rotated (Ratcheting) every 100 messages or 5 minutes.
2.  **Shared Vault:** Global files and notes are encrypted with a symmetric `vault_aes.key` stored securely on the server.
3.  **Authentication:** Passwords are hashed using `argon2`. PBKDF2 (600,000 iterations) is used for deriving the local master key.
4.  **Anti-Spoofing:** Session cookies are tied directly to the client's IP address (`get_real_ip()`). Rate limiting (`flask-limiter`) is applied globally.
5.  **Sanitization:** User inputs are scrubbed with `bleach` on the backend and `DOMPurify` on the frontend.

---

## Backup and Reset

All databases and metadata are stored in `server_data/` as encrypted `.dat` files. Uploads are in `uploads/` and `notes_data/`.
To backup your hub, simply archive the entire ZipZapper directory.
To factory reset, type `wipe` in the admin console.

---

## Manual Run and Development

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
export REDIS_URL=redis://localhost:6379
python3 app.py
```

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

## Содержание

- [Зачем ZipZapper](#зачем-zipzapper)
- [Быстрый старт](#быстрый-старт)
- [Требования](#требования)
- [Первый запуск: сертификат, инвайт, вход](#первый-запуск-сертификат-инвайт-вход)
- [Веб-интерфейс](#веб-интерфейс)
- [Центр безопасности](#центр-безопасности)
- [Настройка сервера (`.env`)](#настройка-сервера-env)
- [Сеть и доступ с телефона](#сеть-и-доступ-с-телефона)
- [Консоль администратора](#консоль-администратора)
- [Клиенты: браузер, Android, Desktop](#клиенты-браузер-android-desktop)
- [Голосовые звонки (WebRTC)](#голосовые-звонки-webrtc)
- [Модель безопасности](#модель-безопасности)
- [Резервное копирование и сброс](#резервное-копирование-и-сброс)
- [Ручной запуск и разработка](#ручной-запуск-и-разработка)
- [Структура проекта](#структура-проекта)
- [Полезные API](#полезные-api)
- [Решение проблем](#решение-проблем)
- [Дополнительная документация](#дополнительная-документация)

---

## Зачем ZipZapper

| Возможность | Описание |
| --- | --- |
| **Облако** | Загрузка больших файлов чанками, превью, архивы, комментарии, шаринг по токену |
| **Заметки** | Вложенные блокноты, вложения, совместное редактирование через баннеры |
| **Мессенджер** | Глобальный чат + личные DM с E2E, реакции, ответы, пины, стикеры, звонки |
| **Безопасность** | TLS 1.3, 2FA, сессии, доверенные устройства, подтверждение входа |
| **Локальность** | Всё на вашем ПК/сервере; Redis только на localhost |

> Рассчитан на **доверенную локальную сеть** (домашний Wi‑Fi, VLAN, Tailscale, Radmin VPN). Это не публичный SaaS — открывайте в интернет только осознанно.

---

## Быстрый старт

Один клик — `bootstrap.py` сам поднимает Redis (Docker или нативно), ставит зависимости, создаёт `.env` и ключи.

| Платформа | Команда | Что происходит |
| --- | --- | --- |
| **Windows** | Двойной клик по [`auto.bat`](auto.bat) | Python → Docker/Redis → `pip install` → `app.py` |
| **Linux** | `chmod +x auto.sh && ./auto.sh` | То же через bash |
| **Android (Termux)** | `chmod +x auto-termux.sh && ./auto-termux.sh` | `pkg` + Redis без Docker |

Альтернатива — фоновые установщики: [`scripts/install-windows.ps1`](scripts/install-windows.ps1), [`scripts/install-unix.sh`](scripts/install-unix.sh).

После старта в консоли появятся ссылки на все интерфейсы:

```text
======================================================
  ZipZapper - open in browser (accept cert once)
------------------------------------------------------
  [LOCAL         ] https://127.0.0.1:47821
  [Wi-Fi / LAN   ] https://192.168.1.42:47821
  [Tailscale     ] https://100.x.x.x:47821
  [VPN (Radmin)  ] https://26.x.x.x:47821
======================================================
```

**На телефоне** открывайте **LAN-IP сервера**, не `127.0.0.1` — иначе вы попадёте на сам телефон, а не на хаб.

---

## Требования

| Компонент | Минимум |
| --- | --- |
| Python | **3.10+** (в PATH на Windows) |
| Redis | Локально на `127.0.0.1` (bootstrap поднимает через Docker или пакетный менеджер) |
| ОС | Windows 10+, Linux, Termux (Android) |
| Браузер | Chromium / Firefox / Safari с Web Crypto API (**нужен HTTPS**) |
| Опционально | Docker Desktop (Windows) — для авто-Redis |

Порты:

- **47821/TCP** — веб-сервер ZipZapper (HTTPS; legacy-клиенты также сканируют 5000)
- **6379/TCP** — Redis (**только localhost**, не пробрасывать в LAN/интернет)

---

## Первый запуск: сертификат, инвайт, вход

### 1. Принять TLS-сертификат

Сервер использует **самоподписанный** сертификат (`cert.pem` / `key.pem`). При первом заходе браузер предупредит — нажмите «Продолжить» / «Доверять».

На странице входа отображается **SHA-256 отпечаток** сертификата — сверьте его с хостом лично или через [`GET /api/server/fingerprint`](#полезные-api). Нативные клиенты (Android / Desktop) запоминают отпечаток автоматически (TOFU).

### 2. Создать инвайт-код

Регистрация **только по приглашению**. В консоли сервера (окно, где запущен `app.py`):

```text
> gen
[УСПЕХ]: Сгенерирован инвайт: INV-XXXXXXXXXXXXXXXXXXXXXXXX
```

Код одноразовый — после регистрации сгорает.

### 3. Зарегистрироваться

1. Откройте `https://<IP-сервера>:47821`
2. Вкладка регистрации → логин, пароль (8–128: буквы, цифра, A–Z или !@#), инвайт
3. Логин: латиница/кириллица, цифры, `-_!@#%` (до 32 символов)
4. Пароль: 8–128 символов, тот же набор символов

Первому пользователю можно выдать админ-права в консоли: `admin username`.

### 4. Войти с другого устройства

- Если включена **2FA** и уже есть активные сессии — потребуется код с `/security` (см. ниже)
- Можно отметить устройство как **доверенное** (30 дней по умолчанию) — тогда 2FA не спрашивается с этого браузера

---

## Веб-интерфейс

| Страница | URL | Назначение |
| --- | --- | --- |
| **Облако и заметки** | `/` | Файлы, загрузка drag-and-drop, заметки, блокноты, поиск |
| **Мессенджер** | `/chat` | Глобальный чат, личные DM, стикеры, звонки, E2E в ЛС |
| **Безопасность** | `/security` | Сессии, 2FA, доверенные устройства, подтверждение входа |
| **Вход** | встроен в `/` | Логин / регистрация (отдельный `login.html` для редиректов) |

### Облако (`index.html`)

- Чанковая загрузка с возобновлением, параллельные потоки (в LAN без искусственных лимитов)
- E2E Vault: файлы шифруются в браузере (AES-256-GCM)
- Превью изображений, видео, аудио; просмотр ZIP/7z/RAR
- Комментарии к файлам, описания, пагинация
- Заметки с вложениями, вложенные блокноты, хлебные крошки

### Мессенджер (`chat.html`)

- **Глобальный чат** — серверное шифрование Fernet (не E2E между пользователями)
- **Личные DM** — E2E (ECDH P-256 → AES-256-GCM), ключи в IndexedDB
- Подписи сообщений ECDSA, индикаторы verified / tampered
- Сверка ключей (5 эмодзи), реакции, ответы, пересылка, редактирование, закрепы
- Read receipts, typing, presence через **SSE**
- Стикеры, OG-превью ссылок, вставка скриншотов Ctrl+V
- Голосовые/видео звонки WebRTC в ЛС — см. [docs/WEBRTC.md](docs/WEBRTC.md)

---

## Центр безопасности

Страница [`/security`](templates/security.html) — единое место для защиты аккаунта.

| Функция | Описание |
| --- | --- |
| **Активные сессии** | Список устройств/браузеров; завершить одну или все кроме текущей |
| **Двухфакторная аутентификация (2FA)** | При входе с нового места — 6-значный код; включение/выключение в настройках |
| **Доверенные устройства** | «Запомнить это устройство» на 30 дней (`TRUSTED_DEVICE_DAYS`); можно отозвать |
| **Ожидающий вход** | Если кто-то входит в ваш аккаунт — подтвердить или **отклонить** (Deny) |
| **Deny cooldown** | Отклонение блокирует повторный вход с того же IP на 24 ч (`LOGIN_DENY_COOLDOWN_SEC`) |
| **Смена пароля** | Текущий пароль + два новых (без вставки); проверка сложности; совпадение новых полей |

> Код 2FA показывается **только** на `/security` у уже вошедшего пользователя — не во всплывающих окнах на других страницах.

Защита от перебора пароля:

- Регистрация и смена пароля: 8–128, буквы + цифра + (заглавная или спецсимвол); **Strong** — заглавная и спецсимвол без повторов (`Secret1!`), либо 14+ разнообразных

- 5 неудачных попыток → блок IP на **5 минут**
- Rate limit на `/login`, `/register`, `/login/2fa`

---

## Настройка сервера (`.env`)

При первом запуске `bootstrap.py` копирует [`.env.example`](.env.example) → `.env` и генерирует секреты (`ZIPZAPPER_*`). **Не коммитьте `.env` в git.**

### Основные параметры

| Переменная | По умолчанию | Описание |
| --- | --- | --- |
| `BIND_ADDR` | `0.0.0.0` | Интерфейс прослушивания |
| `BIND_PORT` | `47821` | HTTPS-порт |
| `REDIS_URL` | `redis://127.0.0.1:6379/0` | Redis (**только localhost**) |
| `LAN_MODE` | `1` | Режим LAN: большие чанки, мягкие лимиты для доверенных IP |
| `E2EE_REQUIRED` | `1` | Отклонять незашифрованные загрузки в vault |
| `SHARED_VAULT` | `1` | `1` = общее облако для всех пользователей хаба; `0` = файлы только владельца |
| `CHUNK_SIZE_MB` | `32` (LAN) | Размер чанка загрузки |
| `PARALLEL_UPLOADS` | `8` (LAN) | Параллельных потоков загрузки |
| `SYNC_MIN_INTERVAL_SEC` | `0` (LAN) | Минимальный интервал синхронизации клиента |
| `SESSION_COOKIE_SECURE` | `true` | Cookie только по HTTPS |
| `SESSION_LIFETIME_HOURS` | `168` | Время жизни сессии (7 дней) |

При старте создаётся `kubeconfig.yaml` (порт и URL хаба); тот же текст доступен по `/kubeconfig.yaml`.

### Безопасность и сессии

| Переменная | По умолчанию | Описание |
| --- | --- | --- |
| `TRUSTED_DEVICE_DAYS` | `30` | Срок доверенного устройства |
| `LOGIN_DENY_COOLDOWN_SEC` | `86400` | Cooldown после Deny входа (сек) |
| `PENDING_LOGIN_TTL_SEC` | `600` | Время жизни запроса на подтверждение входа |
| `ZIPZAPPER_FLASK_SECRET_KEY` | auto | Секрет Flask-сессий |
| `ZIPZAPPER_DB_KEY` | auto | Fernet-ключ метаданных на диске |
| `ZIPZAPPER_FILE_SERIALIZER_KEY` | auto | Ключ токенов файлов |

### WebRTC (звонки)

| Переменная | Описание |
| --- | --- |
| `WEBRTC_TURN_URL` | TURN-сервер, если устройства в разных подсетях |
| `WEBRTC_TURN_USER` / `WEBRTC_TURN_CRED` | Учётка **coturn** (не логин ZipZapper); при слабых значениях bootstrap генерирует случайные |
| `WEBRTC_STUN_URLS` | Дополнительные STUN (через запятую) |

### TLS

| Переменная | Описание |
| --- | --- |
| `CERT_PATH` | Путь к `cert.pem` |
| `KEY_PATH` | Путь к `key.pem` |
| `REGEN_TLS_CERT` | `1` — пересоздать сертификат при старте |

### Режимы хранилища

**`SHARED_VAULT=1`** (по умолчанию) — семейное/дружеское облако: все залогиненные пользователи видят общие файлы и заметки. Сервер выдаёт vault-ключ после логина.

**`SHARED_VAULT=0`** — строгая изоляция: ключ файлов из пароля каждого пользователя; чужие файлы не открыть.

**DM-чаты** всегда E2E между двумя участниками — независимо от `SHARED_VAULT`.

Подробнее: [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

### Доверенные сети (LAN mode)

Автоматически считаются локальными: `192.168.x.x`, `10.x.x.x`, `172.16–31.x.x`, Tailscale `100.64.x.x`, Radmin `26.x.x.x`, `127.0.0.1`.

---

## Сеть и доступ с телефона

1. **Запустите сервер** на ПК, подключённом к Wi‑Fi.
2. В консоли найдите строку `[Wi-Fi / LAN] https://192.168.x.x:47821`.
3. На телефоне в той же сети откройте этот URL.
4. Примите сертификат один раз.

### Windows Firewall

`bootstrap.py` в LAN-режиме может добавить правило для порта из `BIND_PORT`. Если не сработало:

```powershell
netsh advfirewall firewall add rule name="ZipZapper HTTPS" dir=in action=allow protocol=TCP localport=47821
```

### Tailscale / VPN

Установите Tailscale на сервер и клиенты — используйте IP `100.x.x.x` из вывода консоли. Redis по-прежнему только на машине с сервером.

### Чего не делать

- Не пробрасывайте **6379** (Redis) наружу
- Не публикуйте порт сервера в интернет без reverse-proxy, жёсткого TLS и понимания рисков
- Не храните `.env` и `server_data/` в публичных репозиториях

---

## Консоль администратора

В окне, где работает `app.py`, введите команды (после `help`):

| Команда | Действие |
| --- | --- |
| `help` | Список команд |
| `gen` | Создать одноразовый инвайт-код |
| `admin USER` | Выдать права администратора |
| `unadmin USER` | Снять права администратора |
| `ban USER причина` | Бан + принудительный выход из сессии |
| `unban USER` | Снять бан |
| `mute USER 10m причина` | Мут в глобальном чате (`5s`, `10m`, `1h`, `2d`) |
| `unmute USER` | Снять мут |
| `deluser USER` | Удалить аккаунт и все данные пользователя |
| `wipe` | Полная очистка (данные, TLS, Redis) + перезапуск |
| `exit` | Остановить сервер |

---

## Клиенты: браузер, Android, Desktop

### Браузер (рекомендуется)

Полный функционал: Web Crypto, E2E, загрузки, звонки. Три самодостаточных шаблона в [`templates/`](templates/): `index.html`, `chat.html`, `security.html`, `login.html`.

### Android ([`android-app/`](android-app/))

- Сканирование LAN на портах 47821 и 5000 (~5–15 с)
- TOFU-пиннинг самоподписанного TLS (без страшных SSL-страниц WebView)
- Микрофон, камера, загрузка файлов
- Кнопка **Change server** в меню — вернуться к экрану поиска сервера

Сборка: Android Studio → Open `android-app/` → Run. Release: `./gradlew assembleRelease`.  
Подробнее: [`android-app/README.md`](android-app/README.md).

### Desktop ([`desktop-webview-app/`](desktop-webview-app/))

Electron-оболочка без адресной строки, LAN-сканер, TOFU-сертификаты.

```bash
cd desktop-webview-app
npm install
npm start
```

Подробнее: [`desktop-webview-app/README.md`](desktop-webview-app/README.md).

### Flutter ([`mobile/`](mobile/))

Опциональный клиент с тем же API и форматом E2E (в разработке / экспериментальный).

---

## Голосовые звонки (WebRTC)

Кратко:

1. Все участники в **одной сети** (или настроен **TURN** в `.env`)
2. Сайт открыт по **LAN-IP**, не `127.0.0.1`
3. Личный чат (не глобальный) → кнопка телефона в шапке
4. Сигналинг в ЛС идёт в E2E-обёртке; голос — P2P (или через ваш TURN)

Полная инструкция: **[docs/WEBRTC.md](docs/WEBRTC.md)** (TURN/coturn, troubleshooting).

---

## Модель безопасности

| Слой | Защита |
| --- | --- |
| Транспорт | TLS 1.3, HSTS, CSP, `X-Frame-Options` |
| Аутентификация | Argon2id, CSRF, brute-force lockout, 2FA, trusted devices |
| DM | ECDH + AES-256-GCM; ключи только на клиенте |
| Подписи | ECDSA P-256, проверка в реальном времени |
| Файлы | Клиентское AES-256-GCM; режим shared/per-user |
| Anti-MITM | Отпечаток TLS + пиннинг в нативных клиентах |
| Нагрузка | Rate limits, лимиты SSE и параллельных загрузок |

Честные ограничения и threat model: **[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)**.  
Чеклист перед изменениями безопасности: **[docs/REGRESSION_GUARDRAILS.md](docs/REGRESSION_GUARDRAILS.md)**.

---

## Резервное копирование и сброс

### Что сохранить

| Путь | Содержимое |
| --- | --- |
| `server_data/` | Пользователи, инвайты, метаданные (зашифрованы Fernet) |
| `uploads/` | Зашифрованные файлы |
| `notes_data/` | Заметки и блокноты |
| `.env` | Конфигурация и секреты |
| `cert.pem` / `key.pem` | TLS (если клиенты уже запомнили отпечаток) |

### Полный сброс

- Консоль: команда `wipe`
- Или вручную удалить `uploads/`, `notes_data/`, `server_data/` и перезапустить

После `wipe` или удаления данных потребуются новые инвайты и регистрация.

---

## Ручной запуск и разработка

```bash
python -m venv .venv

# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env   # или дождаться bootstrap
python bootstrap.py --autostart
python app.py
```

Redis должен отвечать по `REDIS_URL`. HTTPS обязателен для Web Crypto в браузере.

### Проверка без запуска сервера

```bash
python scripts/smoke_check.py
```

### Сборка dist-пакета

```powershell
powershell -ExecutionPolicy Bypass -File scripts/sync-dist.ps1
```

Создаёт `dist/ZipZapper/` и `dist/ZipZapper.zip` для переноса на другую машину.

---

## Структура проекта

```text
app.py                  # Flask: REST + SSE + консоль админа
bootstrap.py            # Авто-настройка: Redis, Docker, .env, pip, firewall
auto.bat / auto.sh / auto-termux.sh
templates/
  index.html            # Облако и заметки
  chat.html             # Мессенджер
  security.html         # Центр безопасности
  login.html            # Страница входа
scripts/
  install-windows.ps1   # Фоновая установка зависимостей (Windows)
  install-unix.sh       # Фоновая установка (Linux)
  sync-dist.ps1         # Сборка dist/ZipZapper.zip
  smoke_check.py        # Быстрые проверки
android-app/            # Android WebView-клиент
desktop-webview-app/    # Electron-клиент
mobile/                 # Flutter-клиент (опционально)
docs/                   # WebRTC, security model, guardrails
requirements.txt
.env.example
```

**Runtime-папки** (создаются при первом запуске): `uploads/`, `notes_data/`, `server_data/`.

---

## Полезные API

| Endpoint | Назначение |
| --- | --- |
| `GET /api/config` | Чанки, LAN mode, лимиты загрузки |
| `GET /api/network` | Как сервер классифицирует ваш IP |
| `GET /api/server/fingerprint` | SHA-256 отпечаток TLS для пиннинга |
| `GET /api/crypto/vault_key` | Ключ vault (после логина) |
| `GET /sync_all` | Файлы + заметки + блокноты (пагинация) |
| `GET /api/session/stream` | SSE: presence, typing, события |
| `GET /api/security/sessions` | Сессии и доверенные устройства |
| `GET /api/chat/history/<peer>` | История чата + закрепы |

---

## Решение проблем

| Симптом | Что проверить |
| --- | --- |
| `Python not found` | Установите Python 3.10+ с галочкой **Add to PATH** (Windows) |
| Redis connection refused | Запустите Docker или `redis-server`; смотрите `.bootstrap.log` |
| Страница не открывается с телефона | Тот же Wi‑Fi? Firewall на 47821? Используете LAN-IP, не localhost? |
| Web Crypto / E2E не работает | Только **HTTPS**; HTTP не поддерживается |
| Звонки не соединяются | LAN-IP на всех устройствах; при NAT — TURN в `.env` ([WEBRTC.md](docs/WEBRTC.md)) |
| Сломался TLS после переустановки | Клиенты увидят новый отпечаток — подтвердите заново или `REGEN_TLS_CERT=0` и сохраните старые `cert.pem` |
| Медленная синхронизация | `SYNC_MIN_INTERVAL_SEC=0` в LAN; проверьте нагрузку на диск |
| Загрузка обрывается | Увеличьте `CHUNK_SIZE_MB` / `PARALLEL_UPLOADS`; смотрите `STALE_PART_MAX_AGE_HOURS` |

Логи bootstrap: [`.bootstrap.log`](.bootstrap.log) (в корне проекта после `auto.bat` / `auto.sh`).

---

## Дополнительная документация

| Документ | Тема |
| --- | --- |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | Threat model, SHARED_VAULT, E2E DM |
| [docs/WEBRTC.md](docs/WEBRTC.md) | Звонки, TURN, coturn |
| [docs/REGRESSION_GUARDRAILS.md](docs/REGRESSION_GUARDRAILS.md) | Чеклист перед security-изменениями |
| [android-app/README.md](android-app/README.md) | Сборка Android |
| [desktop-webview-app/README.md](desktop-webview-app/README.md) | Desktop Electron |

---

## Лицензия

MIT — используйте свободно на свой страх и риск в доверенных сетях.

---

**Сделано для тех, кто хочет, чтобы облако жило дома.**

</details>

</details>
