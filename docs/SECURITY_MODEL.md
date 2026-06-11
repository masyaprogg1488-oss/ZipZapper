# ZipZapper Security Model



ZipZapper is designed as a private local hub. It can be very close to a

direct-cable workflow when the host, network, and clients are controlled, but it

is not a mathematical guarantee that nothing can ever leak or fail.



## Intended Trust Model



- The server machine is trusted and physically protected.

- The local network is controlled by you: home LAN, dedicated Wi-Fi, VLAN, or

  a trusted VPN such as Tailscale.

- Users who receive accounts or invite codes are trusted to access the shared

  hub.

- Browser, Android WebView, and desktop WebView clients are trusted endpoints.

- Redis, `.env`, `server_data/`, `uploads/`, and `notes_data/` are treated as

  sensitive runtime state.



## Two storage models (pick one in `.env`)



### `SHARED_VAULT=1` — shared cloud (default, original ZipZapper idea)



- Files and notes on disk are encrypted (AES-GCM chunks + Fernet metadata).

- All **logged-in hub users** receive the same vault key from the server after

  login (`/api/crypto/vault_key`).

- Everyone on the hub can open, preview, and download cloud files — this is

  **intentional** for a family/friends shared drive.

- The server **can** help decrypt for streaming previews when `decrypt=1`.

- This is **not** “only two devices, server never helps” E2E. It is

  **encrypted shared storage on a trusted hub**.



### `SHARED_VAULT=0` — per-user files only



- File key is derived from **each user's password** at login (never sent to

  others).

- User A cannot decrypt User B's cloud uploads. Shared cloud breaks.

- Use only if you want strict per-account file isolation on one server.



**You cannot have both full shared cloud and “server never sees file keys” with

the current design.** That would need a future feature: per-file keys wrapped

for each hub member (not implemented).



## What is always protected (both modes)



- Transport: HTTPS/TLS; native apps pin certificate fingerprints.

- **DM chats**: browser-side E2E (ECDH + AES-GCM + ratchet). Server stores only

  ciphertext. Stickers and GIFs in DM are inside that ciphertext.

- **Sticker packs** (browser): encrypted locally with a key derived from the

  user's E2E identity key (IndexedDB).

- CSRF on mutating HTTP requests.

- Server DB metadata encrypted with `ZIPZAPPER_DB_KEY` (Fernet).



## Important non-guarantees



- **Global chat** is not user-to-user E2E. It is server-side Fernet. Only **DM**

  is true E2E between participants.

- With `SHARED_VAULT=1`, anyone with a hub account can read cloud files (by

  design). Protect accounts and invites.

- Fernet / vault key on the server means a **full server compromise** can read

  stored cloud payloads and metadata.

- XSS in the web UI can expose keys and plaintext in memory during a session.

- First self-signed cert trust is TOFU; verify fingerprint on first connect.



## Recommended release settings (shared hub)



```env

E2EE_REQUIRED=1

SHARED_VAULT=1

```



DM privacy does not require disabling the shared vault. They are separate layers.



## Required operational hardening



1. Keep Redis bound to localhost. Do not expose TCP `6379` to the LAN.

2. Use OS disk encryption and strict permissions on `.env`, `server_data/`,

   `uploads/`, and `notes_data/`.

3. Run the hub on a trusted network segment. Avoid guest Wi-Fi.

4. Use strong account passwords and short-lived, one-time invite codes.

5. Verify the server fingerprint on first connection from every native shell.

6. Keep Android APKs and desktop builds signed and distributed from a trusted

   source.



## E2E media streaming guardrail



The existing E2E media preview/download streaming pipeline is intentionally

left stable. Security changes must not rewrite `/v/...` streaming, vault media

range handling, chunk upload/decrypt formats, or client playback URLs unless a

separate migration plan and regression test pass are approved.


