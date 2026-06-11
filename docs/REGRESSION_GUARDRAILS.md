# ZipZapper Regression Guardrails

Use this checklist after any security, WebView, upload, chat, or storage change.

## Never Change Without A Separate Migration Plan

- `/v/<token>` media streaming response shape, Range handling, and `decrypt=1`
  behavior.
- E2EE upload chunk metadata format.
- Client-side vault key names and encrypted file metadata fields.
- DM E2E message payload format (`e2ee_payload`) and ratchet state layout.
- WebRTC offer/answer/candidate envelope format.

## Required Smoke Checks

### Auth And Session

- Login succeeds with a valid account.
- Failed login is rate-limited after repeated attempts.
- Register requires a valid invite.
- Logout clears session and sensitive client session storage.

### Chat

- Open global chat.
- Send a normal text message.
- Edit your own message and confirm the scroll position does not jump to the
  bottom because of the edit.
- Send a new message and confirm the chat jumps instantly to the bottom.
- Send a DM and verify E2E indicators still work.
- Reply, forward, react, pin, copy, and delete still work.

### E2E Media Streaming

- Upload encrypted image, audio, and video files.
- Preview/play each one in the browser.
- Seek video/audio to force Range requests.
- Download each file.
- Close and reopen the viewer.
- Confirm `/v/...` playback URLs still work and no streaming endpoints were
  rewritten.

### Notes And Comments

- Create a note.
- Edit a note.
- Attach media to a note.
- Add a file comment.
- Edit your own comment.
- Delete your own comment.
- Confirm comments auto-scroll only after add/edit, not during unrelated note
  edits.

### Android WebView

- Start on the local Secure Hub screen.
- Scan LAN and connect to a `:5000` server.
- Confirm first fingerprint trust prompt appears.
- Confirm changed fingerprint prompts before update.
- Confirm off-origin navigation is blocked.
- Verify file picker, camera, microphone, chat, notes, and media preview.

### Desktop WebView

- Start on the local Secure Hub screen.
- Scan LAN and connect to a `:5000` server.
- Confirm first fingerprint trust prompt appears.
- Confirm changed fingerprint prompts before update.
- Confirm external navigation is blocked or opened outside the app.
- Verify no `ZZDesktop` bridge exists on the remote server page.

## Operational Checks

- Redis is reachable only from localhost.
- `.env`, `server_data/`, `uploads/`, and `notes_data/` have restrictive OS
  permissions.
- The server fingerprint shown to users matches the certificate in use.
- `LAN_MODE=1` is used only on trusted networks.
