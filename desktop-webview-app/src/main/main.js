const path = require("node:path");
const crypto = require("node:crypto");
const { app, BrowserWindow, ipcMain, dialog, session, shell } = require("electron");
const { scan, ping } = require("./discovery");
const { readStore, writeStore } = require("../shared/cert-store");

const HUB_PORTS = [47821, 5000];
const HUB_DEFAULT_PORT = 47821;

let mainWindow = null;
let currentTrustedHost = null;

function isAllowedHubPort(port) {
  return HUB_PORTS.includes(port);
}

function sendEvent(type, payload = {}) {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  mainWindow.webContents.send("zz:event", { type, ...payload });
}

function getStoredLastServer() {
  return readStore().lastServer || null;
}

function setStoredLastServer(url) {
  const store = readStore();
  store.lastServer = url;
  writeStore(store);
}

function setFingerprint(host, fp) {
  const store = readStore();
  store.fingerprints[host] = fp;
  writeStore(store);
}

function getFingerprint(host) {
  const store = readStore();
  return store.fingerprints[host] || null;
}

function fpSha256(cert) {
  const pem = cert.data || "";
  return crypto.createHash("sha256").update(pem).digest("hex");
}

function isLocalUiSender(event) {
  try {
    return event.sender.getURL().startsWith("file://");
  } catch {
    return false;
  }
}

function isAllowedPrivateHost(host) {
  if (host === "localhost" || host === "127.0.0.1") return true;
  const parts = String(host).split(".").map((x) => Number.parseInt(x, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a === 26
  );
}

function normalizeAllowedServerUrl(raw) {
  let u;
  try {
    u = new URL(String(raw || "").trim());
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  const port = u.port ? Number.parseInt(u.port, 10) : 443;
  if (!isAllowedHubPort(port)) return null;
  if (!isAllowedPrivateHost(u.hostname)) return null;
  return `https://${u.hostname}:${port}/`;
}

function isAllowedNavigation(url) {
  try {
    const u = new URL(url);
    const port = u.port ? Number.parseInt(u.port, 10) : 443;
    return u.protocol === "https:" && u.hostname === currentTrustedHost && isAllowedHubPort(port);
  } catch {
    return false;
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 430,
    height: 840,
    minWidth: 380,
    minHeight: 720,
    title: "ZipZapper Desktop",
    backgroundColor: "#020305",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true
    }
  });

  mainWindow.removeMenu();
  mainWindow.loadFile(path.join(__dirname, "../ui/loading.html"));

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });

  mainWindow.webContents.on("will-navigate", (event, url) => {
    if (url.startsWith("file://")) return;
    if (!isAllowedNavigation(url)) event.preventDefault();
  });

  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

app.on("certificate-error", async (event, webContents, url, error, certificate, callback) => {
  event.preventDefault();
  const host = (() => {
    try {
      return new URL(url).hostname;
    } catch {
      return null;
    }
  })();
  if (!host || webContents !== mainWindow?.webContents || host !== currentTrustedHost) {
    callback(false);
    return;
  }

  const newFp = fpSha256(certificate);
  const oldFp = getFingerprint(host);

  if (!oldFp) {
    const res = await dialog.showMessageBox(mainWindow, {
      type: "warning",
      buttons: ["Trust", "Cancel"],
      defaultId: 0,
      cancelId: 1,
      noLink: true,
      title: "Trust ZipZapper server?",
      message: `First TLS fingerprint for ${host}.`,
      detail:
        `Fingerprint: ${newFp.match(/.{1,4}/g).join(" ").slice(0, 119)}...\n\n` +
        "Only trust this if it matches the server shown on your PC."
    });
    if (res.response === 0) {
      setFingerprint(host, newFp);
      callback(true);
    } else {
      callback(false);
    }
    return;
  }
  if (oldFp === newFp) {
    callback(true);
    return;
  }

  const res = await dialog.showMessageBox(mainWindow, {
    type: "warning",
    buttons: ["Trust & update", "Cancel"],
    defaultId: 0,
    cancelId: 1,
    noLink: true,
    title: "Certificate fingerprint changed",
    message: `TLS certificate fingerprint changed for ${host}.`,
    detail:
      `Stored: ${oldFp.slice(0, 24)}...\n` +
      `New:    ${newFp.slice(0, 24)}...\n\n` +
      "This may happen when the server regenerates its self-signed certificate.\n" +
      "Trust the new fingerprint?"
  });

  if (res.response === 0) {
    setFingerprint(host, newFp);
    callback(true);
  } else {
    callback(false);
  }
});

ipcMain.handle("zz:page-ready", async (event) => {
  if (!isLocalUiSender(event)) return;
  const last = getStoredLastServer();
  if (last) {
    try {
      const ip = new URL(last).hostname;
      sendEvent("show-last-server", { url: last, ip });
      return;
    } catch {}
  }
  sendEvent("set-state", { state: "home" });
});

async function doScan() {
  sendEvent("set-state", { state: "scanning" });
  const found = await scan((pct) => sendEvent("scan-progress", { pct }));
  if (!found.length) {
    sendEvent("set-state", { state: "notfound" });
    return;
  }
  sendEvent("show-servers", { servers: found });
}

ipcMain.handle("zz:scan", async (event) => {
  if (!isLocalUiSender(event)) return;
  await doScan();
});
ipcMain.handle("zz:retry", async (event) => {
  if (!isLocalUiSender(event)) return;
  await doScan();
});

function navigateTo(url) {
  const safeUrl = normalizeAllowedServerUrl(url);
  if (!safeUrl) return;
  currentTrustedHost = new URL(safeUrl).hostname;
  setStoredLastServer(safeUrl);
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.loadURL(safeUrl);
  }
}

ipcMain.handle("zz:connect", async (event, url) => {
  if (!isLocalUiSender(event)) return;
  if (!url || typeof url !== "string") return;
  navigateTo(url.trim());
});

ipcMain.handle("zz:connect-manual", async (event, ip) => {
  if (!isLocalUiSender(event)) return;
  const clean = String(ip || "")
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/:\d+$/, "")
    .replace(/\/$/, "");
  if (!clean) return;
  navigateTo(`https://${clean}:${HUB_DEFAULT_PORT}`);
});

app.whenReady().then(async () => {
  createWindow();
  const s = session.defaultSession;
  s.setPermissionRequestHandler((webContents, permission, callback) => {
    const allowed = webContents === mainWindow?.webContents && ["media"].includes(permission);
    callback(Boolean(allowed));
  });
  await s.clearCache();
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});

app.on("activate", () => {
  if (!BrowserWindow.getAllWindows().length) createWindow();
});
