const path = require("node:path");
const crypto = require("node:crypto");
const { app, BrowserWindow, Menu, ipcMain, dialog, session, shell } = require("electron");
const { scan } = require("./discovery");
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
  try {
    if (cert && cert.data) {
      const x509 = new crypto.X509Certificate(cert.data);
      return crypto.createHash("sha256").update(x509.raw).digest("hex");
    }
  } catch {}
  const pem = (cert && cert.data) || "";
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
  const h = String(host || "").toLowerCase();
  if (h === "localhost" || h === "127.0.0.1" || h === "::1") return true;
  const parts = h.split(".").map((x) => Number.parseInt(x, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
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

function loadDiscoveryPage() {
  currentTrustedHost = null;
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.loadFile(path.join(__dirname, "../ui/loading.html"));
  }
}

function setupMacMenu() {
  if (process.platform !== "darwin") return;
  const template = [
    {
      label: app.name,
      submenu: [
        { role: "about" },
        { type: "separator" },
        {
          label: "Change Hub Server",
          accelerator: "CmdOrCtrl+Shift+O",
          click: () => loadDiscoveryPage()
        },
        { type: "separator" },
        { role: "hide" },
        { role: "hideOthers" },
        { role: "unhide" },
        { type: "separator" },
        { role: "quit" }
      ]
    },
    { role: "editMenu" },
    { role: "viewMenu" },
    { role: "windowMenu" }
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 820,
    minWidth: 380,
    minHeight: 640,
    title: "ZipZapper Desktop",
    backgroundColor: "#000000",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true
    }
  });

  if (process.platform === "darwin") {
    setupMacMenu();
  } else {
    mainWindow.removeMenu();
  }
  loadDiscoveryPage();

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
    if (isAllowedPrivateHost(host)) {
      setFingerprint(host, newFp);
      callback(true);
      return;
    }
    const res = await dialog.showMessageBox(mainWindow, {
      type: "warning",
      buttons: ["Trust", "Cancel"],
      defaultId: 0,
      cancelId: 1,
      noLink: true,
      title: "Trust ZipZapper server?",
      message: `First TLS fingerprint for ${host}.`,
      detail:
        `SHA-256: ${newFp.match(/.{1,4}/g).join(" ").slice(0, 119)}\n\n` +
        "Only trust this if it matches your ZipZapper server."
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
  const raw = String(ip || "").trim().replace(/^https?:\/\//, "").replace(/\/$/, "");
  if (!raw) return;
  const portMatch = raw.match(/:(\d+)$/);
  const port = portMatch ? Number.parseInt(portMatch[1], 10) : HUB_DEFAULT_PORT;
  const cleanHost = raw.replace(/:\d+$/, "");
  if (!cleanHost) return;
  navigateTo(`https://${cleanHost}:${isAllowedHubPort(port) ? port : HUB_DEFAULT_PORT}`);
});

app.whenReady().then(async () => {
  createWindow();
  const s = session.defaultSession;
  const allowedPerms = new Set(["media", "clipboard-read", "clipboard-sanitized-write", "notifications", "fullscreen"]);
  s.setPermissionRequestHandler((webContents, permission, callback) => {
    const allowed = webContents === mainWindow?.webContents && allowedPerms.has(permission);
    callback(Boolean(allowed));
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});

app.on("activate", () => {
  if (!BrowserWindow.getAllWindows().length) createWindow();
});
