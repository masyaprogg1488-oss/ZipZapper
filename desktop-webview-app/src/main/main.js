const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const crypto = require("node:crypto");
const { app, BrowserWindow, Menu, ipcMain, dialog, session, shell } = require("electron");
const { scan } = require("./discovery");
const { readStore, writeStore } = require("../shared/cert-store");

const HUB_PORTS = [47821, 5000];
const HUB_DEFAULT_PORT = 47821;
const LOADING_HTML_PATH = path.join(__dirname, "../ui/loading.html");
const LOADING_HTML_URL = pathToFileURL(LOADING_HTML_PATH).href;

let mainWindow = null;
let currentTrustedHost = null;
let currentTrustedPort = null;
let pendingNotice = null;
let scanInFlight = false;

if (process.platform === "win32") {
  app.setAppUserModelId("com.zipzapper.desktop");
}

const singleLock = app.requestSingleInstanceLock();
if (!singleLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  });
}

function getAppIconPath() {
  const candidates = process.platform === "win32"
    ? [path.join(__dirname, "../../assets/icon.ico"), path.join(__dirname, "../../assets/icon.png")]
    : [path.join(__dirname, "../../assets/icon.png")];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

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
  store.lastServer = url || null;
  writeStore(store);
}

function setFingerprint(host, fp, spki) {
  const store = readStore();
  store.fingerprints[host] = fp;
  if (spki) {
    if (!store.spki || typeof store.spki !== "object") store.spki = {};
    store.spki[host] = spki;
  }
  writeStore(store);
}

function getFingerprint(host) {
  const store = readStore();
  return store.fingerprints[host] || null;
}

function getSpki(host) {
  const store = readStore();
  return (store.spki && store.spki[host]) || null;
}

function spkiSha256(cert) {
  try {
    if (cert && cert.data) {
      const x509 = new crypto.X509Certificate(cert.data);
      if (x509.publicKey) {
        const spkiDer = x509.publicKey.export({ type: "spki", format: "der" });
        return crypto.createHash("sha256").update(spkiDer).digest("hex");
      }
    }
  } catch {}
  return null;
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
    return event.sender.getURL().split("#")[0].split("?")[0] === LOADING_HTML_URL;
  } catch {
    return false;
  }
}

function isAllowedPrivateHost(host) {
  const h = String(host || "").toLowerCase();
  if (h === "localhost" || h === "127.0.0.1" || h === "::1") return true;
  if (/^[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*\.local$/.test(h)) return true;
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
  const port = u.port ? Number.parseInt(u.port, 10) : HUB_DEFAULT_PORT;
  if (!isAllowedHubPort(port)) return null;
  if (!isAllowedPrivateHost(u.hostname)) return null;
  return `https://${u.hostname}:${port}/`;
}

function isAllowedNavigation(url) {
  try {
    if (!currentTrustedHost) return false;
    const u = new URL(url);
    const port = u.port ? Number.parseInt(u.port, 10) : 443;
    if (u.protocol !== "https:" || u.hostname !== currentTrustedHost) return false;
    return currentTrustedPort ? port === currentTrustedPort : isAllowedHubPort(port);
  } catch {
    return false;
  }
}

function isExternalSafeUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

function loadDiscoveryPage(notice = null) {
  currentTrustedHost = null;
  currentTrustedPort = null;
  pendingNotice = notice;
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.loadFile(LOADING_HTML_PATH);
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

function attachWindowNavigationGuards(win) {
  const wc = win.webContents;

  wc.setWindowOpenHandler(({ url }) => {
    if (isAllowedNavigation(url)) {
      wc.loadURL(url);
      return { action: "deny" };
    }
    if (isExternalSafeUrl(url)) {
      shell.openExternal(url);
    }
    return { action: "deny" };
  });

  wc.on("will-navigate", (event, url) => {
    const base = String(url || "").split("#")[0].split("?")[0];
    if (base === LOADING_HTML_URL) return;
    if (!isAllowedNavigation(url)) event.preventDefault();
  });

  wc.on("did-fail-load", (_event, errorCode, errorDescription, validatedURL, isMainFrame) => {
    if (!isMainFrame || errorCode === -3) return;
    if (validatedURL && !validatedURL.startsWith("file://")) {
      loadDiscoveryPage({
        errorUrl: validatedURL,
        errorCode,
        errorDesc: errorDescription || "Connection failed"
      });
    }
  });

  wc.on("did-navigate", (_event, navUrl) => {
    const base = String(navUrl || "").split("#")[0].split("?")[0];
    if (base === LOADING_HTML_URL) {
      currentTrustedHost = null;
      currentTrustedPort = null;
    }
  });

  function stepHistory(dir) {
    const nh = wc.navigationHistory;
    if (dir < 0) {
      const can = nh && typeof nh.canGoBack === "function"
        ? nh.canGoBack()
        : (typeof wc.canGoBack === "function" && wc.canGoBack());
      if (!can) return false;
      if (nh && typeof nh.goBack === "function") nh.goBack();
      else wc.goBack();
      return true;
    }
    const canFwd = nh && typeof nh.canGoForward === "function"
      ? nh.canGoForward()
      : (typeof wc.canGoForward === "function" && wc.canGoForward());
    if (!canFwd) return false;
    if (nh && typeof nh.goForward === "function") nh.goForward();
    else wc.goForward();
    return true;
  }

  wc.on("before-input-event", (event, input) => {
    if (input.type !== "keyDown") return;
    const mod = process.platform === "darwin" ? input.meta : input.control;
    const key = String(input.key || "").toLowerCase();
    const code = String(input.code || "");
    if ((mod && input.shift && (code === "KeyO" || key === "o" || key === "щ")) || (input.alt && (code === "Home" || key === "home"))) {
      event.preventDefault();
      loadDiscoveryPage();
      return;
    }
    if (code === "F5" || key === "f5" || (mod && !input.alt && (code === "KeyR" || key === "r" || key === "к"))) {
      event.preventDefault();
      if (input.shift || (mod && (code === "F5" || key === "f5"))) wc.reloadIgnoringCache();
      else wc.reload();
      return;
    }
    if (input.alt && !input.shift && (code === "ArrowLeft" || key === "arrowleft")) {
      if (stepHistory(-1)) event.preventDefault();
      return;
    }
    if (input.alt && !input.shift && (code === "ArrowRight" || key === "arrowright")) {
      if (stepHistory(1)) event.preventDefault();
      return;
    }
    if (code === "F11" || key === "f11") {
      event.preventDefault();
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.setFullScreen(!mainWindow.isFullScreen());
      }
      return;
    }
    if (mod && !input.alt && !input.shift) {
      if (code === "Equal" || code === "NumpadAdd" || key === "+" || key === "=") {
        event.preventDefault();
        wc.setZoomLevel(Math.min(3, wc.getZoomLevel() + 0.5));
      } else if (code === "Minus" || code === "NumpadSubtract" || key === "-") {
        event.preventDefault();
        wc.setZoomLevel(Math.max(-3, wc.getZoomLevel() - 0.5));
      } else if (code === "Digit0" || code === "Numpad0" || key === "0") {
        event.preventDefault();
        wc.setZoomLevel(0);
      }
    }
  });
}

function createWindow() {
  const iconPath = getAppIconPath();
  mainWindow = new BrowserWindow({
    width: 1220,
    height: 840,
    minWidth: 380,
    minHeight: 620,
    title: "ZipZapper",
    backgroundColor: "#05070a",
    icon: iconPath,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true
    }
  });

  if (process.platform === "darwin") {
    setupMacMenu();
  } else {
    mainWindow.removeMenu();
    mainWindow.setMenuBarVisibility(false);
  }

  attachWindowNavigationGuards(mainWindow);
  loadDiscoveryPage();

  mainWindow.on("app-command", (_e, cmd) => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    const wc = mainWindow.webContents;
    if (cmd === "browser-backward") {
      if (wc.canGoBack()) wc.goBack();
    } else if (cmd === "browser-forward") {
      if (wc.canGoForward()) wc.goForward();
    } else if (cmd === "browser-refresh") {
      wc.reload();
    } else if (cmd === "browser-home") {
      loadDiscoveryPage();
    }
  });

  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

app.on("certificate-error", async (event, webContents, url, _error, certificate, callback) => {
  event.preventDefault();
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    callback(false);
    return;
  }
  const host = parsed.hostname;
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : 443;
  if (!host || webContents !== mainWindow?.webContents || host !== currentTrustedHost || (currentTrustedPort && port !== currentTrustedPort)) {
    callback(false);
    return;
  }

  const newFp = fpSha256(certificate);
  const newSpki = spkiSha256(certificate);
  const oldFp = getFingerprint(host);
  const oldSpki = getSpki(host);

  if (!oldFp) {
    if (isAllowedPrivateHost(host)) {
      setFingerprint(host, newFp, newSpki);
      callback(true);
      return;
    }
    const grouped = (newFp.match(/.{1,4}/g) || []).join(" ").slice(0, 119);
    const res = await dialog.showMessageBox(mainWindow, {
      type: "warning",
      buttons: ["Trust", "Cancel"],
      defaultId: 0,
      cancelId: 1,
      noLink: true,
      title: "Trust ZipZapper server?",
      message: `First TLS fingerprint for ${host}.`,
      detail: `SHA-256: ${grouped}\n\nOnly trust this if it matches your ZipZapper server.`
    });
    if (res.response === 0) {
      setFingerprint(host, newFp, newSpki);
      callback(true);
    } else {
      callback(false);
    }
    return;
  }
  if (oldFp === newFp) {
    if (!oldSpki && newSpki) {
      setFingerprint(host, newFp, newSpki);
    }
    callback(true);
    return;
  }
  if (oldSpki && newSpki && oldSpki === newSpki && isAllowedPrivateHost(host)) {
    setFingerprint(host, newFp, newSpki);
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
    setFingerprint(host, newFp, newSpki);
    callback(true);
  } else {
    callback(false);
  }
});

ipcMain.handle("zz:page-ready", async (event) => {
  if (!isLocalUiSender(event)) return;
  if (pendingNotice) {
    const notice = pendingNotice;
    pendingNotice = null;
    sendEvent("connect-failed", notice);
  }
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

ipcMain.handle("zz:forget-last", async (event) => {
  if (!isLocalUiSender(event)) return;
  setStoredLastServer(null);
  sendEvent("set-state", { state: "home" });
});

ipcMain.on("zz:return-discovery", (event) => {
  if (!isAllowedNavigation(event.sender.getURL())) return;
  loadDiscoveryPage();
});

async function doScan() {
  if (scanInFlight) return;
  scanInFlight = true;
  try {
    sendEvent("set-state", { state: "scanning" });
    const found = await scan((pct) => sendEvent("scan-progress", { pct }));
    if (!found.length) {
      sendEvent("set-state", { state: "notfound" });
      return;
    }
    sendEvent("show-servers", { servers: found });
  } finally {
    scanInFlight = false;
  }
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
  if (!safeUrl) {
    sendEvent("connect-failed", { errorUrl: String(url || ""), errorDesc: "Invalid private LAN/VPN address or port" });
    return;
  }
  const u = new URL(safeUrl);
  currentTrustedHost = u.hostname;
  currentTrustedPort = u.port ? Number.parseInt(u.port, 10) : HUB_DEFAULT_PORT;
  pendingNotice = null;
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
  const raw = String(ip || "").trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
  if (!raw) return;
  const portMatch = raw.match(/:(\d+)$/);
  const port = portMatch ? Number.parseInt(portMatch[1], 10) : HUB_DEFAULT_PORT;
  const cleanHost = raw.replace(/:\d+$/, "");
  if (!cleanHost) return;
  navigateTo(`https://${cleanHost}:${isAllowedHubPort(port) ? port : HUB_DEFAULT_PORT}/`);
});

app.whenReady().then(() => {
  if (!singleLock) return;
  createWindow();
  const s = session.defaultSession;
  const allowedPerms = new Set(["media", "clipboard-read", "clipboard-sanitized-write", "notifications", "fullscreen"]);
  s.setPermissionRequestHandler((webContents, permission, callback) => {
    const allowed = webContents === mainWindow?.webContents && allowedPerms.has(permission);
    callback(Boolean(allowed));
  });
  s.setPermissionCheckHandler((webContents, permission) => {
    if (webContents && mainWindow && webContents !== mainWindow.webContents) return false;
    return allowedPerms.has(permission);
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});

app.on("activate", () => {
  if (!BrowserWindow.getAllWindows().length && singleLock) createWindow();
});
