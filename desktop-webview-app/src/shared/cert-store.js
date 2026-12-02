const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");

function getStorePath() {
  let baseDir;
  if (process.platform === "win32") {
    baseDir = process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming");
  } else if (process.platform === "darwin") {
    baseDir = path.join(os.homedir(), "Library", "Application Support");
  } else {
    baseDir = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
  }
  return path.join(baseDir, "ZipZapperDesktop", "cert-store.json");
}

function ensureDir(filePath) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
}

function readStore() {
  const p = getStorePath();
  try {
    if (!fs.existsSync(p)) return { fingerprints: {}, spki: {}, lastServer: null };
    const raw = fs.readFileSync(p, "utf8");
    const parsed = JSON.parse(raw);
    return {
      fingerprints: parsed && typeof parsed.fingerprints === "object" && parsed.fingerprints ? parsed.fingerprints : {},
      spki: parsed && typeof parsed.spki === "object" && parsed.spki ? parsed.spki : {},
      lastServer: typeof parsed?.lastServer === "string" ? parsed.lastServer : null
    };
  } catch {
    return { fingerprints: {}, spki: {}, lastServer: null };
  }
}

function writeStore(data) {
  const p = getStorePath();
  ensureDir(p);
  const payload = JSON.stringify(data, null, 2);
  const tmp = p + ".tmp";
  try {
    fs.writeFileSync(tmp, payload, "utf8");
    fs.renameSync(tmp, p);
  } catch {
    fs.writeFileSync(p, payload, "utf8");
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {}
  }
}

module.exports = {
  readStore,
  writeStore
};
