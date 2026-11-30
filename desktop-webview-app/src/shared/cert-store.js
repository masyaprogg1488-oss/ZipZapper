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
    if (!fs.existsSync(p)) return { fingerprints: {}, lastServer: null };
    const raw = fs.readFileSync(p, "utf8");
    const parsed = JSON.parse(raw);
    return {
      fingerprints: parsed.fingerprints || {},
      lastServer: parsed.lastServer || null
    };
  } catch {
    return { fingerprints: {}, lastServer: null };
  }
}

function writeStore(data) {
  const p = getStorePath();
  ensureDir(p);
  fs.writeFileSync(p, JSON.stringify(data, null, 2), "utf8");
}

module.exports = {
  readStore,
  writeStore
};
