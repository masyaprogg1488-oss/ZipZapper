const os = require("node:os");
const net = require("node:net");
const https = require("node:https");
const { URL } = require("node:url");

const SCAN_PORTS = [47821, 5000];
const SCAN_TIMEOUT_MS = 300;
const PING_TIMEOUT_MS = 2000;
const IDENTITY_TIMEOUT_MS = 3000;
const HUB_ENGINE = "zipzapper-vault";

function detectSubnet() {
  const interfaces = os.networkInterfaces();
  for (const entries of Object.values(interfaces)) {
    for (const info of entries || []) {
      if (info.family !== "IPv4") continue;
      if (info.internal) continue;
      const parts = (info.address || "").split(".");
      if (parts.length !== 4) continue;
      return `${parts[0]}.${parts[1]}.${parts[2]}`;
    }
  }
  return null;
}

function isPrivateIp(host) {
  const parts = String(host).split(".").map((x) => Number.parseInt(x, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

function isPortOpen(ip, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;

    const finish = (ok) => {
      if (done) return;
      done = true;
      try {
        socket.destroy();
      } catch {}
      resolve(ok);
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false));
    socket.once("error", () => finish(false));

    try {
      socket.connect(port, ip);
    } catch {
      finish(false);
    }
  });
}

async function firstOpenPort(ip, timeoutMs) {
  for (const port of SCAN_PORTS) {
    if (await isPortOpen(ip, port, timeoutMs)) return port;
  }
  return null;
}

function probeHub(serverUrl) {
  return new Promise((resolve) => {
    let u;
    try {
      u = new URL(serverUrl);
    } catch {
      resolve(null);
      return;
    }
    if (!isPrivateIp(u.hostname)) {
      resolve(null);
      return;
    }

    const req = https.get(
      `${serverUrl.replace(/\/$/, "")}/api/hub/identity`,
      { rejectUnauthorized: false, timeout: IDENTITY_TIMEOUT_MS },
      (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          resolve(null);
          return;
        }
        let body = "";
        res.on("data", (chunk) => {
          body += chunk;
        });
        res.on("end", () => {
          try {
            const j = JSON.parse(body);
            if (j.engine !== HUB_ENGINE) {
              resolve(null);
              return;
            }
            resolve({
              url: serverUrl,
              engine: j.engine,
              os: j.os || "?",
              users_online: j.users_online ?? 0,
              users_total: j.users_total ?? 0
            });
          } catch {
            resolve(null);
          }
        });
      }
    );
    req.on("error", () => resolve(null));
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
  });
}

async function scan(onProgress) {
  const subnet = detectSubnet();
  if (!subnet) return [];

  let completed = 0;
  const found = [];

  const tasks = [];
  for (let i = 1; i <= 254; i += 1) {
    const ip = `${subnet}.${i}`;
    tasks.push(
      (async () => {
        const openPort = await firstOpenPort(ip, SCAN_TIMEOUT_MS);
        if (openPort) found.push(`https://${ip}:${openPort}`);
        completed += 1;
        if (onProgress) onProgress(Math.floor((completed * 100) / 254));
      })()
    );
  }

  await Promise.all(tasks);
  const urls = [...new Set(found)].sort();
  const hubs = (await Promise.all(urls.map((url) => probeHub(url)))).filter(Boolean);
  return hubs;
}

async function ping(url) {
  try {
    const host = new URL(url).hostname;
    const openPort = await firstOpenPort(host, PING_TIMEOUT_MS);
    return openPort != null;
  } catch {
    return false;
  }
}

module.exports = {
  scan,
  ping,
  probeHub
};
