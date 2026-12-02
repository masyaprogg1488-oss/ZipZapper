const os = require("node:os");
const net = require("node:net");
const https = require("node:https");
const { URL } = require("node:url");

const SCAN_PORTS = [47821, 5000];
const SCAN_TIMEOUT_MS = 300;
const PING_TIMEOUT_MS = 2000;
const IDENTITY_TIMEOUT_MS = 3000;
const HUB_ENGINE = "zipzapper-vault";

function subnetPriority(subnet, ifName) {
  const name = String(ifName || "").toLowerCase();
  if (/(virtualbox|vbox|vmware|vmnet|wsl|hyper-v|vethernet|docker|loopback)/i.test(name)) return 9;
  if (subnet.startsWith("192.168.56.")) return 8;
  if (subnet.startsWith("192.168.")) return 0;
  if (subnet.startsWith("100.")) return 1;
  if (subnet.startsWith("26.")) return 2;
  if (subnet.startsWith("10.")) return 3;
  return 4;
}

function detectSubnets() {
  const best = new Map();
  const interfaces = os.networkInterfaces();
  for (const [ifName, entries] of Object.entries(interfaces)) {
    for (const info of entries || []) {
      if (info.family !== "IPv4" && info.family !== 4) continue;
      if (info.internal) continue;
      const addr = String(info.address || "");
      if (addr.startsWith("169.254.")) continue;
      const parts = addr.split(".");
      if (parts.length !== 4) continue;
      const netPrefix = `${parts[0]}.${parts[1]}.${parts[2]}`;
      const prio = subnetPriority(netPrefix, ifName);
      if (!best.has(netPrefix) || prio < best.get(netPrefix)) {
        best.set(netPrefix, prio);
      }
    }
  }
  return [...best.entries()]
    .sort((a, b) => a[1] - b[1])
    .map(([subnet]) => subnet);
}

function isPrivateIp(host) {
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

function getLocalIpv4Set() {
  const local = new Set(["127.0.0.1", "localhost", "::1"]);
  const interfaces = os.networkInterfaces();
  for (const entries of Object.values(interfaces)) {
    for (const info of entries || []) {
      if ((info.family === "IPv4" || info.family === 4) && info.address) {
        local.add(String(info.address));
      }
    }
  }
  return local;
}

function rankHubHost(host, localIps) {
  const h = String(host || "").toLowerCase();
  if (h === "127.0.0.1" || h === "localhost" || h === "::1") return 0;
  if (localIps && localIps.has(h)) return 1;
  if (h.startsWith("192.168.")) return 2;
  if (h.startsWith("10.") || /^172\.(1[6-9]|2\d|3[01])\./.test(h)) return 3;
  if (h.startsWith("100.") || h.startsWith("26.")) return 4;
  return 5;
}

function deduplicateHubs(hubs) {
  const localIps = getLocalIpv4Set();
  const grouped = new Map();
  const hasLocalLoopbackByPort = new Set();
  for (const h of hubs) {
    try {
      const u = new URL(h.url);
      if (u.hostname === "127.0.0.1" || u.hostname === "localhost") {
        hasLocalLoopbackByPort.add(u.port || "47821");
      }
    } catch {}
  }
  for (const hub of hubs) {
    let host = "";
    let port = "47821";
    try {
      const u = new URL(hub.url);
      host = u.hostname;
      port = u.port || "47821";
    } catch {}
    const fp = String(hub.fingerprint || "").replace(/:/g, "").toLowerCase();
    let key;
    if (fp) {
      key = `${fp}:${port}`;
    } else if (localIps.has(host) && hasLocalLoopbackByPort.has(port)) {
      key = `local:${port}`;
    } else {
      key = hub.url;
    }
    const prev = grouped.get(key);
    if (!prev) {
      grouped.set(key, hub);
      continue;
    }
    let prevHost = "";
    try { prevHost = new URL(prev.url).hostname; } catch {}
    if (rankHubHost(host, localIps) < rankHubHost(prevHost, localIps)) {
      grouped.set(key, hub);
    }
  }
  return [...grouped.values()];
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
        let peerFp = "";
        try {
          const peer = res.socket?.getPeerCertificate?.(false);
          if (peer && peer.fingerprint256) {
            peerFp = String(peer.fingerprint256).replace(/:/g, "").toLowerCase();
          }
        } catch {}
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
              users_total: j.users_total ?? 0,
              fingerprint: String(j.fingerprint || peerFp || "").replace(/:/g, "").toLowerCase()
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
  const subnets = detectSubnets();
  const candidates = ["127.0.0.1"];
  for (const subnet of subnets.slice(0, 6)) {
    for (let i = 1; i <= 254; i += 1) {
      candidates.push(`${subnet}.${i}`);
    }
  }

  let completed = 0;
  const total = candidates.length;
  const found = [];
  const concurrency = 48;
  let idx = 0;

  async function worker() {
    while (idx < candidates.length) {
      const ip = candidates[idx];
      idx += 1;
      const openPort = await firstOpenPort(ip, SCAN_TIMEOUT_MS);
      if (openPort) found.push(`https://${ip}:${openPort}`);
      completed += 1;
      if (onProgress) onProgress(Math.floor((completed * 100) / total));
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, total) }, () => worker()));
  const urls = [...new Set(found)].sort();
  const hubs = (await Promise.all(urls.map((url) => probeHub(url)))).filter(Boolean);
  return deduplicateHubs(hubs);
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
