const BRIDGE_BASE = "http://127.0.0.1:47891";

const IGNORED_ERRORS = new Set([
  "net::ERR_ABORTED",
  "net::ERR_BLOCKED_BY_CLIENT",
  "net::ERR_CACHE_MISS",
  "net::ERR_BLOCKED_BY_RESPONSE",
  "net::ERR_BLOCKED_BY_ORB",
  "net::ERR_FILE_NOT_FOUND"
]);

const RELEVANT_TOKENS = [
  "TIMED_OUT",
  "CONNECTION_REFUSED",
  "CONNECTION_RESET",
  "CONNECTION_CLOSED",
  "EMPTY_RESPONSE",
  "NAME_NOT_RESOLVED",
  "ADDRESS_UNREACHABLE",
  "NETWORK_ACCESS_DENIED",
  "BLOCKED_BY_ADMINISTRATOR",
  "SSL_",
  "CERT_",
  "TUNNEL_",
  "PROXY_"
];

let sentCount = 0;
let dnsCount = 0;
const recentBlocked = [];
const dnsDedup = new Map();
const pendingDnsBatch = new Map();
let flushTimer = null;

function detectBrowserName() {
  const ua = (typeof navigator !== "undefined" && navigator.userAgent) ? navigator.userAgent : "";
  return ua.includes("Edg/") ? "msedge.exe" : "chrome.exe";
}

function shouldSkipUrl(rawUrl) {
  if (!rawUrl) return true;
  const lower = rawUrl.toLowerCase();
  if (
    lower.startsWith("http://127.0.0.1") ||
    lower.startsWith("https://127.0.0.1") ||
    lower.startsWith("http://localhost") ||
    lower.startsWith("https://localhost") ||
    lower.startsWith("chrome-extension:") ||
    lower.startsWith("extension:") ||
    lower.startsWith("edge:") ||
    lower.startsWith("chrome:") ||
    lower.startsWith("about:") ||
    lower.startsWith("data:") ||
    lower.startsWith("blob:")
  ) {
    return true;
  }
  return false;
}

function parseUrlParts(rawUrl) {
  try {
    const u = new URL(rawUrl);
    let port = 0;
    if (u.port) {
      port = parseInt(u.port, 10) || 0;
    } else if (u.protocol === "https:" || u.protocol === "wss:") {
      port = 443;
    } else if (u.protocol === "http:" || u.protocol === "ws:") {
      port = 80;
    }
    return { host: u.hostname || "", port };
  } catch (_) {
    return { host: "", port: 0 };
  }
}

function isRelevantError(errStr) {
  if (!errStr || IGNORED_ERRORS.has(errStr)) return false;
  for (const tok of RELEVANT_TOKENS) {
    if (errStr.includes(tok)) return true;
  }
  return false;
}

function isLoopbackIp(ip) {
  if (!ip) return true;
  return ip === "127.0.0.1" || ip === "::1" || ip.startsWith("127.");
}

function postJson(path, bodyObj) {
  return fetch(BRIDGE_BASE + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(bodyObj)
  }).catch(() => {});
}

chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    if (shouldSkipUrl(details.url)) return;
    if (!isRelevantError(details.error)) return;

    const { host, port } = parseUrlParts(details.url);
    if (!host) return;

    const ip = details.ip && !isLoopbackIp(details.ip) ? details.ip : "";
    const payload = {
      url: details.url,
      host,
      port,
      ip,
      error: details.error || "",
      initiator: details.initiator || "",
      type: details.type || "",
      browser: detectBrowserName()
    };

    sentCount++;
    recentBlocked.unshift({
      time: new Date().toLocaleTimeString(),
      host,
      url: details.url,
      error: details.error,
      ip
    });
    if (recentBlocked.length > 20) {
      recentBlocked.length = 20;
    }

    postJson("/api/browser-event", payload);
  },
  { urls: ["<all_urls>"] }
);

function queueDnsMapping(details) {
  if (!details.ip || isLoopbackIp(details.ip) || shouldSkipUrl(details.url)) return;
  const { host } = parseUrlParts(details.url);
  if (!host) return;

  const key = details.ip + "|" + host;
  const now = Date.now();
  const prev = dnsDedup.get(key);
  if (prev && now - prev < 5 * 60 * 1000) {
    return;
  }
  if (dnsDedup.size >= 2000) {
    for (const [k, ts] of dnsDedup.entries()) {
      if (now - ts >= 5 * 60 * 1000) {
        dnsDedup.delete(k);
      }
    }
    if (dnsDedup.size >= 2000) {
      dnsDedup.clear();
    }
  }
  dnsDedup.set(key, now);
  pendingDnsBatch.set(key, { ip: details.ip, host });

  if (!flushTimer) {
    flushTimer = setTimeout(flushDnsBatch, 1000);
  }
}

function flushDnsBatch() {
  flushTimer = null;
  if (pendingDnsBatch.size === 0) return;
  const mappings = Array.from(pendingDnsBatch.values());
  pendingDnsBatch.clear();
  dnsCount += mappings.length;
  postJson("/api/browser-dns", { mappings });
}

chrome.webRequest.onResponseStarted.addListener(queueDnsMapping, { urls: ["<all_urls>"] });
chrome.webRequest.onBeforeRedirect.addListener(queueDnsMapping, { urls: ["<all_urls>"] });

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === "getStatus") {
    fetch(BRIDGE_BASE + "/api/health")
      .then((res) => res.ok)
      .catch(() => false)
      .then((connected) => {
        sendResponse({
          connected: Boolean(connected),
          sentCount,
          dnsCount,
          recent: recentBlocked.slice(0, 5)
        });
      });
    return true;
  }
});
