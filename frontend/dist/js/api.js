// NACHTKLAUE frontend — API + WebSocket helpers
// All calls target the same origin (the FastAPI backend at /api/...).

const API = (path) => "/api" + path;

// Default request timeout so a wedged/slow backend can never leave the
// UI on an indeterminate "loading…" state. Long-running operations
// (scans, analysis, chat) may pass a larger `opts.timeoutMs`.
const DEFAULT_TIMEOUT_MS = 30000;

async function request(path, opts = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  let res;
  try {
    res = await fetch(API(path), {
      headers: opts.body ? { "Content-Type": "application/json" } : undefined,
      signal: ctrl.signal,
      ...opts,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
  } catch (e) {
    if (e.name === "AbortError") throw new Error(`request timed out after ${opts.timeoutMs ?? DEFAULT_TIMEOUT_MS} ms`);
    throw new Error(`network error: ${e.message || e}`);
  } finally {
    clearTimeout(t);
  }
  if (!res.ok) {
    let detail = res.status + " " + res.statusText;
    try {
      const j = await res.json();
      if (j && j.detail) detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
    } catch { /* not json */ }
    throw new Error(detail);
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

// Exported so app.js / modules.js can import them as ES module bindings.
// NOTE: these were plain consts before 2026-12-17, which broke the module
// link ("does not provide an export named 'get'") and left the dashboard
// stuck on the static "Initialising command centre…" screen.
export const get = (path) => request(path);
export const post = (path, body) => request(path, { method: "POST", body: body || {} });
export const put = (path, body) => request(path, { method: "PUT", body: body || {} });

// ---- Malware-lab REAL-WORLD mode (own-risk, server-side consent gate) ----
// The gate is enforced on the backend: the UI only displays the disclaimer,
// performs the attestation, honours the 10 s server countdown, and passes the
// one-shot token back. A forged UI can never skip the countdown — that is a
// backend concern. These helpers exist so modules.js does not build URLs by hand.
export const getRealWorldDisclaimer = () => get("/malware-lab/real-world/disclaimer");
export const getRealWorldCapabilities = () => get("/malware-lab/real-world/capabilities");
export const armRealWorld = (phrase, disclaimer_version) =>
  post("/malware-lab/real-world/arm", { phrase, disclaimer_version });
export const runRealWorld = (kind, token, extra = {}) =>
  post("/malware-lab/real-world/run", Object.assign({ kind, token }, extra));

// ---- Malicious code — genuinely offensive behaviours (own risk) -----------
// Real, functional malware/exploit implementations. Default scope is local /
// in-process / loopback only. Public (internet-facing) capabilities are
// DOUBLE-gated: this consent flow AND the platform PUBLIC HACKING MODE.
// The consent gate is enforced on the BACKEND (one-shot token + cooldown);
// the UI only shows the disclaimer, performs the attestation, honours the
// countdown, and passes the token back. A forged UI can never skip the wait.
export const getMaliciousDisclaimer = () => get("/malicious-code/disclaimer");
export const getMaliciousCapabilities = () => get("/malicious-code/capabilities");
export const armMalicious = (phrase, disclaimer_version) =>
  post("/malicious-code/arm", { phrase, disclaimer_version });
export const runMalicious = (capability, token, extra = {}) =>
  post("/malicious-code/run", Object.assign({ capability, token }, extra));
export const getMaliciousRuns = (limit = 25) => get("/malicious-code/runs?limit=" + limit);

// ---- Database Scanner (offensive, own risk) -------------------------------
// Same server-side consent contract as the malicious-code module: the UI only
// displays the disclaimer, performs the attestation, honours the mandatory
// cooldown, and passes the one-shot token back. The single PUBLIC capability
// (ds_public_db_exposure) additionally requires the platform PUBLIC HACKING
// MODE — while it is OFF the scope gate rejects public targets with 403 before
// any byte is sent. A forged UI can never skip any of these gates.
export const getDsDisclaimer = () => get("/database-scanner/disclaimer");
export const getDsCapabilities = () => get("/database-scanner/capabilities");
export const armDs = (phrase, disclaimer_version) =>
  post("/database-scanner/arm", { phrase, disclaimer_version });
export const runDs = (capability, token, extra = {}) =>
  post("/database-scanner/run", Object.assign({ capability, token }, extra));
export const getDsRuns = (limit = 25) => get("/database-scanner/runs?limit=" + limit);

// ---- Public Hacking Mode (risky option, server-side consent gate) ---------
// Lifting the scope gate lets every tool target public IPs / hostnames on the
// open internet (own risk). Enabling is gated on the BACKEND: attest the
// phrase, wait the mandatory 1 minute (server-enforced), then activate with
// the one-shot token. A forged UI can never skip the wait. These helpers keep
// modules.js from building URLs by hand; the 60 s wait is a backend contract.
export const getPublicModeStatus = () => get("/system/public-mode/status");
export const getPublicModeDisclaimer = () => get("/system/public-mode/disclaimer");
export const armPublicMode = (phrase, disclaimer_version) =>
  post("/system/public-mode/arm", { phrase, disclaimer_version });
export const activatePublicMode = (token) => post("/system/public-mode/activate", { token });
export const deactivatePublicMode = () => post("/system/public-mode/deactivate", {});

// ---- WebSocket: live hardware + task updates ---------------------------
let ws = null;
const wsSubs = new Map();

export function connectWebSocket() {
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/ws`);
  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    const subs = wsSubs.get(msg.type) || [];
    subs.forEach((fn) => { try { fn(msg); } catch (e) { console.error("ws sub error", e); } });
    if (msg.type === "hardware") setConn("up", "live");
  };
  ws.onopen = () => setConn("up", "live");
  ws.onclose = () => { setConn("down", "reconnecting…"); ws = null; setTimeout(connectWebSocket, 3000); };
  ws.onerror = () => { try { ws.close(); } catch { /* noop */ } };
}

export function onWs(type, fn) {
  if (!wsSubs.has(type)) wsSubs.set(type, []);
  wsSubs.get(type).push(fn);
}

export function setConn(state, label) {
  const el = document.getElementById("conn");
  if (el) {
    el.className = "conn " + (state === "up" ? "up" : "down");
    el.innerHTML = `<span class="dot"></span> ${label || "connecting…"}`;
  }
}

// ---- small UI utilities ------------------------------------------------
export function h(tag, attrs = {}, children = []) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "html") el.innerHTML = v;
    else if (k === "style") el.style.cssText = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v !== null && v !== undefined && v !== false) el.setAttribute(k, v);
  }
  for (const c of [].concat(children)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function toast(msg, kind = "") {
  const t = h("div", { class: "toast " + kind }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), 4200);
}

export function severityBadge(sev) {
  const s = (sev || "unknown").toLowerCase();
  const cls = { critical: "sev-critical", high: "sev-high", medium: "sev-medium",
                low: "sev-low", info: "sev-info" }[s] || "sev-unknown";
  return h("span", { class: "sev " + cls }, (sev || "UNKNOWN").toUpperCase());
}

export function statusBadge(status) {
  const cls = { ok: "ok", up: "ok", done: "ok", running: "info", queued: "info",
                defined: "info", open: "warn", "in-progress": "info", fixed: "ok",
                accepted: "info", failed: "err", paused: "warn", cancelled: "warn" }[status] || "";
  return h("span", { class: "badge " + cls }, status || "—");
}

export function fmtBytes(n) {
  if (n == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(n >= 100 ? 0 : 1) + " " + u[i];
}

export function fmtPct(n) { return n == null ? "—" : (Math.round(n) + "%"); }
export function esc(s) { return String(s ?? ""); }

// ---------------------------------------------------------------------------
// View registry (shared, no circular deps) — populated by modules.js, used by app.js
// ---------------------------------------------------------------------------
export const VIEWS = new Map();
export function registerView(id, fn) { VIEWS.set(id, fn); }
