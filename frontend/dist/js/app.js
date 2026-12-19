// NACHTKLAUE — main application shell, routing, top-level views
import {
  get, post, connectWebSocket, onWs, setConn, h, toast,
  statusBadge, fmtBytes, fmtPct, VIEWS, registerView,
} from "./api.js";
import "./modules.js"; // registers all security-module + AI + task views

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------
const NAV = [
  { group: "Operations", items: [
    { id: "overview", ico: "⌂", label: "Overview" },
    { id: "ai", ico: "◈", label: "AI Command Center" },
    { id: "tasks", ico: "⚙", label: "Autonomous Tasks" },
  ]},
  { group: "Security", items: [
    { id: "network", ico: "⌁", label: "Network Recon" },
    { id: "vuln", ico: "◊", label: "Vulnerability Mgmt" },
    { id: "websec", ico: "⌘", label: "Web Security" },
    { id: "googledorks", ico: "🔎", label: "Google Dorks Abuse" },
    { id: "webcamfinder", ico: "📷", label: "Webcam Finder" },
    { id: "windows", ico: "⊞", label: "Windows Security" },
    { id: "ad", ico: "⚑", label: "Active Directory" },
    { id: "linux", ico: "⚠", label: "Linux Security" },
    { id: "malware", ico: "☣", label: "Malware Research" },
    { id: "exploit", ico: "⚔", label: "Exploit Research" },
    { id: "password", ico: "⌗", label: "Password Auditing" },
    { id: "combochecker", ico: "🔑", label: "Combo List Checker" },
    { id: "forensics", ico: "⏱", label: "Digital Forensics" },
    { id: "packets", ico: "❑", label: "Packet Analyzer" },
    { id: "adversary", ico: "🐾", label: "Adversary Emulation" },
    { id: "malwarelab", ico: "🕸", label: "Malware Lab (confined)" },
    { id: "malwarelabrw", ico: "☢", label: "Malware Lab · REAL-WORLD" },
    { id: "maliciouscode", ico: "☠", label: "Malicious Code · OFFENSIVE" },
    { id: "databasescanner", ico: "💾", label: "Database Scanner · OFFENSIVE" },
    { id: "traceless", ico: "👤", label: "Traceless Operations" },
  ]},
  { group: "Lab & Ops", items: [
    { id: "vms", ico: "▣", label: "Virtual Machines" },
    { id: "tools", ico: "⚒", label: "Tool Manager" },
    { id: "reports", ico: "▤", label: "Reports" },
    { id: "system", ico: "▦", label: "System Monitor" },
    { id: "settings", ico: "✱", label: "Settings" },
  ]},
];

const TITLES = {
  overview: "Overview", ai: "AI Command Center", tasks: "Autonomous Tasks",
  network: "Network Reconnaissance", vuln: "Vulnerability Management",
  websec: "Web Security", windows: "Windows Security", ad: "Active Directory",
  linux: "Linux Security", malware: "Malware Research", exploit: "Exploit Research",
  password: "Password Auditing", forensics: "Digital Forensics",
  adversary: "Adversary Emulation", malwarelab: "Malware Lab (Confined)",
  malwarelabrw: "Malware Lab — REAL-WORLD (own risk)",
  maliciouscode: "Malicious Code — Offensive (own risk)",
  databasescanner: "Database Scanner — Offensive (own risk)",
  traceless: "Traceless Operations",
  googledorks: "Google Dorks Abuse — passive OSINT (own risk)",
  combochecker: "Combo List Checker — lab-only credential analysis",
  webcamfinder: "Webcam Finder — public-webcam OSINT (own risk)",
  vms: "Virtual Machines",
  tools: "Tool Manager", reports: "Reports", system: "System Monitor", settings: "Settings",
};

// View registry lives in api.js (imported above); modules.js populates it.
let current = "overview";
const contentEl = document.getElementById("content");
const topbarTitle = document.getElementById("topbar-title");

export function navigate(id) {
  if (window.__viewPoll) { clearInterval(window.__viewPoll); window.__viewPoll = null; }
  if (!VIEWS.has(id)) {
    // fallback: generic "not wired" panel
    VIEWS.set(id, (el) => {
      el.append(
        h("div", { class: "section-head" }, [h("h1", {}, TITLES[id] || id)]),
        h("div", { class: "panel" }, [
          h("h2", {}, "Module"),
          h("div", { class: "note" }, `${id} view — backend endpoint available at /api/${id.replace('websec','web')}`),
        ]),
      );
    });
  }
  current = id;
  topbarTitle.textContent = TITLES[id] || id;
  document.querySelectorAll(".nav-item").forEach((n) =>
    n.classList.toggle("active", n.dataset.id === id));
  contentEl.innerHTML = "";
  contentEl.append(h("div", { class: "spinner" }, "loading…"));
  Promise.resolve(VIEWS.get(id)(contentEl)).catch((e) => {
    contentEl.innerHTML = "";
    contentEl.append(h("div", { class: "panel" }, [
      h("h2", {}, "Error"),
      h("pre", { class: "code" }, e.message),
    ]));
  });
}

// ---------------------------------------------------------------------------
// Topbar controls (engine control)
// ---------------------------------------------------------------------------
function wireControls() {
  document.querySelectorAll("[data-ctl]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mode = btn.dataset.ctl;
      try {
        const r = await post(`/tasks/control/${mode}`);
        toast(`${mode} → ${r.mode || r.control?.mode || "ok"}`, mode === "emergency" ? "err" : "ok");
        refreshOverviewStats();
      } catch (e) { toast("control: " + e.message, "err"); }
    });
  });
}

// ---------------------------------------------------------------------------
// Overview view
// ---------------------------------------------------------------------------
async function viewOverview(el) {
  el.append(h("div", { class: "section-head" }, [h("h1", {}, "Command Overview")]));
  const cards = h("div", { class: "grid grid-4" });
  el.append(cards);
  cards.append(
    statCard("System", "…", "health"),
    statCard("Ollama", "…", "ai"),
    statCard("Tasks", "…", "tasks"),
    statCard("Scope", "…", "scope"),
  );
  const toolsCard = h("div", { class: "grid grid-3" });
  el.append(toolsCard);
  toolsCard.append(
    statCard("Tools installed", "…", "tools-inst"),
    statCard("Tools total", "…", "tools-tot"),
    statCard("VRAM", "…", "vram"),
  );
  const recent = h("div", { class: "panel" });
  el.append(recent);
  recent.append(h("h2", {}, "Recent scan results"));

  // Each card updates independently: one slow or failing endpoint must
  // never block the rest of the overview.
  const safe = (p) => p.catch((e) => { console.warn("overview card:", e.message); return null; });
  const [health, tasks, scope, tools, hw, scans] = await Promise.all([
    safe(get("/system/health")),
    safe(get("/tasks/status")),
    safe(get("/system/scope")),
    safe(get("/system/tools")),
    safe(get("/system/hardware")),
    safe(get("/network/scans?limit=8")),
  ]);
  if (health) {
    setStat("health", health.status === "ok" ? "OK" : "DEGRADED", health.version || "v1.0.0");
    setStat("ai", health.ollama?.running ? "RUNNING" : "DOWN",
      `${health.ollama?.model_count ?? 0} models`);
  } else {
    setStat("health", "ERROR", "backend unreachable");
    setStat("ai", "—", "unknown");
  }
  if (scope) setStat("scope",
    scope.public_mode ? "PUBLIC ⚠" : "ARMED",
    scope.public_mode ? "gate LIFTED — open internet" : `${scope.allowed_cidrs.length} CIDR`);
  else setStat("scope", "ARMED", "lab scope");
  if (tasks) setStat("tasks", (tasks.control?.mode || tasks.mode || "—").toUpperCase(),
    `in-flight ${tasks.in_flight ?? 0}`);
  else setStat("tasks", "—", "");
  if (tools) {
    setStat("tools-inst", String(tools.installed), `${tools.total} tracked`);
    setStat("tools-tot", String(tools.total), "inventory");
  } else {
    setStat("tools-inst", "—", "");
    setStat("tools-tot", "—", "");
  }
  if (hw) {
    const g = hw.gpu || {};
    setStat("vram", g.vram_total_mb ? Math.round(g.vram_total_mb / 1024) + " GB" : "—",
      g.vram_used_mb ? Math.round(g.vram_used_mb / 1024) + " GB used" : (g.error || "idle"));
  }
  // recent scans
  renderScanList(recent, scans && scans.scans);
}

function statCard(label, value, key) {
  const c = h("div", { class: "card", "data-stat": key }, [
    h("div", { class: "stat" }, value),
    h("div", { class: "stat-label" }, label),
    h("div", { class: "stat-sub" }, ""),
  ]);
  return c;
}
function setStat(key, value, sub = "") {
  const c = contentEl.querySelector(`[data-stat="${key}"]`);
  if (!c) return;
  c.children[0].textContent = value;
  c.children[2].textContent = sub;
}
function refreshOverviewStats() { /* re-render current overview stats */ }

function renderScanList(el, scans) {
  const existing = el.querySelector("table");
  if (existing) existing.remove();
  if (!scans || !scans.length) { el.append(h("div", { class: "empty" }, "No scan results recorded yet.")); return; }
  const rows = scans.map((s) => {
    const d = s.data || {};
    return h("tr", {}, [
      h("td", { class: "mono" }, s.started_at?.slice(0, 19) || ""),
      h("td", {}, statusBadge(s.status)),
      h("td", { class: "mono" }, s.kind),
      h("td", { class: "mono" }, s.target),
      h("td", { class: "mono" }, d.summary ? JSON.stringify(d.summary).slice(0, 60) : "—"),
    ]);
  });
  const tbl = h("table", {}, [
    h("tr", {}, [h("th", {}, "Started"), h("th", {}, "Status"), h("th", {}, "Kind"),
                 h("th", {}, "Target"), h("th", {}, "Summary")]),
    ...rows,
  ]);
  el.append(tbl);
}

// ---------------------------------------------------------------------------
// System Monitor view
// ---------------------------------------------------------------------------
async function viewSystem(el) {
  el.append(h("div", { class: "section-head" }, [h("h1", {}, "Hardware & Resources"),
    h("button", { class: "btn", onclick: () => viewSystem(el) }, "↻ Refresh")]));
  const wrap = h("div");
  el.append(wrap);
  try {
    const hw = await get("/system/hardware");
    renderHardware(wrap, hw);
  } catch (e) {
    wrap.append(h("div", { class: "panel" }, [h("h2", {}, "Error"), h("pre", { class: "code" }, e.message)]));
  }
}

function renderHardware(wrap, hw) {
  wrap.innerHTML = "";
  const cpu = hw.cpu || {}, mem = hw.memory || {}, disk = hw.disk || {}, g = hw.gpu || {};
  const mb = (v) => v == null ? "—" : fmtBytes(v * 1024 * 1024);
  const pct = (v) => v == null ? "—" : (Math.round(v) + "%");
  const card = (label, value, sub) => h("div", { class: "card" }, [
    h("div", { class: "stat" }, value),
    h("div", { class: "stat-label" }, label),
    h("div", { class: "stat-sub" }, sub || ""),
  ]);
  wrap.append(
    h("div", { class: "grid grid-4" }, [
      card("CPU load", pct(cpu.utilization_pct), `${cpu.cores ?? "?"} threads`),
      card("CPU load avg", [cpu.load1, cpu.load5, cpu.load15].map((x) => x?.toFixed(2)).join(" / "),
        (cpu.model || "").slice(0, 28)),
      card("RAM", mem.used_pct != null ? pct(mem.used_pct) : "—",
        mem.used_mb != null ? fmtBytes(mem.used_mb * 1024 * 1024) + " / " + fmtBytes(mem.total_mb * 1024 * 1024) : ""),
      card("Swap", mem.swap_total_mb ? pct(100 * (mem.swap_used_mb || 0) / mem.swap_total_mb) : "none",
        mem.swap_total_mb ? mb(mem.swap_used_mb) + " / " + mb(mem.swap_total_mb) : ""),
      card("GPU util", pct(g.use_pct), (g.name || "AMD RX 7900 XTX")),
      card("GPU temp", g.temp_c != null ? Math.round(g.temp_c) + "°C" : "—",
        g.error ? g.error : (g.source === "sysfs" ? "sysfs fallback" : "sensed")),
      card("VRAM", g.vram_total_mb ? Math.round(g.vram_used_mb / 1024) + " / " + Math.round(g.vram_total_mb / 1024) + " GB" : "—",
        g.available ? "available" : (g.error || "not probed")),
      card("Disk /", pct(disk.used_pct),
        disk.used_gb != null ? disk.used_gb + " GB / " + disk.total_gb + " GB" : ""),
    ]),
  );
  // limits
  const lim = hw.limits || {};
  if (Object.keys(lim).length) {
    wrap.append(h("div", { class: "panel" }, [
      h("h2", {}, "Worker resource limits"),
      h("div", { class: "kv" }, [
        h("dt", {}, "Max worker CPU"), h("dd", {}, (lim.worker_cpu_percent_max ?? "—") + "%"),
        h("dt", {}, "Max worker RAM"), h("dd", {}, lim.worker_ram_mb_max ? lim.worker_ram_mb_max + " MB" : "—"),
      ]),
    ]));
  }
  // top processes
  if (hw.top_processes?.length) {
    const rows = hw.top_processes.map((p) => h("tr", {}, [
      h("td", { class: "mono" }, p.pid),
      h("td", { class: "mono" }, p.name),
      h("td", { class: "mono" }, (p.mem_mb / 1024).toFixed(2) + " GB"),
      h("td", { class: "mono" }, p.cpu_ticks),
    ]));
    wrap.append(h("div", { class: "panel" }, [
      h("h2", {}, "Top processes"),
      h("table", {}, [h("tr", {}, [h("th", {}, "PID"), h("th", {}, "Name"),
                                     h("th", {}, "Mem"), h("th", {}, "CPU ticks")]), ...rows]),
    ]));
  }
  // live tail
  const live = h("div", { class: "log" });
  wrap.append(h("div", { class: "panel" }, [h("h2", {}, "Live telemetry (WebSocket)"), live]));
  const push = (snap) => {
    const s = snap || {};
    const c = s.cpu || {}, m = s.memory || {}, gg = s.gpu || {};
    const line = h("div", { class: "ln" },
      `CPU ${c.utilization_pct != null ? Math.round(c.utilization_pct) + "%" : "—"} | ` +
      `RAM ${m.used_pct != null ? m.used_pct + "%" : "—"} | ` +
      `VRAM ${gg.vram_used_mb != null ? Math.round(gg.vram_used_mb / 1024) + "GB" : "—"} | ` +
      `GPU ${gg.use_pct != null ? gg.use_pct + "%" : "—"}`);
    line.prepend(h("span", { class: "t" }, new Date().toLocaleTimeString() + " "));
    live.prepend(line);
    while (live.children.length > 30) live.lastChild.remove();
  };
  if (window.__hwSub) onWs("hardware", push);
  window.__hwSub = true;
}
registerView("overview", viewOverview);
registerView("system", viewSystem);

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
function buildNav() {
  const nav = document.getElementById("nav");
  NAV.forEach((g) => {
    const grp = h("div", { class: "nav-group" });
    grp.append(h("div", { class: "nav-label" }, g.group));
    g.items.forEach((it) => {
      grp.append(h("div", {
        class: "nav-item", "data-id": it.id,
        onclick: () => navigate(it.id),
      }, [h("span", { class: "ico" }, it.ico), it.label]));
    });
    nav.append(grp);
  });
}

// Topbar pill: always shows a usable system+AI status, even when AI/Ollama
// is down (in which case the dashboard remains fully functional for
// non-AI modules).
async function updateHealthPill() {
  const el = document.getElementById("health-pill");
  if (!el) return;
  try {
    const hlt = await get("/system/health", { timeoutMs: 8000 });
    const o = hlt.ollama || {};
    const dot = document.createElement("span");
    dot.className = "dot " + (o.running ? "dot-ok" : "dot-warn");
    el.innerHTML = "";
    el.append(dot, document.createTextNode(
      `sys ${hlt.status === "ok" ? "OK" : "DEGRADED"} · ai ${o.running ? "ONLINE" : "OFFLINE"}`));
    el.title = `Ollama ${o.url || ""} — ${o.running ? `running, ${o.model_count ?? 0} models` : "unreachable; AI features degraded"}`;
  } catch (e) {
    const dot = document.createElement("span");
    dot.className = "dot dot-err";
    el.innerHTML = "";
    el.append(dot, document.createTextNode("sys DOWN"));
    el.title = `backend unreachable: ${e.message}`;
  }
}

// Visible fallback if boot never completes (e.g. a later view error), so the
// user is never stuck on a bare loading line.
function bootFallback(err) {
  const c = document.getElementById("content");
  if (!c || !c.querySelector(".loading, .spinner")) return;
  c.innerHTML = "";
  c.append(h("div", { class: "panel" }, [
    h("h2", {}, "Command centre initialisation failed"),
    h("div", { class: "note" }, "The backend is reachable, but an initialisation step failed. " +
      "Check the browser console (F12) and /api/system/health."),
    h("pre", { class: "code" }, String(err && (err.message || err) || err)),
    h("button", { class: "btn btn-primary", onclick: () => { try { navigate(current); } catch { /* noop */ } } },
      "Retry"),
  ]));
}

window.addEventListener("DOMContentLoaded", async () => {
  buildNav();
  wireControls();
  connectWebSocket();
  onWs("hardware", (msg) => {
    if (current === "overview") {
      const g = msg.gpu || {};
      if (g.vram_total_mb) {
        setStat("vram", Math.round(g.vram_total_mb / 1024) + " GB",
          g.vram_used_mb ? Math.round(g.vram_used_mb / 1024) + " GB used" : "idle");
      }
    }
  });
  // live public-mode state changes (activated/deactivated in another client)
  onWs("public_mode", (msg) => {
    if (msg.active) toast("Public Hacking Mode is now ACTIVE — scope gate lifted", "err");
    else toast("Public Hacking Mode deactivated — scope gate restored", "ok");
    if (current === "overview") navigate("overview");
  });
  // default landing
  try {
    navigate("overview");
    updateHealthPill();
  } catch (e) {
    console.error("boot failed:", e);
    bootFallback(e);
  }
});
