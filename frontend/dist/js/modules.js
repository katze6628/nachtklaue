// NACHTKLAUE — security-module + AI + task views
import {
  get, post, put, h, toast, statusBadge, severityBadge, fmtBytes, registerView,
  getPublicModeStatus, getPublicModeDisclaimer, armPublicMode,
  activatePublicMode, deactivatePublicMode,
  getMaliciousDisclaimer, getMaliciousCapabilities, armMalicious,
  runMalicious, getMaliciousRuns,
} from "./api.js";

// ===========================================================================
// shared helpers
// ===========================================================================
function head(el, title, extra) {
  el.append(h("div", { class: "section-head" }, [h("h1", {}, title), extra || h("span", {})]));
}
function table(cols, rows) {
  return h("table", {}, [h("tr", {}, cols.map((c) => h("th", {}, c))),
    ...rows.map((r) => h("tr", {}, r))]);
}
function pre(obj) {
  return h("pre", { class: "code" }, typeof obj === "string" ? obj : JSON.stringify(obj, null, 2));
}

// ===========================================================================
// AI COMMAND CENTER
// ===========================================================================
async function viewAI(el) {
  head(el, "AI Command Center");
  const statusRow = h("div", { class: "grid grid-3" });
  el.append(statusRow);
  let model = "", health = {};
  try {
    health = await get("/ai/health");
    const models = await get("/ai/models");
    const names = (models.models || models || []).map((m) => (m.name || m.id || m));
    model = names[0] || "";
    statusRow.append(
      h("div", { class: "card" }, [h("div", { class: "stat" }, health.running ? "ONLINE" : "OFFLINE"),
        h("div", { class: "stat-label" }, "Ollama runtime"),
        h("div", { class: "stat-sub" }, health.endpoint || "127.0.0.1:11434")]),
      h("div", { class: "card" }, [h("div", { class: "stat" }, String(names.length)),
        h("div", { class: "stat-label" }, "Models available"),
        h("div", { class: "stat-sub mono" }, names.join(", ").slice(0, 40))]),
      h("div", { class: "card" }, [h("div", { class: "stat" }, model ? model : "—"),
        h("div", { class: "stat-label" }, "Default model"),
        h("div", { class: "stat-sub" }, "detected dynamically")]),
    );
  } catch (e) {
    statusRow.append(h("div", { class: "card" }, [
      h("div", { class: "stat stat-label" }, "AI unreachable"),
      h("div", { class: "stat-sub" }, e.message)]));
  }

  // role cards
  const rolesPanel = h("div", { class: "panel" });
  el.append(rolesPanel);
  rolesPanel.append(h("h2", {}, "Agent roles (shared model, sequential)"));
  try {
    const roles = await get("/ai/roles");
    const grid = h("div", { class: "grid grid-3" });
    for (const [k, v] of Object.entries(roles.roles || {})) {
      grid.append(h("div", { class: "card" }, [
        h("div", { class: "stat-label" }, k),
        h("div", { style: "font-size:12px;color:var(--text-dim);margin-top:6px" },
          (v.system_prompt || v.description || "").slice(0, 140)),
      ]));
    }
    rolesPanel.append(grid);
  } catch (e) { rolesPanel.append(h("div", { class: "empty" }, e.message)); }

  // chat
  el.append(h("div", { class: "panel" }, [
    h("h2", {}, "Interrogate an agent"),
    h("label", {}, "Role"),
    h("select", { id: "ai-role" }, ["orchestrator", "research", "developer", "test",
      "security", "documentation"].map((r) => h("option", {}, r))),
    h("label", {}, "Prompt"),
    h("textarea", { id: "ai-prompt", placeholder: "e.g. Summarise the current development status." }),
    h("div", { style: "margin-top:10px" }, [
      h("button", { class: "btn btn-primary", onclick: doAsk }, "Send"),
    ]),
    h("div", { style: "margin-top:12px" }, [
      h("div", { class: "stat-label" }, "Response"),
      h("pre", { class: "code", id: "ai-out" }, "…"),
    ]),
  ]));
  function doAsk() {
    const role = document.getElementById("ai-role").value;
    const message = document.getElementById("ai-prompt").value;
    const out = document.getElementById("ai-out");
    out.textContent = "thinking…";
    post("/ai/chat", { role, message, model: model || undefined })
      .then((r) => { out.textContent = (r.answer || r.response || r.text || JSON.stringify(r, null, 2)); })
      .catch((e) => { out.textContent = "error: " + e.message; });
  }
}

// ===========================================================================
// AUTONOMOUS TASKS
// ===========================================================================
async function viewTasks(el) {
  head(el, "Autonomous Tasks");
  const top = h("div");
  el.append(top);
  const stats = h("div", { class: "grid grid-4" });
  top.append(stats);
  const list = h("div", { class: "panel" });
  el.append(list);
  list.append(h("h2", {}, "Queue"));

  // build the enqueue form once (persists across polls)
  let modules = [];
  try { modules = (await get("/tasks/modules")).modules; } catch { modules = []; }
  const form = h("div", { style: "margin-bottom:14px" });
  form.append(
    h("label", {}, "Task name"),
    h("input", { id: "t-name", placeholder: "e.g. rescan host" }),
    h("label", {}, "Module"),
    h("select", { id: "t-module" }, modules.length ? modules.map((m) => h("option", {}, m))
      : h("option", {}, "— none registered —")),
    h("label", {}, "Priority (0–10)"),
    h("input", { id: "t-prio", type: "number", value: "5", min: "0", max: "10" }),
    h("label", {}, "Payload JSON"),
    h("textarea", { id: "t-payload", placeholder: "{}" }),
    h("div", { style: "margin-top:10px" }, [h("button", { class: "btn btn-primary", onclick: enqueue }, "Enqueue")]),
  );
  list.append(form);
  const queue = h("div");
  list.append(queue);

  function stat(label, value) {
    return h("div", { class: "card" }, [h("div", { class: "stat" }, value),
      h("div", { class: "stat-label" }, label)]);
  }
  async function render() {
    let status = {}, tasks = { tasks: [] };
    try { status = await get("/tasks/status"); } catch { /* ignore */ }
    try { tasks = await get("/tasks"); } catch { tasks = { tasks: [] }; }
    const c = status.control || {};
    stats.innerHTML = "";
    stats.append(stat("Engine mode", (c.mode || "—").toUpperCase()),
      stat("In-flight", String(status.in_flight ?? 0)),
      stat("Queued", String(tasks.counts?.queued ?? 0)),
      stat("Completed", String(tasks.counts?.done ?? 0)));
    const rows = tasks.tasks.map((t) => h("tr", {}, [
      h("td", { class: "mono" }, t.id),
      h("td", { class: "mono" }, t.name),
      h("td", { class: "mono" }, t.module),
      h("td", {}, statusBadge(t.status)),
      h("td", { class: "mono" }, `${t.retries}/${t.max_retries}`),
      h("td", { class: "mono" }, t.started_at?.slice(5, 16) || t.created_at?.slice(5, 16) || ""),
      h("td", {}, h("button", { class: "btn btn-ghost", onclick: () => cancelTask(t.id) }, "✕")),
    ]));
    queue.innerHTML = "";
    queue.append(tasks.tasks.length
      ? table(["ID", "Name", "Module", "Status", "Retries", "Since", ""], rows)
      : h("div", { class: "empty" }, "Queue empty."));
  }
  function enqueue() {
    const name = document.getElementById("t-name").value.trim();
    const module = document.getElementById("t-module").value;
    const priority = parseInt(document.getElementById("t-prio").value, 10) || 5;
    let payload = {};
    try { payload = JSON.parse(document.getElementById("t-payload").value || "{}"); }
    catch (e) { toast("bad payload JSON: " + e.message, "err"); return; }
    if (!name || !module) { toast("name + module required", "err"); return; }
    post("/tasks", { name, module, priority, payload })
      .then(() => { toast("task queued", "ok"); render(); })
      .catch((e) => toast("enqueue: " + e.message, "err"));
  }
  function cancelTask(id) { post(`/tasks/${id}/cancel`).then(() => { toast("cancelled " + id, "ok"); render(); })
    .catch((e) => toast("cancel: " + e.message, "err")); }
  render();
  window.__viewPoll = setInterval(render, 3000);
}

// ===========================================================================
// NETWORK RECON
// ===========================================================================
async function viewNetwork(el) {
  head(el, "Network Reconnaissance");
  // scan form
  el.append(h("div", { class: "panel" }, [
    h("h2", {}, "Host / port scan"),
    h("label", {}, "Target (must be within authorised lab scope)"),
    h("input", { id: "n-target", placeholder: "127.0.0.1" }),
    h("label", {}, "Ports (comma separated)"),
    h("input", { id: "n-ports", value: "22,80,443,3389" }),
    h("div", { style: "margin-top:10px;display:flex;gap:8px" }, [
      h("button", { class: "btn btn-primary", onclick: runScan }, "Run scan"),
      h("button", { class: "btn", onclick: runDiscover }, "Discover subnet"),
    ]),
    h("label", {}, "Subnet CIDR for discovery"),
    h("input", { id: "n-cidr", placeholder: "192.168.56.0/24" }),
  ]));
  const results = h("div", { class: "panel" });
  el.append(results);

  async function runScan() {
    const target = document.getElementById("n-target").value.trim();
    const ports = document.getElementById("n-ports").value.split(",").map((x) => parseInt(x.trim(), 10)).filter(Boolean);
    if (!target) return;
    toast("scan started: " + target);
    try { const r = await post("/network/scan", { target, ports, depth: "quick" });
      toast("scan " + (r.status || "done") + " (id " + r.id + ")", "ok"); loadResults(); }
    catch (e) { toast("scan: " + e.message, "err"); }
  }
  async function runDiscover() {
    const cidr = document.getElementById("n-cidr").value.trim();
    if (!cidr) return;
    try { await post("/network/discover?cidr=" + encodeURIComponent(cidr));
      toast("discovery started", "ok"); loadResults(); }
    catch (e) { toast("discover: " + e.message, "err"); }
  }
  async function loadResults() {
    results.innerHTML = "";
    results.append(h("h2", {}, "Scan results"));
    try {
      const { scans } = await get("/network/scans?limit=15");
      if (!scans.length) { results.append(h("div", { class: "empty" }, "No scans yet.")); return; }
      const rows = scans.map((s) => h("tr", {}, [
        h("td", { class: "mono" }, s.id),
        h("td", { class: "mono" }, (s.started_at || "").slice(5, 19)),
        h("td", {}, statusBadge(s.status)),
        h("td", { class: "mono" }, s.kind),
        h("td", { class: "mono" }, s.target),
        h("td", {}, h("button", { class: "btn btn-ghost", onclick: () => showScan(s.id) }, "view")),
      ]));
      results.append(table(["ID", "Started", "Status", "Kind", "Target", ""], rows));
    } catch (e) { results.append(h("div", { class: "empty" }, e.message)); }
  }
  async function showScan(id) {
    try {
      const d = await get("/network/scans/" + id);
      results.append(h("div", { style: "margin-top:12px" }, [
        h("h3", {}, "Scan #" + id + " — " + d.target),
        pre(d.data || {}),
      ]));
    } catch (e) { toast(e.message, "err"); }
  }
  loadResults();
}

// ===========================================================================
// VULNERABILITY MANAGEMENT
// ===========================================================================
async function viewVuln(el) {
  head(el, "Vulnerability Management");
  // lookup
  el.append(h("div", { class: "panel" }, [
    h("h2", {}, "CVE lookup (NVD)"),
    h("div", { class: "form-row" }, [
      h("input", { id: "v-cve", placeholder: "CVE-2024-1234" }),
      h("div", { style: "display:flex;align-items:flex-end" },
        h("button", { class: "btn btn-primary", onclick: lookup }, "Look up")),
    ]),
  ]));
  const lookupOut = h("div", { class: "panel", style: "display:none" });
  el.append(lookupOut);

  // add manual
  el.append(h("div", { class: "panel" }, [
    h("h2", {}, "Add to inventory"),
    h("div", { class: "form-row" }, [
      h("input", { id: "a-cve", placeholder: "CVE-…" }),
      h("input", { id: "a-title", placeholder: "Title" }),
      h("input", { id: "a-score", type: "number", step: "0.1", placeholder: "CVSS 0–10" }),
    ]),
    h("label", {}, "Affected / remediation"),
    h("textarea", { id: "a-rem", placeholder: "affected component; remediation" }),
    h("div", { style: "margin-top:10px" }, [h("button", { class: "btn", onclick: addVuln }, "Add")]),
  ]));

  const inv = h("div", { class: "panel" });
  el.append(inv);

  async function lookup() {
    const cve = document.getElementById("v-cve").value.trim();
    if (!cve) return;
    lookupOut.style.display = "block";
    lookupOut.innerHTML = "<div class='spinner'>querying NVD…</div>";
    try {
      const r = await get("/vuln/lookup/" + encodeURIComponent(cve));
      lookupOut.innerHTML = "";
      const interp = r.interpretation || {};
      lookupOut.append(h("h2", {}, r.cve || cve),
        h("div", {}, [severityBadge((interp.severity || "unknown").toLowerCase()),
          h("span", { style: "margin-left:8px" },
            r.cvss_score != null ? "CVSS " + r.cvss_score + "  " : ""),
          r.cached ? h("span", { class: "badge info", style: "margin-left:8px" }, "cached") : null]),
        r.title ? h("div", { style: "margin-top:8px;font-size:13px" }, r.title) : null,
        r.cvss_vector ? h("div", { class: "mono", style: "margin-top:6px;font-size:11.5px;color:var(--text-dim)" }, r.cvss_vector) : null,
        interp.advice ? h("div", { class: "note" }, "Advice: " + interp.advice) : null,
        r.cwe ? h("div", { class: "note" }, "CWE: " + r.cwe) : null,
        r.description ? h("div", { style: "margin-top:8px" }, pre(r.description)) : null);
    } catch (e) { lookupOut.innerHTML = ""; lookupOut.append(h("div", { class: "empty" }, "lookup: " + e.message)); }
  }
  async function addVuln() {
    const cve = document.getElementById("a-cve").value.trim();
    const title = document.getElementById("a-title").value.trim();
    const score = parseFloat(document.getElementById("a-score").value);
    const rem = document.getElementById("a-rem").value.trim();
    if (!cve) { toast("CVE id required", "err"); return; }
    try { await post("/vuln", { cve, title, cvss_score: isNaN(score) ? null : score, remediation: rem });
      toast("added " + cve, "ok"); loadInv(); }
    catch (e) { toast("add: " + e.message, "err"); }
  }
  function sevFromScore(s) {
    if (s == null) return "unknown";
    if (s >= 9) return "critical"; if (s >= 7) return "high";
    if (s >= 4) return "medium"; if (s > 0) return "low"; return "info";
  }
  async function loadInv() {
    inv.innerHTML = "";
    inv.append(h("h2", {}, "Inventory"));
    try {
      const { vulnerabilities } = await get("/vuln/inventory?limit=50");
      if (!vulnerabilities.length) { inv.append(h("div", { class: "empty" }, "Inventory empty.")); return; }
      const rows = vulnerabilities.map((v) => h("tr", {}, [
        h("td", { class: "mono" }, v.cve),
        h("td", {}, (v.title || "").slice(0, 60)),
        h("td", {}, severityBadge(((v.interpretation && v.interpretation.severity) || sevFromScore(v.cvss_score) || "unknown").toLowerCase())),
        h("td", { class: "mono" }, v.cvss_score != null ? v.cvss_score : "—"),
        h("td", {}, statusBadge(v.status)),
      ]));
      inv.append(table(["CVE", "Title", "Severity", "CVSS", "Status"], rows));
    } catch (e) { inv.append(h("div", { class: "empty" }, e.message)); }
  }
  loadInv();
}

// ===========================================================================
// generic "run a scan" view for modules that POST then record a scan row
// ===========================================================================
function scanView(apiPrefix, opts) {
  return async function (el) {
    head(el, opts.title);
    const body = { target: opts.target ? (document.getElementById("w-target") || { value: "" }).value : undefined };
    el.append(h("div", { class: "panel" }, [
      h("h2", {}, opts.action),
      opts.target ? (h("label", {}, "Target"),
        h("input", { id: "w-target", placeholder: opts.ph || "target" })) : null,
      h("div", { style: "margin-top:10px" }, [
        h("button", { class: "btn btn-primary", onclick: () => run(el) }, opts.btn || "Run")]),
    ]));
    const out = h("div", { class: "panel" });
    el.append(out);
    async function run(root) {
      const b = {};
      if (opts.target) b.target = document.getElementById("w-target").value.trim();
      try { await post(apiPrefix + opts.postPath, b); toast(opts.action + " started", "ok"); }
      catch (e) { toast(opts.action + ": " + e.message, "err"); }
      refresh();
    }
    async function refresh() {
      out.innerHTML = "";
      out.append(h("h2", {}, "Results"));
      try {
        const { scans } = await get(apiPrefix + opts.listPath + "?limit=15");
        if (!scans.length) { out.append(h("div", { class: "empty" }, "No results yet.")); return; }
        const rows = scans.map((s) => h("tr", {}, [
          h("td", { class: "mono" }, s.id),
          h("td", { class: "mono" }, (s.started_at || "").slice(5, 19)),
          h("td", {}, statusBadge(s.status)),
          h("td", { class: "mono" }, s.target),
          h("td", {}, h("button", { class: "btn btn-ghost", onclick: () => show(s.id) }, "view")),
        ]));
        out.append(table(["ID", "Started", "Status", "Target", ""], rows));
      } catch (e) { out.append(h("div", { class: "empty" }, e.message)); }
    }
    async function show(id) {
      try {
        const d = await get(apiPrefix + opts.detailPath(id));
        out.append(h("div", { style: "margin-top:12px" }, [h("h3", {}, opts.title + " #" + id), pre(d.data || {})]));
      } catch (e) { toast(e.message, "err"); }
    }
    refresh();
    if (opts.poll) window.__viewPoll = setInterval(refresh, 4000);
  };
}

registerView("websec", scanView("/web", {
  title: "Web Security", action: "Web app security scan", btn: "Run scan",
  target: true, ph: "http://127.0.0.1:5000", postPath: "/scan",
  listPath: "/scans", detailPath: (id) => "/scans/" + id, poll: true,
}));

registerView("linux", scanView("/linux", {
  title: "Linux Security", action: "Host security audit", btn: "Audit host",
  target: false, postPath: "/scan",
  listPath: "/scans", detailPath: (id) => "/scans/" + id, poll: true,
}));

// ===========================================================================
// WINDOWS / ACTIVE DIRECTORY — readiness + assessment plan (read-only here)
// ===========================================================================
async function viewWindows(el) {
  head(el, "Windows Security");
  el.append(h("div", { class: "note" },
    "Windows assessment runs against lab VMs (SMB/NTLM/Kerberos/PowerShell/Sysmon). " +
    "The view below reports host tool readiness and the assessment plan; execution requires a defined Windows lab target."));
  const r = h("div", { class: "panel" });
  el.append(r);
  try {
    const readiness = await get("/windows/readiness");
    r.append(h("h2", {}, "Tool readiness"), pre(readiness));
  } catch (e) { r.append(h("div", { class: "empty" }, e.message)); }
  const p = h("div", { class: "panel" });
  el.append(p);
  try {
    const plan = await get("/windows/plan");
    p.append(h("h2", {}, "Assessment plan"), pre(plan));
  } catch (e) { p.append(h("div", { class: "empty" }, e.message)); }
}
registerView("windows", viewWindows);

async function viewAD(el) {
  head(el, "Active Directory");
  el.append(h("div", { class: "note" },
    "AD assessment (BloodHound CE, Impacket, Kerberos/SMB enumeration) runs inside the Windows Server lab profile. " +
    "Readiness and the planned controls are shown below."));
  const r = h("div", { class: "panel" });
  el.append(r);
  try {
    const readiness = await get("/windows/readiness");
    r.append(h("h2", {}, "Tool readiness"), pre(readiness));
  } catch (e) { r.append(h("div", { class: "empty" }, e.message)); }
}
registerView("ad", viewAD);

// ===========================================================================
// MALWARE RESEARCH
// ===========================================================================
async function viewMalware(el) {
  head(el, "Malware Research");
  el.append(h("div", { class: "note" },
    "Static analysis only on the host (hashes, strings, PE/ELF, YARA, entropy). " +
    "Dynamic/sandbox execution happens in the REMnux/Kali lab VMs — never on the host."));
  el.append(h("div", { class: "panel" }, [
    h("h2", {}, "Analyse a sample (static)"),
    h("label", {}, "Path to file inside the project"),
    h("input", { id: "m-path", placeholder: "lab/samples/harmless.bin" }),
    h("div", { style: "margin-top:10px" }, [
      h("button", { class: "btn btn-primary", onclick: runAnalysis }, "Analyse")]),
  ]));
  const out = h("div", { class: "panel" });
  el.append(out);
  async function runAnalysis() {
    const path = document.getElementById("m-path").value.trim();
    if (!path) return;
    out.innerHTML = "<div class='spinner'>analysing…</div>";
    try {
      const r = await post("/malware/analyze", { path, run_yara: true });
      out.innerHTML = "";
      out.append(h("h2", {}, "Analysis — " + (r.file || path)), pre(r));
    } catch (e) { out.innerHTML = ""; out.append(h("div", { class: "empty" }, "analyse: " + e.message)); }
  }
  async function loadHistory() {
    try {
      const { analyses } = await get("/malware/analyses?limit=15");
      if (!analyses.length) return;
      const rows = analyses.map((a) => h("tr", {}, [
        h("td", { class: "mono" }, a.id),
        h("td", { class: "mono" }, (a.started_at || "").slice(5, 19)),
        h("td", { class: "mono" }, (a.file || "").slice(0, 40)),
        h("td", {}, statusBadge(a.status)),
      ]));
      out.append(h("div", { style: "margin-top:12px" }, [h("h2", {}, "History"),
        table(["ID", "Started", "File", "Status"], rows)]));
    } catch { /* no history yet */ }
  }
  loadHistory();
}
registerView("malware", viewMalware);

// ===========================================================================
// EXPLOIT RESEARCH — readiness + CVE PoC / fuzz (lab)
// ===========================================================================
async function viewExploit(el) {
  head(el, "Exploit Research");
  el.append(h("div", { class: "note" },
    "Exploit research uses GDB/pwndbg/AFL++/Metasploit inside lab VMs only. " +
    "Downloaded PoC code is never auto-executed. Readiness + CVE PoC lookup shown below."));
  const r = h("div", { class: "panel" });
  el.append(r);
  try {
    const readiness = await get("/exploit/readiness");
    r.append(h("h2", {}, "Tool readiness"), pre(readiness));
  } catch (e) { r.append(h("div", { class: "empty" }, e.message)); }
  const cve = h("div", { class: "panel" });
  el.append(cve);
  cve.append(h("h2", {}, "CVE → PoC research"),
    h("label", {}, "CVE"),
    h("div", { class: "form-row" }, [
      h("input", { id: "e-cve", placeholder: "CVE-…" }),
      h("div", { style: "display:flex;align-items:flex-end" },
        h("button", { class: "btn btn-primary", onclick: poc }, "Research")),
    ]));
  const pocOut = h("div", { style: "margin-top:10px;display:none" });
  cve.append(pocOut);
  async function poc() {
    const cveId = document.getElementById("e-cve").value.trim();
    if (!cveId) return;
    pocOut.style.display = "block";
    pocOut.innerHTML = "<div class='spinner'>researching…</div>";
    try {
      const r = await post("/exploit/cve", { cve: cveId });
      pocOut.innerHTML = ""; pocOut.append(pre(r));
    } catch (e) { pocOut.innerHTML = ""; pocOut.append(h("div", { class: "empty" }, "poc: " + e.message)); }
  }
}
registerView("exploit", viewExploit);

// ===========================================================================
// PASSWORD AUDITING
// ===========================================================================
async function viewPassword(el) {
  head(el, "Password Auditing");
  el.append(h("div", { class: "note" },
    "Offline hash auditing with Hashcat/John. GPU (AMD ROCm) acceleration auto-detected. " +
    "Never run against real user credentials — synthetic lab datasets only."));
  const ready = h("div", { class: "panel" });
  el.append(ready);
  try {
    const r = await get("/password/hashcat-readiness");
    ready.append(h("h2", {}, "Hashcat readiness"), pre(r));
  } catch (e) { ready.append(h("div", { class: "empty" }, e.message)); }
  el.append(h("div", { class: "panel" }, [
    h("h2", {}, "Password strength (synthetic)"),
    h("label", {}, "Password (synthetic test string)"),
    h("input", { id: "p-str", placeholder: "correct horse battery staple" }),
    h("div", { style: "margin-top:10px" }, [
      h("button", { class: "btn btn-primary", onclick: strength }, "Evaluate"),
      h("button", { class: "btn", style: "margin-left:8px", onclick: identify }, "Identify hash")]),
    h("label", {}, "Hash to identify (optional)"),
    h("input", { id: "p-hash", placeholder: "5f4dcc3b…" }),
  ]));
  const out = h("div", { class: "panel" });
  el.append(out);
  async function strength() {
    const pw = document.getElementById("p-str").value;
    if (!pw) return;
    try {
      const r = await post("/password/strength", { password: pw });
      out.innerHTML = ""; out.append(h("h2", {}, "Strength"), pre(r));
    } catch (e) { out.innerHTML = ""; out.append(h("div", { class: "empty" }, e.message)); }
  }
  async function identify() {
    const hash = document.getElementById("p-hash").value.trim();
    if (!hash) return;
    try {
      const r = await post("/password/identify", { hash });
      out.innerHTML = ""; out.append(h("h2", {}, "Hash identification"), pre(r));
    } catch (e) { out.innerHTML = ""; out.append(h("div", { class: "empty" }, e.message)); }
  }
}
registerView("password", viewPassword);

// ===========================================================================
// DIGITAL FORENSICS
// ===========================================================================
async function viewForensics(el) {
  head(el, "Digital Forensics");
  el.append(h("div", { class: "note" },
    "Disk/memory/timeline analysis via The Sleuth Kit, Volatility 3, Plaso, Autopsy. " +
    "Readiness shown below; evidence examination requires a lab image."));
  const r = h("div", { class: "panel" });
  el.append(r);
  try {
    const readiness = await get("/forensics/readiness");
    r.append(h("h2", {}, "Tool readiness"), pre(readiness));
  } catch (e) { r.append(h("div", { class: "empty" }, e.message)); }
}
registerView("forensics", viewForensics);

// ===========================================================================
// ADVERSARY EMULATION — MITRE ATT&CK benign simulations
// ===========================================================================
async function viewAdversary(el) {
  head(el, "Adversary Emulation");
  el.append(h("div", { class: "note" },
    "Benign MITRE ATT&CK simulations to validate defensive telemetry. " +
    "Simulations are non-destructive and confined to the lab."));
  const scen = h("div", { class: "panel" });
  el.append(scen);
  let scenarios = [];
  try {
    scenarios = await get("/adversary/scenarios");
    const arr = Array.isArray(scenarios) ? scenarios : (scenarios.scenarios || []);
    scen.append(h("h2", {}, "Scenarios"),
      arr.length ? h("table", {}, [
        h("tr", {}, [h("th", {}, "Key"), h("th", {}, "Tactic"), h("th", {}, "Description")]),
        ...arr.map((s) => h("tr", {}, [
          h("td", { class: "mono" }, s.key), h("td", {}, s.tactic), h("td", {}, s.description)]))
      ]) : h("div", { class: "empty" }, "no scenarios"));
  } catch (e) { scen.append(h("div", { class: "empty" }, e.message)); }
  el.append(h("div", { class: "panel" }, [
    h("h2", {}, "Run simulation"),
    h("label", {}, "Scenario key"),
    h("select", { id: "a-scen" }, (Array.isArray(scenarios) ? scenarios : []).map((s) =>
      h("option", {}, s.key))),
    h("div", { style: "margin-top:10px" }, [
      h("button", { class: "btn btn-primary", onclick: runSim }, "Run (benign)")]),
  ]));
  const out = h("div", { class: "panel" });
  el.append(out);
  async function runSim() {
    const key = document.getElementById("a-scen").value;
    if (!key) return;
    try { const r = await post("/adversary/run", { scenario: key }); out.innerHTML = ""; out.append(pre(r)); }
    catch (e) { toast("run: " + e.message, "err"); }
  }
  async function loadRuns() {
    try {
      const { runs } = await get("/adversary/runs?limit=15");
      if (!runs.length) return;
      const rows = runs.map((r) => h("tr", {}, [
        h("td", { class: "mono" }, r.id),
        h("td", { class: "mono" }, (r.started_at || "").slice(5, 19)),
        h("td", { class: "mono" }, r.scenario),
        h("td", {}, statusBadge(r.status)),
      ]));
      out.append(h("h2", {}, "Run history"), table(["ID", "Started", "Scenario", "Status"], rows));
    } catch { /* none yet */ }
  }
  loadRuns();
}
registerView("adversary", viewAdversary);

// ===========================================================================
// PACKET ANALYZER — capture (tshark/tcpdump if present) + builtin pcap parse
// ===========================================================================
async function viewPackets(el) {
  head(el, "Packet Analyzer");
  el.append(h("div", { class: "note" },
    "Offline pcap analysis (Ethernet / IPv4 / IPv6 / TCP / UDP / ICMP / DNS) runs " +
    "with no external tools. Live capture needs tshark or tcpdump and is " +
    "scope-gated to localhost / registered lab targets."));

  // readiness
  const ready = h("div", { class: "panel" });
  el.append(ready);
  let captureOk = false;
  try {
    const r = await get("/packets/readiness");
    captureOk = !!r.capture_available;
    ready.append(h("h2", {}, "Capture capability"), pre(r));
  } catch (e) { ready.append(h("div", { class: "empty" }, e.message)); }

  // capture form
  const capForm = h("div", { class: "panel" });
  el.append(capForm);
  capForm.append(h("h2", {}, "Start capture"));
  capForm.append(
    h("label", {}, "Interface"),
    h("input", { id: "pk-iface", value: "any" }),
    h("label", {}, "Seconds (1–120)"),
    h("input", { id: "pk-secs", type: "number", value: "10", min: "1", max: "120" }),
    h("label", {}, "BPF filter (optional)"),
    h("input", { id: "pk-filter", placeholder: "e.g. host 127.0.0.1 and port 8080" }),
    h("div", { style: "margin-top:10px" }, [
      h("button", { class: "btn btn-primary", onclick: doCapture }, "Capture"),
    ]));
  const capOut = h("div", { class: "panel" });
  el.append(capOut);
  async function doCapture() {
    if (!captureOk) { toast("no capture tool installed", "err"); return; }
    const iface = document.getElementById("pk-iface").value || "any";
    const seconds = parseInt(document.getElementById("pk-secs").value, 10) || 10;
    const filter = document.getElementById("pk-filter").value || "";
    capOut.innerHTML = "";
    capOut.append(h("div", { class: "empty" }, "capturing " + seconds + "s on " + iface + " …"));
    try {
      const r = await post("/packets/capture", { interface: iface, seconds, filter_expr: filter, target: "localhost" });
      capOut.innerHTML = "";
      capOut.append(pre(r));
      if (r.started) { toast("captured " + r.file, "ok"); refreshList(); }
      else { toast("capture: " + (r.reason || "no data"), "err"); }
    } catch (e) { capOut.innerHTML = ""; capOut.append(h("div", { class: "empty" }, e.message)); }
  }

  // capture list + analyze
  const listPanel = h("div", { class: "panel" });
  el.append(listPanel);
  listPanel.append(h("h2", {}, "Captures"));
  const listBox = h("div");
  listPanel.append(listBox);
  const analyzeBox = h("div", { class: "panel" });
  el.append(analyzeBox);
  async function refreshList() {
    listBox.innerHTML = "";
    try {
      const { captures } = await get("/packets/captures");
      if (!captures.length) { listBox.append(h("div", { class: "empty" }, "no captures yet")); return; }
      const rows = captures.map((c) => h("tr", {}, [
        h("td", { class: "mono" }, c.file),
        h("td", { class: "mono" }, Math.round(c.bytes / 1024) + " KB"),
        h("td", {}, h("button", { class: "btn btn-ghost", onclick: () => doAnalyze(c.file) }, "analyze")),
      ]));
      listBox.append(table(["File", "Size", ""], rows));
    } catch (e) { listBox.append(h("div", { class: "empty" }, e.message)); }
  }
  async function doAnalyze(name) {
    analyzeBox.innerHTML = "";
    analyzeBox.append(h("div", { class: "empty" }, "analyzing " + name + " …"));
    try {
      const r = await post(`/packets/analyze/${encodeURIComponent(name)}`);
      analyzeBox.innerHTML = "";
      analyzeBox.append(h("h2", {}, "Analysis — " + r.file));
      const proto = r.protocol_hierarchy || {};
      analyzeBox.append(h("div", { class: "stat-label" }, "Protocol hierarchy"),
        h("div", { style: "margin:6px 0 12px" }, Object.entries(proto).map(([k, v]) =>
          h("span", { class: "chip", style: "margin:0 6px 6px 0" }, `${k}: ${v}`))));
      const t = r.top_talkers || [];
      analyzeBox.append(h("div", { class: "stat-label" }, "Top talkers"),
        table(["Host", "Packets", "Bytes"],
          t.map((x) => [h("td", { class: "mono" }, x.host), h("td", { class: "mono" }, x.packets), h("td", { class: "mono" }, x.bytes)])));
      const c = r.conversations || [];
      analyzeBox.append(h("div", { class: "stat-label", style: "margin-top:12px" }, "Conversations (top by bytes)"),
        c.length ? table(["Src", "Dst", "Proto", "Pkts", "Bytes", "Dur (s)"],
          c.map((x) => [h("td", { class: "mono" }, x.src), h("td", { class: "mono" }, x.dst), h("td", {}, x.proto),
            h("td", { class: "mono" }, x.packets), h("td", { class: "mono" }, x.bytes), h("td", { class: "mono" }, x.duration_s)]))
          : h("div", { class: "empty" }, "no conversations"));
      if ((r.errors || []).length) analyzeBox.append(h("div", { class: "note" }, r.errors.join("; ")));
    } catch (e) { analyzeBox.innerHTML = ""; analyzeBox.append(h("div", { class: "empty" }, e.message)); }
  }
  refreshList();
}
registerView("packets", viewPackets);

// ===========================================================================
// VIRTUAL MACHINES
// ===========================================================================
async function viewVMs(el) {
  head(el, "Virtual Machines");
  const caps = h("div", { class: "panel" });
  el.append(caps);
  const list = h("div", { class: "panel" });
  el.append(list);
  let status = {};
  try {
    status = await get("/vm/status");
    const caps = status.capabilities || {};
    const capEntries = Object.entries(caps).map(([k, v]) => {
      let avail, ver = "";
      if (v && typeof v === "object" && "installed" in v) { avail = v.installed; ver = v.version || ""; }
      else if (typeof v === "boolean") { avail = v; }
      else if (typeof v === "string") { avail = v ? true : false; ver = v; }
      else { avail = (v !== undefined && v !== null && v !== false && !(Array.isArray(v) && !v.length)); ver = Array.isArray(v) ? v.join(", ") : (v != null ? String(v) : ""); }
      return h("tr", {}, [
        h("td", { class: "mono" }, k),
        h("td", {}, statusBadge(avail ? "up" : "down")),
        h("td", { class: "mono" }, ver),
      ]);
    });
    caps.append(h("h2", {}, "Host virtualisation capability"),
      capEntries.length ? table(["Component", "Available", "Version/Detail"], capEntries)
        : h("div", { class: "empty" }, "no capability data"));
    const profRows = Object.entries(status.profiles || {}).map(([k, p]) => h("tr", {}, [
      h("td", { class: "mono" }, k),
      h("td", {}, p.os),
      h("td", { class: "mono" }, p.vcpus),
      h("td", { class: "mono" }, Math.round((p.ram_mb || 0) / 1024) + " GB"),
      h("td", { class: "mono" }, (p.disk_gb || 0) + " GB"),
    ]));
    caps.append(h("div", { style: "margin-top:14px" }), h("h3", {}, "Lab profiles"),
      table(["Profile", "OS", "vCPU", "RAM", "Disk"], profRows));
  } catch (e) { caps.append(h("div", { class: "empty" }, e.message)); }
  // define + list
  list.append(h("h2", {}, "Defined lab VMs"),
    h("div", { class: "form-row" }, [
      h("select", { id: "vm-define" }, Object.keys(status.profiles || {}).map((k) => h("option", {}, k))),
      h("div", { style: "display:flex;align-items:flex-end" },
        h("button", { class: "btn", onclick: defineVm }, "Define profile")),
    ]));
  const vmTable = h("div", { style: "margin-top:12px" });
  list.append(vmTable);
  async function defineVm() {
    const name = document.getElementById("vm-define").value;
    try { const r = await post("/vm/define?name=" + encodeURIComponent(name)); toast("defined " + name, "ok"); refreshVmList(); }
    catch (e) { toast("define: " + e.message, "err"); }
  }
  async function refreshVmList() {
    vmTable.innerHTML = "";
    try {
      const s = await get("/vm/status");
      const vms = s.vms || [];
      if (!vms.length) { vmTable.append(h("div", { class: "empty" }, "No VMs defined. Use 'Define profile' above.")); return; }
      const rows = vms.map((v) => h("tr", {}, [
        h("td", { class: "mono" }, v.name),
        h("td", {}, v.os),
        h("td", {}, statusBadge(v.status)),
        h("td", { class: "mono" }, v.network || ""),
        h("td", {}, [
          h("button", { class: "btn btn-ghost", onclick: () => startVm(v.name) }, "start"),
          " ",
          h("button", { class: "btn btn-ghost", onclick: () => stopVm(v.name) }, "stop"),
        ]),
      ]));
      vmTable.append(table(["Name", "OS", "Status", "Network", ""], rows));
    } catch (e) { vmTable.append(h("div", { class: "empty" }, e.message)); }
  }
  async function startVm(name) {
    try { const r = await post("/vm/start", { name, image: name + ".qcow2" });
      toast(r.started ? "started " + name : "not started: " + (r.reason || ""), r.started ? "ok" : "err"); refreshVmList(); }
    catch (e) { toast("start: " + e.message, "err"); }
  }
  async function stopVm(name) {
    try { await post("/vm/stop?name=" + encodeURIComponent(name)); toast("stopped " + name, "ok"); refreshVmList(); }
    catch (e) { toast("stop: " + e.message, "err"); }
  }
  refreshVmList();
}
registerView("vms", viewVMs);

// ===========================================================================
// TOOL MANAGER
// ===========================================================================
async function viewTools(el) {
  head(el, "Tool Manager");
  el.append(h("div", { class: "note" },
    "Installed security-tool inventory. Tools are detected, never auto-installed without approval."));
  el.append(h("div", { style: "margin-bottom:14px" }, [
    h("button", { class: "btn", onclick: rescan }, "↻ Rescan host tools")]),
  );
  const out = h("div");
  el.append(out);
  async function rescan() {
    try { const r = await post("/system/tools/rescan"); toast("rescan: " + r.installed + "/" + r.scanned + " installed", "ok"); load(); }
    catch (e) { toast("rescan: " + e.message, "err"); }
  }
  async function load() {
    out.innerHTML = "";
    try {
      const t = await get("/system/tools");
      const rows = Object.values(t.by_category || {}).flat().map((x) => h("tr", {}, [
        h("td", { class: "mono" }, x.name),
        h("td", {}, x.category),
        h("td", {}, statusBadge(x.installed ? "up" : "down")),
        h("td", { class: "mono" }, x.version || ""),
        h("td", { class: "mono" }, x.gpu_accel ? "GPU" : ""),
      ]));
      out.append(h("div", { class: "card", style: "margin-bottom:14px" }, [
        h("div", { class: "stat" }, t.installed + " / " + t.total),
        h("div", { class: "stat-label" }, "Tools installed / tracked")]),
        rows.length ? table(["Tool", "Category", "Status", "Version", "GPU"], rows)
          : h("div", { class: "empty" }, "no tool data"));
    } catch (e) { out.append(h("div", { class: "empty" }, e.message)); }
  }
  load();
}
registerView("tools", viewTools);

// ===========================================================================
// REPORTS
// ===========================================================================
async function viewReports(el) {
  head(el, "Reports");
  el.append(h("div", { class: "panel" }, [
    h("h2", {}, "Generate report"),
    h("div", { class: "form-row" }, [
      h("select", { id: "r-kind" }, ["system", "network", "web", "linux", "vuln", "tools"].map((k) => h("option", {}, k))),
      h("div", { style: "display:flex;align-items:flex-end" },
        h("button", { class: "btn btn-primary", onclick: gen }, "Generate")),
    ]),
  ]));
  const list = h("div", { class: "panel" });
  el.append(list);
  async function gen() {
    const kind = document.getElementById("r-kind").value;
    try { const r = await post("/reports/generate?kind=" + kind); toast("report " + r.file, "ok"); load(); }
    catch (e) { toast("generate: " + e.message, "err"); }
  }
  async function load() {
    list.innerHTML = "";
    list.append(h("h2", {}, "Generated reports"));
    try {
      const { reports } = await get("/reports");
      if (!reports.length) { list.append(h("div", { class: "empty" }, "No reports yet.")); return; }
      const rows = reports.map((r) => h("tr", {}, [
        h("td", { class: "mono" }, r.file),
        h("td", { class: "mono" }, fmtBytes(r.size)),
        h("td", {}, h("a", { href: "/api/reports/" + r.file, target: "_blank" }, "open")),
      ]));
      list.append(table(["File", "Size", ""], rows));
    } catch (e) { list.append(h("div", { class: "empty" }, e.message)); }
  }
  load();
}
registerView("reports", viewReports);

// ===========================================================================
// SETTINGS
// ===========================================================================
async function viewSettings(el) {
  head(el, "Settings");
  const form = h("div", { class: "panel" });
  el.append(form);
  form.append(h("h2", {}, "Runtime settings"));
  const s = h("div", { style: "margin-top:8px" });
  form.append(s);
  form.append(h("div", { style: "margin-top:12px" }, [
    h("button", { class: "btn btn-primary", onclick: save }, "Save"),
    " ", h("button", { class: "btn", onclick: () => viewSettings(el) }, "Reset")]),
  );
  let cur = {};
  try { cur = await get("/system/settings"); } catch (e) { toast("settings: " + e.message, "err"); }
  const FIELDS = [
    ["host", "text"], ["port", "number"],
    ["ai_default_model", "text"], ["ai_endpoint", "text"],
    ["worker_cpu_percent_max", "number"], ["worker_ram_mb_max", "number"],
    ["task_tick_interval", "number"], ["max_vms_concurrent", "number"],
    ["allowed_cidrs", "text"],
  ];
  for (const [key, type] of FIELDS) {
    if (cur[key] === undefined) continue;
    const val = Array.isArray(cur[key]) ? cur[key].join(", ") : String(cur[key]);
    form.append(h("label", {}, key),
      h("input", { id: "s-" + key, type, value: val }));
  }
  async function save() {
    const body = {};
    for (const [key] of FIELDS) {
      const inp = document.getElementById("s-" + key);
      if (!inp) continue;
      if (key === "allowed_cidrs") body[key] = inp.value.split(",").map((x) => x.trim()).filter(Boolean);
      else if (["port", "worker_cpu_percent_max", "worker_ram_mb_max", "task_tick_interval", "max_vms_concurrent"].includes(key)) body[key] = parseInt(inp.value, 10);
      else body[key] = inp.value;
    }
    try { await put("/system/settings", body); toast("settings saved (restart to fully apply)", "ok"); }
    catch (e) { toast("save: " + e.message, "err"); }
  }

  // =========================================================================
  // RISKY OPTIONS (hidden by default — collapsed section at the bottom)
  // =========================================================================
  const risky = h("details", { class: "risky-options", style: "margin-top:28px" }, [
    h("summary", { style: "cursor:pointer;font-weight:600;color:var(--err)" },
      "Risky options (hidden — expand to manage)"),
  ]);
  el.append(risky);
  risky.append(buildPublicModeGate());
}

// --- Public Hacking Mode gate (server-enforced consent: attest -> 1 min -> token) ---
async function buildPublicModeGate() {
  const panel = h("div", { class: "panel", style: "border-color:var(--crimson);margin-top:12px" });
  panel.append(h("h2", {}, "Public Hacking Mode — open internet"));
  panel.append(h("div", { class: "note", style: "border-left:3px solid var(--err);padding-left:10px;margin-bottom:10px" },
    "RISKY OPTION. Activating this LIFTS THE SCOPE GATE: every tool in NACHTKLAUE may " +
    "then target public IPs and hostnames on the open internet — attack public " +
    "websites and systems, not only the local lab network. Your machine needs " +
    "internet access, real packets are sent to third parties, and anything you " +
    "point at is a real system you must be authorised to test. Own risk, at your " +
    "own responsibility. Enabling requires reading the disclaimer, typing the " +
    "attestation phrase, and waiting a mandatory 1 minute — enforced on the " +
    "server, not just in this UI."));
  const statusLine = h("div", { class: "note", style: "margin-bottom:10px" }, "loading status…");
  panel.append(statusLine);
  const body = h("div");
  panel.append(body);
  try {
    const [status, d] = await Promise.all([
      getPublicModeStatus(), getPublicModeDisclaimer(),
    ]);
    renderPublicModeBody(body, statusLine, status, d);
  } catch (e) {
    statusLine.textContent = "public-mode status: " + e.message;
  }
  return panel;
}

function renderPublicModeBody(body, statusLine, status, d) {
  body.innerHTML = "";
  statusLine.textContent = status.active
    ? "STATE: ACTIVE — scope gate is LIFTED. Public targets are accepted by every tool. (Dashboard binding unchanged.)"
    : "STATE: OFF — scope gate active (lab-only: loopback + RFC1918 + allowlist).";
  statusLine.style.color = status.active ? "var(--err)" : "var(--text-dim)";
  if (status.active) {
    body.append(h("div", { class: "note", style: "margin-bottom:10px" },
      "Safety invariants: " + Object.entries(status.safety || {})
        .map(([k, v]) => `${k}: ${v}`).join("   ·   ")));
    body.append(h("button", {
      class: "btn btn-danger",
      onclick: async () => {
        try {
          const r = await deactivatePublicMode();
          toast("Public Hacking Mode deactivated — scope gate restored", "ok");
          renderPublicModeBody(body, statusLine, r, d);
        } catch (e) { toast("deactivate: " + e.message, "err"); }
      },
    }, "Deactivate Public Hacking Mode"));
    return;
  }
  // OFF -> show disclaimer + attestation flow
  body.append(
    h("div", { class: "note", style: "font-size:12.5px;color:var(--text-dim);line-height:1.7;white-space:pre-wrap;margin:8px 0" },
      d.text),
  );
  const phraseIn = h("input", {
    id: "pm-phrase", type: "text",
    placeholder: "type the attestation phrase shown above (case-sensitive)",
  });
  const btn = h("button", { class: "btn btn-danger", onclick: doArmAndActivate },
    "I accept the risk — arm & activate");
  const log = h("div", { class: "note", style: "margin-top:10px" }, "");
  body.append(
    h("div", { style: "display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap" }, [
      h("div", { style: "flex:1;min-width:280px" }, [
        h("label", {}, "Attestation (server-verified, not cosmetic)"), phraseIn]),
      btn,
    ]),
    log,
  );

  async function doArmAndActivate() {
    btn.disabled = true;
    log.textContent = "";
    try {
      // step 1: arm (phrase + version verified on the server)
      log.textContent = "arming (attestation checked server-side)…";
      const arm = await armPublicMode(phraseIn.value.trim(), d.disclaimer_version);
      // step 2: honour the MANDATORY 1-minute wait. Server-authoritative:
      // use wait_until_utc from the arm response; fall back to a local floor.
      const now = Date.now();
      let target = Date.parse(arm.wait_until_utc || "");
      if (isNaN(target)) target = now + (arm.countdown_seconds || 60) * 1000;
      const floor = now + (arm.countdown_seconds || 60) * 1000;
      const endAt = Math.max(target, floor);
      await new Promise((resolve) => {
        const tick = () => {
          const rem = Math.max(0, endAt - Date.now());
          const s = Math.ceil(rem / 1000);
          log.textContent = "armed — mandatory wait (server-enforced): " + s + " s remaining…";
          if (rem <= 0) resolve(); else setTimeout(tick, 250);
        };
        tick();
      });
      // step 3: activate with the one-shot token
      log.textContent = "wait complete — activating Public Hacking Mode…";
      const r = await activatePublicMode(arm.token);
      toast("Public Hacking Mode ACTIVATED — scope gate lifted (own risk)", "err");
      renderPublicModeBody(body, statusLine, r, d);
    } catch (e) {
      log.textContent = "blocked: " + e.message +
        "  (the phrase, the version and the 1-minute wait are all enforced server-side)";
      btn.disabled = false;
    }
  }
}
registerView("settings", viewSettings);

// ===========================================================================
// MALWARE LAB — confined, offline malware functionality (synthetic only)
// ===========================================================================
async function viewMalwareLab(el) {
  head(el, "Malware Lab (Confined)");
  el.append(h("div", { class: "note" },
    "Genuinely functional malware behaviours — self-propagating worm, ransomware " +
    "(reversible AES-256-GCM), credential theft, keylogger/spyware and a botnet C2 — " +
    "operating STRICTLY on synthetic data inside the sandbox. Nothing touches the host, " +
    "the network or any third-party system; the botnet C2 binds to loopback only."));

  // capabilities + safety
  const capPanel = h("div", { class: "panel" });
  el.append(capPanel);
  let caps = [];
  let safety = {};
  try {
    const r = await get("/malware-lab/capabilities");
    caps = Array.isArray(r.capabilities) ? r.capabilities : [];
    safety = r.safety || {};
    capPanel.append(h("h2", {}, "Capabilities"),
      caps.length ? h("table", {}, [
        h("tr", {}, [h("th", {}, "Key"), h("th", {}, "Name"), h("th", {}, "Summary")]),
        ...caps.map((c) => h("tr", {}, [
          h("td", { class: "mono" }, c.key), h("td", {}, c.name), h("td", {}, c.summary)]))
      ]) : h("div", { class: "empty" }, "no capabilities"));
    capPanel.append(h("div", { class: "note", style: "margin-top:10px" },
      "Safety invariants: " + Object.entries(safety).map(([k, v]) => `${k}=${v}`).join("  ·  ")));
  } catch (e) { capPanel.append(h("div", { class: "empty" }, e.message)); }

  // run form
  const form = h("div", { class: "panel" });
  el.append(form);
  form.append(h("h2", {}, "Run capability"));
  form.append(
    h("label", {}, "Capability"),
    h("select", { id: "ml-kind" },
      [...caps.map((c) => c.key), "all"].map((k) => h("option", {}, k))),
    h("label", {}, "Seed (optional)"),
    h("input", { id: "ml-seed", type: "number", placeholder: "e.g. 42" }),
    h("div", { style: "margin-top:10px" }, [
      h("button", { class: "btn btn-primary", onclick: doRun }, "Run (confined, offline)"),
    ]));
  const out = h("div", { class: "panel" });
  el.append(out);

  async function doRun() {
    const kind = document.getElementById("ml-kind").value || "all";
    const seedRaw = document.getElementById("ml-seed").value.trim();
    out.innerHTML = "";
    out.append(h("div", { class: "empty" }, "running " + kind + " in the sandbox …"));
    try {
      const body = { kind };
      if (seedRaw !== "") body.seed = parseInt(seedRaw, 10);
      const r = await post("/malware-lab/run", body);
      out.innerHTML = "";
      const cap = r.capability || kind;
      out.append(h("h2", {}, `Result — ${cap}`));
      if (r.safety) {
        out.append(h("div", { class: "note" },
          "Confined: " + Object.entries(r.safety).map(([k, v]) => `${k}=${v}`).join("  ·  ")));
      }
      out.append(pre(r));
      const sid = r.scan_id;
      if (sid) toast(`run recorded (${cap})`, "ok");
      loadRuns();
    } catch (e) {
      out.innerHTML = "";
      out.append(h("div", { class: "empty" }, "run: " + e.message));
    }
  }

  // run history
  const histPanel = h("div", { class: "panel" });
  el.append(histPanel);
  histPanel.append(h("h2", {}, "Run history"));
  const histBox = h("div");
  histPanel.append(histBox);
  async function loadRuns() {
    histBox.innerHTML = "";
    try {
      const { runs } = await get("/malware-lab/runs?limit=15");
      if (!runs.length) { histBox.append(h("div", { class: "empty" }, "no runs yet")); return; }
      const rows = runs.map((r) => {
        const d = r.data || {};
        const key = (r.kind || "").replace("malware_lab_", "") || "—";
        const metric = (d.nodes_infected != null ? `nodes ${d.nodes_infected}`
          : d.files_encrypted != null ? `files ${d.files_encrypted}`
          : d.credentials_harvested != null ? `creds ${d.credentials_harvested}`
          : d.total_keys != null ? `keys ${d.total_keys}`
          : d.bots_connected != null ? `bots ${d.bots_connected}` : "—");
        return h("tr", {}, [
          h("td", { class: "mono" }, (r.started_at || "").slice(5, 19)),
          h("td", { class: "mono" }, key),
          h("td", { class: "mono" }, metric),
          h("td", {}, statusBadge(r.status)),
        ]);
      });
      histBox.append(table(["Started", "Kind", "Metric", "Status"], rows));
    } catch { /* none yet */ }
  }
  loadRuns();
}
registerView("malwarelab", viewMalwareLab);

// ===========================================================================
// MALWARE LAB — REAL-WORLD mode (own-risk, local + offline, project-confined)
//
// A distinct, clearly-flagged mode that runs the SAME capabilities against
// REAL local project files (and real local processes for the botnet) instead
// of synthetic data. It is hard-confined to the project directory, offline,
// and reversible where it writes. Access requires a SERVER-SIDE consent gate:
//   1. read the exact disclaimer
//   2. attest the phrase (POST /arm) -> one-shot token
//   3. wait the REAL 10 s countdown (enforced on the backend, mirrored here)
//   4. POST /run with the token (consumed; no replay)
// The UI can display the countdown, but a forged UI that skips it is still
// rejected by the backend — the gate is not cosmetic.
// ===========================================================================
async function viewMalwareLabRealWorld(el) {
  head(el, "Malware Lab — REAL-WORLD (own risk)");
  el.append(h("div", { class: "note", style: "border-left:3px solid var(--err);padding-left:10px" },
    "REAL-WORLD mode runs these behaviours against REAL local files inside the " +
    "project (and real local processes for the botnet). It is local-only, " +
    "offline-only, hard-confined to the project directory, and reversible. " +
    "Nothing leaves this machine. By running it you accept responsibility for " +
    "what it reads and writes — at YOUR OWN RISK."));

  let d = null;
  const gate = h("div", { class: "panel", style: "border-color:var(--crimson)" });
  el.append(gate);
  try {
    d = await get("/malware-lab/real-world/disclaimer");
    gate.append(
      h("h2", {}, "Consent gate (server-side, 3 steps)"),
      h("div", { class: "note", style: "font-size:12.5px;color:var(--text-dim);line-height:1.7;white-space:pre-wrap;margin:8px 0" }, d.text),
    );
  } catch (e) { gate.append(h("div", { class: "empty" }, "disclaimer: " + e.message)); }

  // capabilities + per-capability options
  let rwCaps = [];
  let rwSafety = {};
  const capPanel = h("div", { class: "panel" });
  el.append(capPanel);
  try {
    const r = await get("/malware-lab/real-world/capabilities");
    rwCaps = Array.isArray(r.capabilities) ? r.capabilities : [];
    rwSafety = r.safety || {};
    capPanel.append(h("h2", {}, "Real-world capabilities"),
      rwCaps.length ? h("table", {}, [
        h("tr", {}, [h("th", {}, "Key"), h("th", {}, "Name"), h("th", {}, "Summary")]),
        ...rwCaps.map((c) => h("tr", {}, [
          h("td", { class: "mono" }, c.key), h("td", {}, c.name), h("td", {}, c.summary)]))
      ]) : h("div", { class: "empty" }, "no capabilities"));
    capPanel.append(h("div", { class: "note", style: "margin-top:10px" },
      "Safety invariants: " + Object.entries(rwSafety).map(([k, v]) => `${k}=${v}`).join("  ·  ")));
  } catch (e) { capPanel.append(h("div", { class: "empty" }, e.message)); }

  // run form (consent-gated)
  const form = h("div", { class: "panel" });
  el.append(form);
  form.append(h("h2", {}, "Run real-world capability"));
  const capSel = h("select", { id: "mlr-kind" }, rwCaps.map((c) => h("option", {}, c.key)));
  form.append(h("label", {}, "Capability"), capSel);

  // per-capability optional parameters (shown when the selected kind needs them)
  const optTarget = h("div", { id: "mlr-opt-target", style: "display:none" }, [
    h("label", {}, "Target directory (inside the project, optional)"),
    h("input", { id: "mlr-target", placeholder: "e.g. data/samples  (credsteal / spyware are read-only)" })]);
  const optFiles = h("div", { id: "mlr-opt-files", style: "display:none" }, [
    h("label", {}, "Files to encrypt (then restored)"),
    h("input", { id: "mlr-nfiles", type: "number", value: "5", min: "1", max: "64" })]);
  const optBots = h("div", { id: "mlr-opt-bots", style: "display:none" }, [
    h("label", {}, "Real bot processes to spawn (loopback C2)"),
    h("input", { id: "mlr-nbots", type: "number", value: "4", min: "1", max: "32" })]);
  const optWorm = h("div", { id: "mlr-opt-worm", style: "display:none" }, [
    h("label", {}, "Max files to replicate"),
    h("input", { id: "mlr-maxfiles", type: "number", value: "40", min: "1", max: "64" })]);
  form.append(optTarget, optFiles, optBots, optWorm);

  function syncOpts() {
    const k = capSel.value;
    optTarget.style.display = (k === "credsteal" || k === "spyware") ? "" : "none";
    optFiles.style.display = (k === "ransomware") ? "" : "none";
    optBots.style.display = (k === "botnet") ? "" : "none";
    optWorm.style.display = (k === "worm") ? "" : "none";
  }
  capSel.addEventListener("change", syncOpts);
  syncOpts();

  const phraseIn = h("input", { id: "mlr-phrase", type: "password",
    placeholder: "type the attestation phrase shown above" });
  const gateBtn = h("button", { class: "btn btn-danger", onclick: doRunRW }, "I accept — arm & run");
  const statusLine = h("div", { id: "mlr-status", class: "note", style: "margin-top:10px" }, "");
  form.append(
    h("div", { class: "hr" }),
    h("div", { style: "display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap" }, [
      h("div", { style: "flex:1;min-width:240px" }, [
        h("label", {}, "Attestation (server-verified, not cosmetic)"),
        phraseIn]),
      gateBtn,
    ]),
    statusLine,
  );
  const out = h("div", { class: "panel" });
  el.append(out);

  // honour the SERVER countdown: wait until wait_until_utc (and a local floor)
  function waitUntilMs(waitUntilUtc, floorMs) {
    const now = Date.now();
    let target = Date.parse(waitUntilUtc || "");
    if (isNaN(target)) target = now + floorMs;
    const floor = now + floorMs;
    return Math.max(0, Math.max(target, floor) - now);
  }

  async function doRunRW() {
    if (!d) { toast("disclaimer not loaded — cannot attest", "err"); return; }
    const kind = capSel.value;
    gateBtn.disabled = true;
    statusLine.textContent = "arming real-world mode …";
    let token = null, waitMs = 0;
    try {
      const arm = await post("/malware-lab/real-world/arm",
        { phrase: phraseIn.value, disclaimer_version: d.disclaimer_version });
      token = arm.token;
      waitMs = waitUntilMs(arm.wait_until_utc, (arm.countdown_seconds || 10) * 1000);
    } catch (e) {
      gateBtn.disabled = false;
      statusLine.textContent = "arm failed: " + e.message +
        "  (the phrase and version are checked on the server)";
      return;
    }
    // live server-authoritative countdown
    const endAt = Date.now() + waitMs;
    statusLine.textContent = "armed — real-world countdown (server-enforced):";
    await new Promise((resolve) => {
      const tick = () => {
        const rem = Math.max(0, endAt - Date.now());
        const s = Math.ceil(rem / 1000);
        statusLine.textContent = "armed — running in " + s + " s (server enforces this gate)…";
        if (rem <= 0) resolve(); else setTimeout(tick, 200);
      };
      tick();
    });
    statusLine.textContent = "countdown done — dispatching " + kind + " (own risk)…";
    const body = { kind, token };
    if (kind === "ransomware") body.n_files = parseInt(document.getElementById("mlr-nfiles").value, 10) || 5;
    if (kind === "botnet") body.n_bots = parseInt(document.getElementById("mlr-nbots").value, 10) || 4;
    if (kind === "worm") body.max_files = parseInt(document.getElementById("mlr-maxfiles").value, 10) || 40;
    if (kind === "credsteal" || kind === "spyware") {
      const td = document.getElementById("mlr-target").value.trim();
      if (td) body.target_dir = td;
    }
    try {
      const r = await post("/malware-lab/real-world/run", body);
      out.innerHTML = "";
      out.append(h("h2", {}, "REAL-WORLD result — " + (r.capability || kind)),
        h("div", { class: "note", style: "color:var(--err);margin-bottom:8px" },
          "mode=" + (r.mode || "real_world") + "  ·  risk: " + (r.risk || "USER'S OWN RISK")),
        r.safety ? h("div", { class: "note", style: "margin-bottom:8px" },
          "safety: " + Object.entries(r.safety).map(([k, v]) => `${k}=${v}`).join("  ·  ")) : null,
        pre(r));
      if (r.scan_id) toast("real-world run recorded (" + kind + ")", "ok");
      statusLine.textContent = "done (" + kind + ") — token consumed; re-arm to run again.";
      loadRuns();
    } catch (e) {
      out.innerHTML = "";
      out.append(h("div", { class: "empty" }, "run: " + e.message));
      statusLine.textContent = "run blocked/failed: " + e.message;
    } finally {
      gateBtn.disabled = false;
    }
  }

  // shared run history (both modes record rows)
  const histPanel = h("div", { class: "panel" });
  el.append(histPanel);
  histPanel.append(h("h2", {}, "Run history (all lab runs)"));
  const histBox = h("div");
  histPanel.append(histBox);
  async function loadRuns() {
    histBox.innerHTML = "";
    try {
      const { runs } = await get("/malware-lab/runs?limit=15");
      if (!runs.length) { histBox.append(h("div", { class: "empty" }, "no runs yet")); return; }
      const rows = runs.map((r) => {
        const d2 = r.data || {};
        const key = (r.kind || "").replace("malware_lab_", "").replace(/^rw_/, "RW·");
        const metric = (d2.nodes_infected != null ? `nodes ${d2.nodes_infected}`
          : d2.files_encrypted != null ? `files ${d2.files_encrypted}`
          : d2.credentials_harvested != null ? `creds ${d2.credentials_harvested}`
          : d2.total_keys != null ? `keys ${d2.total_keys}`
          : d2.bots_connected != null ? `bots ${d2.bots_connected}`
          : d2.dirs_infected != null ? `dirs ${d2.dirs_infected}` : "—");
        return h("tr", {}, [
          h("td", { class: "mono" }, (r.started_at || "").slice(5, 19)),
          h("td", { class: "mono" }, key),
          h("td", { class: "mono" }, metric),
          h("td", {}, statusBadge(r.status)),
        ]);
      });
      histBox.append(table(["Started", "Kind", "Metric", "Status"], rows));
    } catch { /* none yet */ }
  }
  loadRuns();
}
registerView("malwarelabrw", viewMalwareLabRealWorld);

// ===========================================================================
// MALICIOUS CODE — genuinely offensive behaviours (own risk)
// Real, functional implementations. Default scope local/in-process/loopback.
// Public (internet-facing) capabilities are double-gated: this consent flow
// AND the platform PUBLIC HACKING MODE. The consent gate (one-shot token +
// cooldown) is enforced server-side; the UI only displays the disclaimer,
// performs the attestation, honours the countdown, and returns the token.
// ===========================================================================
async function viewMaliciousCode(el) {
  el.append(h("div", { class: "section-head" }, [h("h1", {}, "Malicious Code — Offensive (own risk)")]));
  el.append(h("div", { class: "note", style: "border-left:3px solid var(--crimson);padding-left:10px" },
    "Genuinely functional offensive capabilities (real encryption, real file " +
    "replication, real PE surgery, real loopback C2/phishing, real in-process " +
    "exploitation, real bounded floods). Default scope is LOCAL / in-process / " +
    "LOOPBACK. Public (internet-facing) capabilities are additionally gated by " +
    "the platform PUBLIC HACKING MODE — without it, public targets are rejected " +
    "by the scope gate (403). By running any of these you accept full " +
    "responsibility — at YOUR OWN RISK."));

  // ---- consent gate (server-side, 3 steps) --------------------------------
  let d = null;
  const gate = h("div", { class: "panel", style: "border-color:var(--crimson)" });
  el.append(gate);
  try {
    d = await getMaliciousDisclaimer();
    gate.append(
      h("h2", {}, "Consent gate (server-side, 3 steps)"),
      h("div", { class: "note", style: "font-size:12.5px;color:var(--text-dim);line-height:1.7;white-space:pre-wrap;margin:8px 0" }, d.text));
    gate.append(h("div", { class: "note", style: "margin-top:6px" },
      "Attestation phrase: " + esc(d.phrase) + "   ·   mandatory wait: " +
      d.cooldown_seconds + " s (server-enforced, not cosmetic)   ·   " +
      "public targets need PUBLIC HACKING MODE: " +
      (d.public_mode_active ? "ACTIVE" : "inactive")));
  } catch (e) { gate.append(h("div", { class: "empty" }, "disclaimer: " + e.message)); }

  // ---- capabilities -------------------------------------------------------
  let caps = [];
  const capPanel = h("div", { class: "panel" });
  el.append(capPanel);
  try {
    const r = await getMaliciousCapabilities();
    caps = Array.isArray(r.capabilities) ? r.capabilities : [];
    const rows = caps.map((c) => {
      const pub = c.scope === "PUBLIC-MODE";
      return [
        h("td", { class: "mono" }, c.key),
        h("td", {}, c.name),
        h("td", {}, c.family),
        h("td", {}, h("span", { class: "tag", style: pub ? "color:var(--warn);border-color:var(--warn)" : "" },
          c.scope)),
        h("td", {}, c.summary),
      ];
    });
    capPanel.append(h("h2", {}, "Offensive capabilities"),
      caps.length ? h("table", {}, [
        h("tr", {}, [h("th", {}, "Key"), h("th", {}, "Name"), h("th", {}, "Family"),
                    h("th", {}, "Scope"), h("th", {}, "Summary")]),
        ...rows]) : h("div", { class: "empty" }, "no capabilities"));
    capPanel.append(h("div", { class: "note", style: "margin-top:10px" },
      "PUBLIC-MODE capabilities require the operator to enable PUBLIC HACKING " +
      "MODE (Settings → Risky options). Everything else is local / in-process / " +
      "loopback."));
  } catch (e) { capPanel.append(h("div", { class: "empty" }, e.message)); }

  // ---- run form (consent-gated) -------------------------------------------
  const form = h("div", { class: "panel" });
  el.append(form);
  form.append(h("h2", {}, "Run offensive capability"));
  const capSel = h("select", { id: "mc-cap" }, caps.map((c) =>
    h("option", { value: c.key }, (c.scope === "PUBLIC-MODE" ? "[PUBLIC] " : "") + c.key + " — " + c.name)));
  form.append(h("label", {}, "Capability"), capSel);

  // per-capability optional parameters (shown only when relevant)
  const pub = (k) => k === "public_target" || k === "exploit_public" ||
                     k === "ddos_public" || k === "phishing_public" ||
                     k === "password_spray" || k === "ssh_bruteforce";
  const optTarget = h("div", { id: "mc-opt-target", style: "display:none" }, [
    h("label", {}, "Public target host (e.g. 93.184.216.34 or example.com)"),
    h("input", { id: "mc-target", placeholder: "public host or IP (PUBLIC mode required)" })]);
  const optPort = h("div", { id: "mc-opt-port", style: "display:none" }, [
    h("label", {}, "Port"),
    h("input", { id: "mc-port", type: "number", value: "80", min: "1", max: "65535" })]);
  const optDur = h("div", { id: "mc-opt-dur", style: "display:none" }, [
    h("label", {}, "Duration (s)"),
    h("input", { id: "mc-dur", type: "number", value: "2", min: "0.1", max: "30" })]);
  const optRps = h("div", { id: "mc-opt-rps", style: "display:none" }, [
    h("label", {}, "Rate (packets/s)"),
    h("input", { id: "mc-rps", type: "number", value: "5000", min: "1", max: "200000" })]);
  const optExploit = h("div", { id: "mc-opt-exploit", style: "display:none" }, [
    h("label", {}, "Exploit type"),
    h("select", { id: "mc-exploit" }, [
      h("option", { value: "path_traversal" }, "path_traversal"),
      h("option", { value: "sqli" }, "sqli")])]);
  const optService = h("div", { id: "mc-opt-service", style: "display:none" }, [
    h("label", {}, "Phish target service"),
    h("select", { id: "mc-service" }, [
      h("option", { value: "generic" }, "generic"),
      h("option", { value: "github" }, "github"),
      h("option", { value: "office365" }, "office365"),
      h("option", { value: "bank" }, "bank")])]);
  const optFiles = h("div", { id: "mc-opt-files", style: "display:none" }, [
    h("label", {}, "Files to encrypt (then restored)"),
    h("input", { id: "mc-nfiles", type: "number", value: "5", min: "1", max: "64" })]);
  const optTargetDir = h("div", { id: "mc-opt-targdir", style: "display:none" }, [
    h("label", {}, "Target directory (inside the project)"),
    h("input", { id: "mc-targdir", placeholder: "data/malicious_code/... (default: auto)" })]);
  const optBots = h("div", { id: "mc-opt-bots", style: "display:none" }, [
    h("label", {}, "Bot processes (loopback C2)"),
    h("input", { id: "mc-nbots", type: "number", value: "3", min: "1", max: "16" })]);
  const optCommand = h("div", { id: "mc-opt-command", style: "display:none" }, [
    h("label", {}, "Shell command to run (loopback reverse shell)"),
    h("input", { id: "mc-command", value: "id; id -u", placeholder: "e.g. id; id -u" })]);
  const optTunnelMsg = h("div", { id: "mc-opt-tunnelmsg", style: "display:none" }, [
    h("label", {}, "Payload to tunnel (DNS tunnel round-trip)"),
    h("input", { id: "mc-tunnelmsg", value: "NK-EXFIL-SECRET", placeholder: "text to encode/transmit/decode" })]);
  const optKeystroke = h("div", { id: "mc-opt-keystroke", style: "display:none" }, [
    h("label", {}, "Credential to 'type' (PTY keylogger capture)"),
    h("input", { id: "mc-keystroke", value: "hunter2-secret-pass", placeholder: "credential string" })]);
  const optUsers = h("div", { id: "mc-opt-users", style: "display:none" }, [
    h("label", {}, "Usernames (comma-separated)"),
    h("input", { id: "mc-users", value: "root,admin", placeholder: "root,admin,user" })]);
  const optPasses = h("div", { id: "mc-opt-passes", style: "display:none" }, [
    h("label", {}, "Passwords (comma-separated)"),
    h("input", { id: "mc-passes", value: "password,admin,root", placeholder: "password,admin,root" })]);
  form.append(optTarget, optPort, optDur, optRps, optExploit, optService,
              optFiles, optTargetDir, optBots, optCommand, optTunnelMsg,
              optKeystroke, optUsers, optPasses);

  function syncOpts() {
    const k = capSel.value;
    optTarget.style.display = pub(k) ? "" : "none";
    optPort.style.display = (k === "ddos_public" || k === "ssh_bruteforce") ? "" : "none";
    optDur.style.display = (k === "ddos" || k === "ddos_public" || k === "phishing" ||
                            k === "phishing_public" || k === "cryptojacker") ? "" : "none";
    optRps.style.display = (k === "ddos" || k === "ddos_public") ? "" : "none";
    optExploit.style.display = (k === "exploit" || k === "exploit_public") ? "" : "none";
    optService.style.display = (k === "phishing" || k === "phishing_public") ? "" : "none";
    optFiles.style.display = (k === "ransomware") ? "" : "none";
    optTargetDir.style.display = (k === "ransomware" || k === "worm" ||
                                  k === "wiper" || k === "virus" ||
                                  k === "log_wipe") ? "" : "none";
    optBots.style.display = (k === "botnet") ? "" : "none";
    optCommand.style.display = (k === "reverse_shell") ? "" : "none";
    optTunnelMsg.style.display = (k === "dns_tunnel") ? "" : "none";
    optKeystroke.style.display = (k === "keylogger_capture") ? "" : "none";
    const ss = (k === "password_spray" || k === "ssh_bruteforce");
    optUsers.style.display = ss ? "" : "none";
    optPasses.style.display = ss ? "" : "none";
  }
  capSel.addEventListener("change", syncOpts);
  syncOpts();

  const phraseIn = h("input", { id: "mc-phrase", type: "password",
    placeholder: "type the attestation phrase shown above" });
  const gateBtn = h("button", { class: "btn btn-danger", onclick: doRun }, "I accept — arm & run");
  const statusLine = h("div", { id: "mc-status", class: "note", style: "margin-top:10px" }, "");
  form.append(
    h("div", { class: "hr" }),
    h("div", { style: "display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap" }, [
      h("div", { style: "flex:1;min-width:240px" }, [
        h("label", {}, "Attestation (server-verified, not cosmetic)"), phraseIn]),
      gateBtn,
    ]),
    statusLine,
  );
  const out = h("div", { class: "panel" });
  el.append(out);

  function waitUntilMs(waitUntilUtc, floorMs) {
    const now = Date.now();
    let target = Date.parse(waitUntilUtc || "");
    if (isNaN(target)) target = now + floorMs;
    return Math.max(0, Math.max(target, now + floorMs) - now);
  }

  async function doRun() {
    if (!d) { toast("disclaimer not loaded — cannot attest", "err"); return; }
    const cap = capSel.value;
    gateBtn.disabled = true;
    statusLine.textContent = "arming offensive mode …";
    let token = null, waitMs = 0;
    try {
      const arm = await armMalicious(phraseIn.value, d.disclaimer_version);
      token = arm.token;
      waitMs = waitUntilMs(arm.wait_until_utc, (arm.cooldown_seconds || 15) * 1000);
    } catch (e) {
      gateBtn.disabled = false;
      statusLine.textContent = "arm failed: " + e.message +
        "  (phrase and version are checked on the server)";
      return;
    }
    const endAt = Date.now() + waitMs;
    statusLine.textContent = "armed — offensive countdown (server-enforced):";
    await new Promise((resolve) => {
      const tick = () => {
        const rem = Math.max(0, endAt - Date.now());
        const s = Math.ceil(rem / 1000);
        statusLine.textContent = "armed — running in " + s + " s (server enforces this gate)…";
        if (rem <= 0) resolve(); else setTimeout(tick, 200);
      };
      tick();
    });
    statusLine.textContent = "countdown done — dispatching " + cap + " (own risk)…";
    const body = { capability: cap, token };
    if (pub(cap)) {
      const t = document.getElementById("mc-target").value.trim();
      if (!t) { gateBtn.disabled = false; statusLine.textContent = "public target required"; return; }
      body.target = t;
      if (cap === "ddos_public") body.port = parseInt(document.getElementById("mc-port").value, 10) || 80;
      if (cap === "ssh_bruteforce") body.port = parseInt(document.getElementById("mc-port").value, 10) || 22;
      if (cap === "password_spray" || cap === "ssh_bruteforce") {
        body.usernames = document.getElementById("mc-users").value.split(",").map(s => s.trim()).filter(Boolean);
        body.passwords = document.getElementById("mc-passes").value.split(",").map(s => s.trim()).filter(Boolean);
      }
    }
    if (cap === "reverse_shell") {
      const c = document.getElementById("mc-command").value.trim();
      if (c) body.command = c;
    }
    if (cap === "dns_tunnel") {
      const m = document.getElementById("mc-tunnelmsg").value.trim();
      if (m) body.message = m;
    }
    if (cap === "keylogger_capture") {
      const s = document.getElementById("mc-keystroke").value.trim();
      if (s) body.secret = s;
    }
    if (cap === "ddos" || cap === "ddos_public") {
      body.duration_s = parseFloat(document.getElementById("mc-dur").value) || 2;
      body.rps = parseInt(document.getElementById("mc-rps").value, 10) || 5000;
    }
    if (cap === "phishing" || cap === "phishing_public") {
      body.duration_s = parseFloat(document.getElementById("mc-dur").value) || 5;
      body.service = document.getElementById("mc-service").value;
    }
    if (cap === "exploit" || cap === "exploit_public")
      body.exploit = document.getElementById("mc-exploit").value;
    if (cap === "ransomware") {
      body.n_files = parseInt(document.getElementById("mc-nfiles").value, 10) || 5;
      const td = document.getElementById("mc-targdir").value.trim();
      if (td) body.target_dir = td;
    }
    if (["worm","wiper","virus","log_wipe"].includes(cap)) {
      const td = document.getElementById("mc-targdir").value.trim();
      if (td) body.target_dir = td;
    }
    if (cap === "botnet")
      body.n_bots = parseInt(document.getElementById("mc-nbots").value, 10) || 3;
    try {
      const r = await runMalicious(cap, token, body);
      out.innerHTML = "";
      out.append(h("h2", {}, "Result — " + (r.capability || cap)),
        h("div", { class: "note", style: "color:var(--err);margin-bottom:8px" },
          "mode=" + (r.mode || "offensive") + "  ·  risk: " + (r.risk || "USER'S OWN RISK")),
        r.safety ? h("div", { class: "note", style: "margin-bottom:8px" },
          "safety: " + Object.entries(r.safety).map(([k, v]) => `${k}=${v}`).join("  ·  ")) : null,
        pre(r));
      if (r.scan_id) toast("offensive run recorded (" + cap + ")", "ok");
      statusLine.textContent = "done (" + cap + ") — token consumed; re-arm to run again.";
      loadRuns();
    } catch (e) {
      out.innerHTML = "";
      out.append(h("div", { class: "empty" }, "run: " + e.message));
      statusLine.textContent = "run blocked/failed: " + e.message;
    } finally {
      gateBtn.disabled = false;
    }
  }

  // ---- run history --------------------------------------------------------
  const histPanel = h("div", { class: "panel" });
  el.append(histPanel);
  histPanel.append(h("h2", {}, "Run history"));
  const histBox = h("div");
  histPanel.append(histBox);
  async function loadRuns() {
    histBox.innerHTML = "";
    try {
      const { runs } = await getMaliciousRuns(20);
      if (!runs || !runs.length) { histBox.append(h("div", { class: "empty" }, "no recorded runs yet")); return; }
      const rows = runs.map((r) => {
        const d2 = r.data || {};
        const cap = (r.kind || "").replace(/^mc_/, "");
        const metric = (d2.files_encrypted != null ? `files ${d2.files_encrypted}`
          : d2.nodes_infected != null ? `nodes ${d2.nodes_infected}`
          : d2.credentials_harvested != null ? `creds ${d2.credentials_harvested}`
          : d2.bots_connected != null ? `bots ${d2.bots_connected}`
          : d2.rows_returned != null ? `rows ${d2.rows_returned}`
          : d2.dirs_infected != null ? `dirs ${d2.dirs_infected}`
          : d2.real != null ? "real" : "—");
        return [
          h("td", { class: "mono" }, (r.started_at || r.created || "").slice(5, 19)),
          h("td", { class: "mono" }, cap),
          h("td", { class: "mono" }, metric),
          h("td", {}, statusBadge(r.status)),
        ];
      });
      histBox.append(h("table", {}, [
        h("tr", {}, [h("th", {}, "Started"), h("th", {}, "Capability"),
                    h("th", {}, "Metric"), h("th", {}, "Status")]),
        ...rows]));
    } catch { /* none yet */ }
  }
  loadRuns();
}
registerView("maliciouscode", viewMaliciousCode);

// ===========================================================================
// TRACELESS OPERATIONS — Identity Hiding and Traffic Obfuscation
// ===========================================================================
async function viewTraceless(el) {
  head(el, "Traceless Operations");

  el.append(h("div", { class: "note" }, [
    h("strong", {}, "Safety Model:"),
    " Every capability is a deterministic, offline simulation on synthetic",
    " data only. No packet is transmitted and no host state is modified.",
  ]));

  const capsPanel = h("div", { class: "panel" });
  el.append(capsPanel);
  capsPanel.append(h("h2", {}, "Capabilities"));
  const capList = (await get("/traceless/capabilities")).capabilities;
  capsPanel.append(h("div", { class: "grid grid-2" },
    capList.map(c => h("div", { class: "card" }, [
      h("div", { class: "stat-label" }, c.name),
      h("div", { style: "margin-top:6px; font-size:12px; opacity:.7" }, c.summary),
    ]))
  ));

  const ctrlPanel = h("div", { class: "panel" });
  el.append(ctrlPanel);
  ctrlPanel.append(h("h2", {}, "Control"));

  const capSelect = h("select", { id: "tl-capability" }, [
    h("option", { value: "" }, "— select capability —"),
    ...capList.map(c => h("option", { value: c.key }, c.name)),
  ]);

  const params = h("div", { style: "margin-top:12px" });
  ctrlPanel.append(
    h("label", {}, "Capability"),
    capSelect,
    params,
    h("div", { style: "margin-top:12px" }, [
      h("button", { class: "btn btn-primary", onclick: runCapability }, "Run"),
    ]),
  );

  const outPanel = h("div", { class: "panel" });
  el.append(outPanel);
  outPanel.append(h("h2", {}, "Output"));
  const outputBox = h("div", { id: "tl-output" });
  outPanel.append(outputBox);

  const histPanel = h("div", { class: "panel" });
  el.append(histPanel);
  histPanel.append(h("h2", {}, "Run History"));
  const histBox = h("div", { id: "tl-history" });
  histPanel.append(histBox);

  function num(id, fallback) {
    const v = parseInt(document.getElementById(id).value, 10);
    return Number.isFinite(v) ? v : fallback;
  }

  function updateParams() {
    const cap = capSelect.value;
    params.innerHTML = "";
    if (cap === "vpn_chain") {
      params.append(
        h("label", {}, "Hops"),
        h("input", { id: "tl-hops", type: "number", value: "3", min: "1", max: "8" }),
        h("label", {}, "Payload Size (bytes)"),
        h("input", { id: "tl-payload-size", type: "number", value: "1024", min: "64", max: "65536" }),
      );
    } else if (cap === "proxy_chain") {
      params.append(
        h("label", {}, "Proxy Count"),
        h("input", { id: "tl-proxy-count", type: "number", value: "3", min: "1", max: "10" }),
        h("label", {}, "Target URL (recorded only, never contacted)"),
        h("input", { id: "tl-target-url", type: "text", value: "https://example.com" }),
      );
    } else if (cap === "traffic_shaping") {
      params.append(
        h("label", {}, "Packets"),
        h("input", { id: "tl-packet-count", type: "number", value: "20", min: "1", max: "1000" }),
        h("label", {}, "Bandwidth Limit (kbps)"),
        h("input", { id: "tl-bandwidth", type: "number", value: "512", min: "64", max: "10000" }),
        h("label", {}, "Latency (ms)"),
        h("input", { id: "tl-latency", type: "number", value: "100", min: "10", max: "5000" }),
      );
    } else if (cap === "identity_obfuscation") {
      params.append(
        h("label", {}, "Obfuscation Level"),
        h("select", { id: "tl-obf-level" }, [
          h("option", { value: "low" }, "low"),
          h("option", { value: "medium", selected: true }, "medium"),
          h("option", { value: "high" }, "high"),
        ]),
      );
    } else if (cap === "fingerprint") {
      params.append(
        h("label", {}, "Fingerprints"),
        h("input", { id: "tl-fp-count", type: "number", value: "5", min: "1", max: "100" }),
      );
    } else if (cap === "path_diversion") {
      params.append(
        h("label", {}, "Target URL (recorded only, never contacted)"),
        h("input", { id: "tl-target", type: "text", value: "https://example.com" }),
        h("label", {}, "Diversion Points"),
        h("input", { id: "tl-div-points", type: "number", value: "3", min: "1", max: "10" }),
      );
    } else if (cap === "connection_churn") {
      params.append(
        h("label", {}, "Max Connections"),
        h("input", { id: "tl-conn-count", type: "number", value: "10", min: "1", max: "1000" }),
        h("label", {}, "Window (seconds)"),
        h("input", { id: "tl-conn-duration", type: "number", value: "5", min: "0.1", max: "3600" }),
        h("label", {}, "Churn Rate (0–1)"),
        h("input", { id: "tl-churn-rate", type: "number", value: "0.3", min: "0", max: "1", step: "0.05" }),
      );
    } else if (cap === "circuit_relay") {
      params.append(
        h("label", {}, "Target URL (recorded only, never contacted)"),
        h("input", { id: "tl-circuit-target", type: "text", value: "https://example.com" }),
        h("label", {}, "Relays"),
        h("input", { id: "tl-relay-count", type: "number", value: "3", min: "1", max: "6" }),
      );
    }
  }

  capSelect.addEventListener("change", updateParams);
  updateParams();

  async function runCapability() {
    const cap = capSelect.value;
    if (!cap) { toast("Select a capability", "err"); return; }
    const output = document.getElementById("tl-output");
    output.innerHTML = "";
    output.append(h("div", { class: "empty" }, "Running..."));
    try {
      const body = { kind: cap };
      if (cap === "vpn_chain") {
        body.hops = num("tl-hops", 3);
        body.payload_size = num("tl-payload-size", 1024);
      } else if (cap === "proxy_chain") {
        body.proxy_count = num("tl-proxy-count", 3);
        body.target_url = document.getElementById("tl-target-url").value || "https://example.com";
      } else if (cap === "traffic_shaping") {
        body.packet_count = num("tl-packet-count", 20);
        body.bandwidth_limit_kbps = num("tl-bandwidth", 512);
        body.latency_ms = num("tl-latency", 100);
      } else if (cap === "identity_obfuscation") {
        body.obfuscation_level = document.getElementById("tl-obf-level").value;
        body.base_identity = { user_agent: "Mozilla/5.0", ip_address: "192.168.1.100" };
      } else if (cap === "fingerprint") {
        body.count = num("tl-fp-count", 5);
      } else if (cap === "path_diversion") {
        body.target = document.getElementById("tl-target").value || "https://example.com";
        body.diversion_points = num("tl-div-points", 3);
      } else if (cap === "connection_churn") {
        body.connections = num("tl-conn-count", 10);
        body.duration_seconds = parseFloat(document.getElementById("tl-conn-duration").value) || 5;
        body.churn_rate = parseFloat(document.getElementById("tl-churn-rate").value) || 0.3;
      } else if (cap === "circuit_relay") {
        body.target = document.getElementById("tl-circuit-target").value || "https://example.com";
        body.relay_count = num("tl-relay-count", 3);
      }
      const r = await post("/traceless/run", body);
      output.innerHTML = "";
      output.append(pre(r));
      refreshHistory();
      toast("Traceless simulation completed", "ok");
    } catch (e) {
      output.innerHTML = "";
      output.append(h("div", { class: "empty" }, "Error: " + (e.message || e)));
    }
  }

  async function refreshHistory() {
    histBox.innerHTML = "";
    try {
      const { runs } = await get("/traceless/runs?limit=15");
      if (!runs || !runs.length) {
        histBox.append(h("div", { class: "empty" }, "No runs yet"));
        return;
      }
      const rows = runs.map(r => {
        const d = r.data || {};
        return [
          h("td", { class: "mono" }, r.id),
          h("td", { class: "mono" }, (r.started_at || "").slice(5, 19)),
          h("td", { class: "mono" }, (d.capability || "").replace("traceless_", "") || r.kind),
          h("td", {}, statusBadge(r.status)),
        ];
      });
      histBox.append(table(["ID", "Started", "Capability", "Status"], rows));
    } catch (e) {
      histBox.append(h("div", { class: "empty" }, "Error: " + (e.message || e)));
    }
  }

  refreshHistory();
}

// ===========================================================================
// ===========================================================================
// register core views
// ===========================================================================
registerView("ai", viewAI);
registerView("tasks", viewTasks);
registerView("network", viewNetwork);
registerView("vuln", viewVuln);
registerView("traceless", viewTraceless);
