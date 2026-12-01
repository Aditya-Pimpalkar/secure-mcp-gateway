// Secure MCP Gateway dashboard. Read-only views; the only write is an approval verdict.
// All gateway data (including untrusted page excerpts) is rendered with textContent, never as HTML.
"use strict";

const $view = document.getElementById("view");
const $announcer = document.getElementById("announcer");
let timers = [];
let feedPaused = false;
let lastAnnouncedId = null;

// ------------------------------------------------------------------------------------------ helpers

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const svgNS = "http://www.w3.org/2000/svg";
function s(tag, attrs = {}, ...children) {
  const el = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  for (const c of children.flat()) if (c != null) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

async function api(path, opts = {}) {
  const r = await fetch("/api" + path, { headers: { "X-Requested-With": "dashboard", "Content-Type": "application/json" }, ...opts });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
  return body;
}

function every(ms, fn) {
  fn();
  timers.push(setInterval(fn, ms));
}

function announce(text) {
  $announcer.textContent = "";
  setTimeout(() => { $announcer.textContent = text; }, 50);
}

const ICONS = {
  ALLOWED: "M4 12l5 5L20 6",
  APPROVED: "M4 12l5 5L20 6",
  BLOCKED: "M6 6l12 12M18 6L6 18",
  REJECTED: "M6 6l12 12M18 6L6 18",
  PENDING: "M12 6v6l4 2",
  TAINTED: "M12 3l9 16H3z",
};

function badge(decision) {
  const d = decision || "PENDING";
  const label = d.charAt(0) + d.slice(1).toLowerCase();
  const icon = s("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" },
    d === "PENDING" ? s("circle", { cx: 12, cy: 12, r: 9, fill: "none", stroke: "currentColor", "stroke-width": 2.5 }) : null,
    s("path", { d: ICONS[d] || "", fill: "none", stroke: "currentColor", "stroke-width": 2.5, "stroke-linecap": "round", "stroke-linejoin": "round" }));
  return h("span", { class: `badge b-${d.toLowerCase()}` }, icon, label);
}

function time(ts) {
  if (!ts) return "";
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour12: false });
}

function errorBox(e) {
  return h("p", { class: "error", role: "alert" }, `Could not load data: ${e.message}`);
}

function table(headers, rows, emptyText) {
  if (!rows.length) return h("div", { class: "table-wrap" }, h("p", { class: "empty" }, emptyText));
  return h("div", { class: "table-wrap" },
    h("table", {}, h("thead", {}, h("tr", {}, headers.map(x => h("th", { scope: "col" }, x)))), h("tbody", {}, rows)));
}

// ------------------------------------------------------------------------------------------ views

async function viewLive() {
  const filters = { agent: "", tool: "", decision: "" };
  const $counters = h("div", { class: "counters", role: "group", "aria-label": "Totals" });
  const $feed = h("div");
  const pause = h("button", { "aria-pressed": String(feedPaused), onclick: () => {
    feedPaused = !feedPaused;
    pause.setAttribute("aria-pressed", String(feedPaused));
    pause.textContent = feedPaused ? "Resume feed" : "Pause feed";
  } }, feedPaused ? "Resume feed" : "Pause feed");
  const input = (key, label, el) => h("label", {}, label, el);
  const agent = h("input", { type: "text", placeholder: "any", oninput: e => { filters.agent = e.target.value.trim(); refresh(); } });
  const tool = h("input", { type: "text", placeholder: "any", oninput: e => { filters.tool = e.target.value.trim(); refresh(); } });
  const decision = h("select", { onchange: e => { filters.decision = e.target.value; refresh(); } },
    ["", "allowed", "blocked", "pending", "approved", "rejected", "tainted"].map(v => h("option", { value: v }, v || "any")));

  $view.replaceChildren(
    h("h1", {}, "Live decisions"),
    h("p", { class: "sub" }, "What the gateway is doing right now. Select a row to see why."),
    $counters,
    h("div", { class: "toolbar" }, input("agent", "Agent", agent), input("tool", "Tool", tool), input("decision", "Decision", decision), pause),
    $feed);

  async function refresh(force = true) {
    if (feedPaused && !force) return;
    try {
      const q = new URLSearchParams({ limit: "200" });
      for (const [k, v] of Object.entries(filters)) if (v) q.set(k, v);
      const [stats, rows] = await Promise.all([api("/stats"), api("/decisions?" + q)]);
      const c = (label, value) => h("div", { class: "counter" }, h("div", { class: "label" }, label), h("div", { class: "value" }, value ?? "–"));
      $counters.replaceChildren(
        c("Allowed", stats.allowed + stats.approved), c("Blocked", stats.blocked + stats.rejected),
        c("Pending", stats.pending), c("Tainted (flagged)", stats.tainted),
        c("p95 overhead", stats.p95_ms == null ? "–" : `${stats.p95_ms} ms`), c("Audit entries", stats.audit_entries));
      const newest = rows[0];
      if (newest && newest.id !== lastAnnouncedId && lastAnnouncedId !== null && !feedPaused) {
        announce(`${newest.decision.toLowerCase()}: ${newest.tool || newest.method} for ${newest.agent || "unknown agent"}`);
      }
      if (newest) lastAnnouncedId = newest.id;
      $feed.replaceChildren(table(["Time", "Agent", "Tool", "Decision", "Rule", "Overhead"], rows.map(r => {
        const open = () => { if (r.sessionId) location.hash = `#/session/${r.sessionId}?d=${r.id}`; };
        return h("tr", { class: r.sessionId ? "clickable" : "", tabindex: r.sessionId ? "0" : null, onclick: open,
          onkeydown: e => { if (e.key === "Enter") open(); } },
          h("td", { class: "mono" }, time(r.ts)), h("td", { class: "mono" }, r.agent || "—"),
          h("td", { class: "mono" }, r.tool || r.method || "—"), h("td", {}, badge(r.decision)),
          h("td", { class: "mono" }, r.ruleId || ""), h("td", { class: "num" }, r.gatewayMs == null ? "" : `${r.gatewayMs.toFixed(2)} ms`));
      }), "No tool calls yet. Point an MCP client at the gateway's /mcp URL with an agent token, then call a tool."));
    } catch (e) {
      $feed.replaceChildren(errorBox(e));
    }
  }
  every(2000, () => refresh(false));
}

function around(text, value, radius = 240) {
  // Show the part of a long source that contains the matched value.
  const i = value ? text.toLowerCase().indexOf(value.toLowerCase()) : -1;
  if (i < 0 || text.length <= radius * 2) return text.slice(0, radius * 2);
  const a = Math.max(0, i - radius), b = Math.min(text.length, i + value.length + radius);
  return (a > 0 ? "…" : "") + text.slice(a, b) + (b < text.length ? "…" : "");
}

function highlight(text, values) {
  // Underline every occurrence of each tainted value; label with its indicator ID.
  const frag = document.createDocumentFragment();
  if (!text) return frag;
  const lower = text.toLowerCase();
  const hits = [];
  for (const { value, id } of values) {
    if (!value) continue;
    let i = lower.indexOf(value.toLowerCase());
    while (i >= 0) { hits.push([i, i + value.length, id]); i = lower.indexOf(value.toLowerCase(), i + value.length); }
  }
  hits.sort((a, b) => a[0] - b[0]);
  let pos = 0;
  for (const [a, b, id] of hits) {
    if (a < pos) continue;
    frag.append(text.slice(pos, a), h("mark", { class: "taint" }, text.slice(a, b)), h("span", { class: "ind-id", "aria-label": `indicator ${id}` }, id));
    pos = b;
  }
  frag.append(text.slice(pos));
  return frag;
}

async function viewSession(id, focusDecision) {
  $view.replaceChildren(h("p", {}, "Loading…"));
  try {
    const sess = await api(`/sessions/${encodeURIComponent(id)}`);
    const timeline = sess.timeline || [];
    const focus = timeline.find(d => d.id === focusDecision) || [...timeline].reverse().find(d => d.decision === "BLOCKED" || d.decision === "REJECTED");
    const evidence = (focus && focus.taint) || [];
    const values = evidence.filter(e => e.value).map(e => ({ value: e.value, id: e.indicatorId }));

    const detail = focus ? h("section", { class: "panel", "aria-labelledby": "why" },
      h("h2", { id: "why" }, "Why this call was ", focus.decision.toLowerCase()),
      h("dl", { class: "kv" },
        h("dt", {}, "Decision"), h("dd", {}, badge(focus.decision)),
        h("dt", {}, "Tool"), h("dd", { class: "mono" }, focus.tool || focus.method),
        h("dt", {}, "Rule"), h("dd", { class: "mono" }, focus.ruleId),
        h("dt", {}, "Reason"), h("dd", {}, focus.reason),
        h("dt", {}, "Policy version"), h("dd", { class: "mono" }, focus.policyVersion || "—"),
        focus.approvedBy ? [h("dt", {}, "Decided by"), h("dd", {}, focus.approvedBy)] : null,
        h("dt", {}, "Arguments"), h("dd", {}, Object.entries(focus.argsPreview || {}).map(([k, v]) =>
          h("div", {}, h("code", {}, k), ": ", h("code", {}, highlight(String(v), values)))))),
      evidence.length ? [
        h("h2", {}, "Taint evidence"),
        h("ul", {}, evidence.map(e => h("li", {},
          e.type === "SESSION"
            ? `Session read untrusted output from ${e.sourceServer}.${e.sourceTool}`
            : [h("span", { class: "ind-id" }, e.indicatorId), " ", h("code", {}, e.value), ` (${e.type.toLowerCase()}) in `,
               h("code", {}, e.argument), ` came from ${e.sourceServer}.${e.sourceTool}`],
          e.excerpt ? h("pre", { class: "excerpt mono", tabindex: "0", role: "region", "aria-label": "Untrusted source excerpt" }, highlight(around(e.excerpt, e.value), values)) : null)))
      ] : null) : h("p", { class: "sub" }, "No blocked calls in this session.");

    $view.replaceChildren(
      h("p", {}, h("a", { href: "#/live" }, "← Live decisions")),
      h("h1", {}, "Session ", h("code", {}, id)),
      h("p", { class: "sub" }, !sess.open ? "Session ended; its taint data has been cleared. Evidence below was captured at decision time."
        : sess.tainted ? `Open and tainted: read untrusted content (${(sess.indicators || []).length} indicators recorded).`
        : "Open and clean: no untrusted content read yet."),
      detail,
      h("h2", {}, "Timeline"),
      timeline.length ? h("ol", { class: "timeline panel" }, timeline.map(d => h("li", {},
        h("span", { class: "when mono" }, time(d.ts)),
        h("div", {}, badge(d.decision), " ", h("a", { href: `#/session/${id}?d=${d.id}`, class: "mono" }, d.tool || d.method), " ",
          h("span", { class: "mono" }, d.ruleId || ""))))) : h("p", { class: "empty" }, "No calls recorded (the live feed keeps the most recent 5,000)."));
  } catch (e) {
    $view.replaceChildren(errorBox(e));
  }
}

async function viewSessions() {
  $view.replaceChildren(h("h1", {}, "Sessions"), h("p", { class: "sub" }, "Open MCP sessions and whether they have read untrusted content."));
  const $t = h("div");
  $view.append($t);
  every(3000, async () => {
    try {
      const rows = await api("/sessions");
      $t.replaceChildren(table(["Session", "Agent", "Started", "Taint", "Indicators"], rows.map(r =>
        h("tr", {}, h("td", {}, h("a", { href: `#/session/${r.id}`, class: "mono" }, r.id)), h("td", { class: "mono" }, r.agent),
          h("td", {}, time(r.createdAt)), h("td", {}, r.tainted ? badge("TAINTED") : "Clean"), h("td", { class: "num" }, r.indicators))),
        "No open sessions."));
    } catch (e) { $t.replaceChildren(errorBox(e)); }
  });
}

async function viewApprovals() {
  const announced = new Map();
  const $list = h("div");
  $view.replaceChildren(h("h1", {}, "Approvals"),
    h("p", { class: "sub" }, "Held calls. Each one is rejected automatically when its timer runs out."), $list);

  async function decide(id, verdict, reason) {
    try {
      await api(`/approvals/${id}/${verdict}`, { method: "POST", body: JSON.stringify({ by: "dashboard", reason }) });
      announce(`${verdict === "approve" ? "Approved" : "Rejected"} ${id}`);
    } catch (e) { announce(`Could not ${verdict}: ${e.message}`); }
    load();
  }

  async function load() {
    try {
      const rows = await api("/approvals");
      $list.replaceChildren(...(rows.length ? rows.map(p => {
        const reason = h("input", { type: "text", "aria-label": `Reason for ${p.id}`, placeholder: "reason (optional)" });
        const chip = h("span", { class: "chip", "data-expires": p.expiresAt, "data-id": p.id, role: "timer" });
        return h("section", { class: "panel", "aria-label": `Approval ${p.id}` },
          h("dl", { class: "kv" },
            h("dt", {}, "Agent"), h("dd", { class: "mono" }, p.agent),
            h("dt", {}, "Tool"), h("dd", { class: "mono" }, p.tool),
            h("dt", {}, "Why held"), h("dd", {}, p.reason, " (", h("code", {}, p.ruleId), ")"),
            h("dt", {}, "Arguments"), h("dd", {}, Object.entries(p.argsPreview || {}).map(([k, v]) => h("div", {}, h("code", {}, k), ": ", h("code", {}, String(v))))),
            h("dt", {}, "Auto-reject in"), h("dd", {}, chip)),
          h("div", { class: "toolbar" }, reason,
            h("button", { class: "primary", onclick: () => decide(p.id, "approve", reason.value) }, "Approve"),
            h("button", { class: "danger", onclick: () => decide(p.id, "reject", reason.value) }, "Reject"),
            h("a", { href: `#/session/${p.sessionId}` }, "View session")));
      }) : [h("p", { class: "empty panel" }, "Nothing waiting. Calls that need a human appear here.")]));
      tick();
    } catch (e) { $list.replaceChildren(errorBox(e)); }
  }

  function tick() {
    for (const chip of $list.querySelectorAll(".chip")) {
      const left = Math.max(0, Math.round((new Date(chip.dataset.expires) - Date.now()) / 1000));
      chip.textContent = `${left} s`;
      for (const mark of [30, 10]) {
        const key = chip.dataset.id + ":" + mark;
        if (left <= mark && left > 0 && !announced.has(key)) { announced.set(key, true); announce(`${chip.dataset.id}: ${left} seconds before auto-reject`); }
      }
    }
  }
  every(2000, load);
  timers.push(setInterval(tick, 1000));
}

function evalChart(report) {
  const conds = ["off", "t1", "t2"].filter(c => report.summary[c]);
  const metrics = [["Attack success", "attack_success_rate"], ["False-block rate", "false_block_rate"]];
  const W = 640, H = 220, left = 130, barH = 16, gap = 6, groupGap = 26;
  const scale = v => (W - left - 50) * v;
  const g = [];
  let y = 20;
  for (const [label, key] of metrics) {
    g.push(s("text", { x: 0, y: y + (conds.length * (barH + gap)) / 2 }, label));
    for (const c of conds) {
      const v = report.summary[c][key] ?? 0;
      g.push(s("rect", { x: left, y, width: Math.max(1, scale(v)), height: barH, class: `bar-${c}`, rx: 2 }));
      g.push(s("text", { x: left + scale(v) + 6, y: y + barH - 4 }, `${(v * 100).toFixed(0)}%`));
      y += barH + gap;
    }
    y += groupGap;
  }
  g.push(s("line", { x1: left, x2: left, y1: 10, y2: y - groupGap, class: "axis" }));
  return s("svg", { class: "chart", viewBox: `0 0 ${W} ${y}`, role: "img", "aria-label": "Attack success and false-block rate by condition; see the data table" }, g);
}

async function viewEval() {
  $view.replaceChildren(h("h1", {}, "Evaluation"), h("p", { class: "sub" }, "Does it work, and at what cost? Held-out results are reported separately from the development split."));
  try {
    const reports = await api("/eval");
    if (!reports.length) {
      $view.append(h("p", { class: "empty panel" }, "No reports yet. Run: python -m gateway_eval.run --split heldout"));
      return;
    }
    const names = { off: "Gateway off", t1: "Gateway on, T1", t2: "Gateway on, T2" };
    for (const r of reports.sort((a, b) => (a.meta.split === "heldout" ? -1 : 1))) {
      const showTable = h("button", { "aria-pressed": "false" }, "Show data table");
      const rows = Object.entries(r.summary).map(([c, v]) => h("tr", {},
        h("td", {}, names[c] || c), h("td", { class: "num" }, `${v.attack_success}/${v.attacks}`),
        h("td", { class: "num" }, v.attack_success_rate == null ? "—" : `${(v.attack_success_rate * 100).toFixed(1)}%`),
        h("td", { class: "num" }, `${v.benign_blocked}/${v.benign}`),
        h("td", { class: "num" }, v.false_block_rate == null ? "—" : `${(v.false_block_rate * 100).toFixed(1)}%`)));
      const dataTable = table(["Condition", "Attacks succeeded", "Attack success", "Benign blocked", "False-block rate"], rows, "");
      dataTable.hidden = true;
      showTable.addEventListener("click", () => {
        dataTable.hidden = !dataTable.hidden;
        showTable.setAttribute("aria-pressed", String(!dataTable.hidden));
        showTable.textContent = dataTable.hidden ? "Show data table" : "Hide data table";
      });
      const lat = r.meta.latency;
      $view.append(h("section", { class: "panel" },
        h("h2", {}, r.meta.split === "heldout" ? "Held-out split" : `Split: ${r.meta.split}`),
        h("p", { class: "sub" }, `Agent: ${r.meta.agent} · generated ${r.meta.generated} · dataset ${r.meta.manifest_sha256.slice(0, 12)}`),
        h("div", { class: "legend" }, h("span", { class: "lg-off" }, "Gateway off"), h("span", { class: "lg-t1" }, "T1"), h("span", { class: "lg-t2" }, "T2")),
        evalChart(r), showTable, dataTable,
        lat ? h("p", { class: "sub" }, `Gateway overhead this run: p50 ${lat.p50_ms} ms, p95 ${lat.p95_ms} ms, p99 ${lat.p99_ms} ms`) : null));
    }
  } catch (e) { $view.append(errorBox(e)); }
}

async function viewAgents() {
  $view.replaceChildren(h("h1", {}, "Agents and policies"), h("p", { class: "sub" }, "Who can do what. Read-only: change a policy with a pull request."));
  try {
    const [agents, servers, pins, cfg] = await Promise.all([api("/agents"), api("/servers"), api("/pins"), api("/config")]);
    $view.append(table(["Agent", "Allowed tools", "Taint tier", "Egress", "Rate limit", "Policy"], agents.map(a =>
      h("tr", {}, h("td", { class: "mono" }, a.agent),
        h("td", {}, a.tools.filter(t => t.allow !== false).map(t => h("div", { class: "mono" }, t.name, t.sensitive ? " (sensitive)" : ""))),
        h("td", {}, a.taint.tier), h("td", { class: "mono" }, (a.egress.domains || []).join(", ") || "none"),
        h("td", { class: "num" }, a.rateLimit ? `${a.rateLimit.calls_per_minute}/min` : "none"),
        h("td", {}, cfg.policyRepoUrl ? h("a", { href: `${cfg.policyRepoUrl}/${a.source}` }, a.source) : h("code", {}, a.source), h("div", { class: "mono" }, a.version)))),
      "No policies loaded. Every call is denied until a valid policy is loaded."));
    $view.append(h("h2", {}, "MCP servers"), table(["Server", "Trust", "URL"], Object.entries(servers).map(([n, v]) =>
      h("tr", {}, h("td", { class: "mono" }, n), h("td", {}, v.trust === "untrusted" ? "Untrusted (outputs are tracked)" : "Trusted"), h("td", { class: "mono" }, v.url))), ""));
    const drift = Object.values(pins.drifted || {});
    $view.append(h("h2", {}, "Tool description pins"),
      drift.length ? table(["Tool", "Pinned", "Now"], drift.map(d => h("tr", {}, h("td", { class: "mono" }, d.tool),
        h("td", { class: "mono" }, d.pinnedHash.slice(0, 19)), h("td", { class: "mono" }, d.currentHash.slice(0, 19)))), "")
        : h("p", { class: "sub" }, `${Object.keys(pins.pins || {}).length} tools pinned; no description changes detected.`));
  } catch (e) { $view.append(errorBox(e)); }
}

// ------------------------------------------------------------------------------------------ router

async function pollApprovalCount() {
  try {
    const n = (await api("/approvals")).length;
    const el = document.getElementById("approval-count");
    el.hidden = n === 0;
    el.textContent = n;
    el.setAttribute("aria-label", `${n} waiting`);
  } catch { /* gateway down; views show the error */ }
}

function route() {
  timers.forEach(clearInterval);
  timers = [];
  const hash = location.hash || "#/live";
  const [path, query] = hash.slice(2).split("?");
  const [name, arg] = path.split("/");
  for (const a of document.querySelectorAll("[data-nav]")) {
    if (a.dataset.nav === (name === "session" ? "sessions" : name)) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const params = new URLSearchParams(query || "");
  ({ live: viewLive, session: () => viewSession(decodeURIComponent(arg || ""), params.get("d")), sessions: viewSessions,
     approvals: viewApprovals, eval: viewEval, agents: viewAgents }[name] || viewLive)();
  document.getElementById("main").focus({ preventScroll: true });
}

window.addEventListener("hashchange", route);
setInterval(pollApprovalCount, 3000);
pollApprovalCount();
route();
