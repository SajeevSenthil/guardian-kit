/* Shared live parts: run bar, event feed, agent map and reasoning diagrams. Loaded after app.js, before the pages. */
(function () {
  "use strict";
  const ROLE = { change_detective: "Change Detective", risk_analyst: "Risk Analyst", refuter: "Refuter", remediation_planner: "Remediation Planner", diagnostician: "Diagnostician" };
  const METHOD = { cot: "Chain of Thoughts", tot: "Tree of Thoughts", got: "Graph of Thoughts", rule: "Rule only", single: "Single prompt", none: "No automatic fix" };
  G.role = (k) => ROLE[k] || k;
  G.method = (k) => METHOD[k] || k;
  G.secs = (s) => (s === null || s === undefined ? "" : s < 60 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`);

  // ---------- events of the open workspace ----------
  let evs = [], last = 0, evWs = null;
  G.events = () => evs;
  G.pullEvents = async () => {
    const ws = G.wsId();
    if (!ws) { evs = []; last = 0; evWs = null; return []; }
    if (ws !== evWs) { evs = []; last = 0; evWs = ws; }
    const r = await G.api(`/api/ws/${encodeURIComponent(ws)}/events?after=${last}`);
    if (ws !== G.wsId()) return [];
    if (r.last < last) { evs = []; last = 0; return G.pullEvents(); }
    last = r.last; evs = evs.concat(r.events);
    return r.events;
  };
  /** Events of the current run only (a re-run starts with the intake stage). */
  G.runEvents = () => {
    const i = evs.map((e) => e.stage === "ingest" && e.kind === "stage" && e.status === "running").lastIndexOf(true);
    return i < 0 ? evs : evs.slice(i);
  };

  const tone = (e) => (["failed", "fail"].includes(e.status) ? "crit" : ["ok", "pass", "done", "kept", "chosen"].includes(e.status) ? "ok"
    : ["warn", "not-run", "awaiting_approval"].includes(e.status) || ["replan", "diagnosis", "agent_skipped"].includes(e.kind) ? "med" : e.status === "running" || e.kind === "agent_start" ? "run" : "none");
  const line = (e) => {
    const who = e.agent ? `<b class="ai-name">${G.esc(G.role(e.agent))}</b> ${e.item && e.item !== G.role(e.agent) ? `<span class="mono muted">${G.esc(e.item)}</span> ` : ""}` : "";
    return `<li class="t-${tone(e)}"><time>${G.esc(new Date(e.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }))}</time><i></i><span>${who}${e.kind === "agent_tool" ? `<span class="mono">${G.esc(e.text)}</span>` : G.esc(e.text)}</span></li>`;
  };
  /** Live activity list. opts: {stage, max, title, skip(e)} */
  G.feed = (el, opts = {}) => {
    const box = G.html(el, `<div class="card feed"><div class="row"><h3>${G.esc(opts.title || "Activity")}</h3></div><ul></ul></div>`);
    const ul = box.querySelector("ul");
    box.draw = () => {
      const list = G.runEvents().filter((e) => (!opts.stage || e.stage === opts.stage) && !(opts.skip && opts.skip(e))).slice(-(opts.max || 200));
      const stick = ul.scrollTop + ul.clientHeight >= ul.scrollHeight - 30;
      ul.innerHTML = list.map(line).join("") || '<li class="muted">Nothing has happened yet.</li>';
      if (stick) ul.scrollTop = ul.scrollHeight;
    };
    box.draw();
    ul.scrollTop = ul.scrollHeight;
    return box;
  };

  // ---------- run bar, shown on every page ----------
  G.runBar = (ws) => {
    const bar = document.getElementById("runbar");
    const pl = ws && ws.pipeline;
    if (!ws || (!pl && !ws.busy) || location.hash.includes("new=1")) { bar.innerHTML = ""; bar.className = "runbar"; return; }
    const meta = G.meta();
    const st = pl ? pl.status : "running";
    const done = meta.stages.filter((s) => ["ok"].includes((ws.stages[s.id] || {}).status)).length;
    const cur = (pl && pl.current || []).map((id) => (meta.stages.find((s) => s.id === id) || {}).title).filter(Boolean).join(" and ");
    const took = pl && pl.started ? (new Date(pl.finished || Date.now()) - new Date(pl.started)) / 1000 : null;
    const v = (ws.stages.verify || {}).summary || {};
    const text = { running: `Running: ${cur || "starting"}${pl && pl.attempt > 1 ? ` (attempt ${pl.attempt})` : ""}`, waiting: "Waiting for your review of the recommended fixes",
      done: "Run finished" + ((ws.stages.verify || {}).status === "ok" && v.verdict ? `: ${v.verdict.toLowerCase()}, ${v.fixed} targeted findings fixed` : ""),
      failed: `Run stopped: ${pl && pl.error}`, interrupted: "Run interrupted: start it again" }[st] || st;
    bar.className = `runbar on ${st}`;
    bar.innerHTML = `<div class="segs">${meta.stages.map((s) => { const x = (ws.stages[s.id] || {}).status || "not_run"; return `<a href="#/${s.id}" class="seg ${x}" title="${G.esc(s.title)}: ${G.esc(x.replace("_", " "))}"></a>`; }).join("")}</div>
      <span class="txt">${G.esc(text)}</span><span class="muted">${done} of ${meta.stages.length} stages${took ? ` · ${G.secs(took)}` : ""}</span><span class="grow"></span>
      ${st === "running" ? `<label class="muted"><input type="checkbox" data-follow ${G.follow() ? "checked" : ""}> Follow live</label>` : ""}
      ${st === "waiting" ? '<a class="btn btn-primary btn-s" href="#/remedies">Review fixes</a>' : ""}${st === "done" && location.hash !== "#/verify" && v.verdict ? '<a class="btn btn-s" href="#/verify">See the proof</a>' : ""}`;
    const f = bar.querySelector("[data-follow]");
    if (f) f.addEventListener("change", () => G.follow(f.checked));
  };
  let follow = false;
  G.follow = (v) => { if (v !== undefined) follow = v; return follow; };

  // ---------- agent map ----------
  const AG = [
    { k: "change_detective", x: 250, y: 30 }, { k: "risk_analyst", x: 250, y: 190 }, { k: "refuter", x: 490, y: 110 },
    { k: "remediation_planner", x: 890, y: 110 }, { k: "diagnostician", x: 890, y: 300 }];
  const CODE = [
    { k: "findings", t: "Findings", s: "from scanners and rules", x: 20, y: 110, w: 170, go: "prioritise" }, { k: "rules", t: "Code checks quotes", s: "and adjusts the score", x: 710, y: 110, w: 150 },
    { k: "sandbox", t: "Sandbox", s: "install, test, rescan", x: 640, y: 300, w: 170, go: "verify" }];
  const W = 180, H = 84;
  const LINKS = [["findings", "change_detective"], ["findings", "risk_analyst"], ["change_detective", "refuter"], ["risk_analyst", "refuter"], ["refuter", "rules"],
    ["rules", "remediation_planner"], ["remediation_planner", "sandbox", "fixes"], ["sandbox", "diagnostician", "only if it fails"], ["diagnostician", "remediation_planner", "plan again"]];
  /** state: {role: {state: idle|working|ok|skipped, runs, tools, model, now}} */
  G.agentMap = (el, state, onPick) => {
    const at = {};
    AG.forEach((a) => (at[a.k] = { ...a, w: W, h: H })); CODE.forEach((c) => (at[c.k] = { ...c, h: H }));
    const path = ([a, b, t]) => {
      const p = at[a], q = at[b];
      let d, lx, ly;
      if (a === "diagnostician") { const x = p.x + p.w / 2 + 40; d = `M${x} ${p.y} L${x} ${q.y + q.h + 7}`; lx = x + 8; ly = (p.y + q.y + q.h) / 2 + 4; }
      else if (a === "remediation_planner") { const x = p.x + 40, y = p.y + p.h; d = `M${x} ${y} C${x} ${y + 60} ${q.x + q.w / 2} ${q.y - 70} ${q.x + q.w / 2} ${q.y - 7}`; lx = 742; ly = 246; }
      else { const x1 = p.x + p.w, y1 = p.y + p.h / 2, x2 = q.x - 7, y2 = q.y + q.h / 2, m = (x1 + x2) / 2; d = `M${x1} ${y1} C${m} ${y1} ${m} ${y2} ${x2} ${y2}`; lx = m; ly = y1 - 8; }
      const live = (state[b] || {}).state === "working" || (state[a] || {}).state === "working";
      return `<path d="${d}" class="lnk ${live ? "live" : ""}" marker-end="url(#ah)"></path>${t ? `<text x="${lx}" y="${ly}" class="lt" text-anchor="${a === "sandbox" ? "middle" : "start"}">${G.esc(t)}</text>` : ""}`;
    };
    const agent = (a) => {
      const s = state[a.k] || { state: "idle" };
      const l2 = { idle: "not needed yet", working: s.now || "working", ok: `${s.runs || 0} run${s.runs === 1 ? "" : "s"}${s.tools ? ` · ${s.tools} tool calls` : ""}`, skipped: "skipped, rules used" }[s.state];
      return `<g class="ag ${s.state}" data-k="${a.k}" tabindex="0" role="button" aria-label="${G.esc(G.role(a.k))}"><rect x="${a.x}" y="${a.y}" width="${W}" height="${H}" rx="10"></rect>
        <circle cx="${a.x + 18}" cy="${a.y + 24}" r="5"></circle><text x="${a.x + 32}" y="${a.y + 29}" class="tt">${G.esc(G.role(a.k))}</text>
        <text x="${a.x + 14}" y="${a.y + 51}" class="ts">${G.esc(String(l2).slice(0, 27))}</text><text x="${a.x + 14}" y="${a.y + 69}" class="tm">${G.esc(s.model || "")}</text></g>`;
    };
    const code = (c) => `<g class="cd" data-go="${c.go || ""}"><rect x="${c.x}" y="${c.y}" width="${c.w}" height="${H}" rx="4"></rect><text x="${c.x + 14}" y="${c.y + 37}" class="tt">${G.esc(c.t)}</text><text x="${c.x + 14}" y="${c.y + 58}" class="ts">${G.esc(c.s)}</text></g>`;
    el.innerHTML = `<div class="map"><svg viewBox="0 0 1090 400" role="img" aria-label="How the agents work together"><defs><marker id="ah" viewBox="0 0 8 8" refX="6" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L8 4L0 8z"></path></marker></defs>
      ${LINKS.map(path).join("")}${CODE.map(code).join("")}${AG.map(agent).join("")}</svg></div>
      <div class="legend"><span><i class="k ai"></i>AI agent (Google ADK)</span><span><i class="k code"></i>code, no AI</span><span><i class="dot run"></i>working</span><span><i class="dot ok"></i>answered</span><span><i class="dot skip"></i>skipped</span></div>`;
    el.querySelectorAll(".ag").forEach((g) => { const f = () => onPick && onPick(g.dataset.k); g.addEventListener("click", f); g.addEventListener("keydown", (e) => { if (e.key === "Enter") f(); }); });
    el.querySelectorAll(".cd").forEach((g) => { if (g.dataset.go) g.addEventListener("click", () => G.go(g.dataset.go)); });
  };
  /** Agent states from the events of this run. */
  G.agentState = () => {
    const st = {};
    G.runEvents().filter((e) => e.agent).forEach((e) => {
      const s = (st[e.agent] = st[e.agent] || { state: "idle", runs: 0, tools: 0, open: 0, skipped: 0 });
      if (e.kind === "agent_start") { s.open += 1; s.now = e.item ? `on ${e.item}` : "working"; }
      if (e.kind === "agent_tool") { s.tools += 1; s.now = e.tool ? e.tool.replace(/_/g, " ") : s.now; }
      if (e.kind === "agent_done") { s.runs += 1; s.open = Math.max(0, s.open - 1); s.model = e.model || s.model; }
      if (e.kind === "agent_skipped") { s.skipped += 1; s.open = Math.max(0, s.open - 1); }
    });
    const on = ((G.workspace() || {}).pipeline || {}).status === "running" || (G.workspace() || {}).busy;
    Object.values(st).forEach((s) => { s.state = s.open && on ? "working" : s.runs ? "ok" : s.skipped ? "skipped" : "idle"; });
    return st;
  };

  // ---------- reasoning diagrams ----------
  const WORD = { chosen: "chosen", kept: "kept", pruned: "pruned", failed: "failed", info: "" };
  const parts = (n) => (n.parts ? `<div class="parts">${[["fixed", "removes"], ["new", "adds"], ["breaking", "may break"], ["size", "size"]].map(([k, l]) => `<span title="${l}: ${n.parts[k]}"><em>${l}</em><i class="${k}"><b style="width:${Math.round(n.parts[k] * 100)}%"></b></i></span>`).join("")}</div>` : "");
  const nodeDetail = (n) => `<div class="row"><b>${G.esc(n.label)}</b>${n.status !== "info" ? G.badge(WORD[n.status], { chosen: "ok", kept: "info", failed: "crit", pruned: "none" }[n.status]) : ""}${n.by === "agent" ? G.chip("inferred", "agent") : G.chip("derived", "code")}${n.score !== null && n.score !== undefined ? `<span class="mono">V = ${n.score}</span>` : ""}</div>
    ${n.detail ? `<p class="pre">${G.esc(n.detail)}</p>` : ""}${parts(n)}`;

  /** Chain: a vertical list. Tree and graph: columns by level with links; click a node for its facts. */
  G.trace = (el, t) => {
    if (t.method === "cot") {
      G.html(el, `<ol class="chain">${t.nodes.map((n) => `<li class="${n.by} ${n.status}"><div><b>${G.esc(n.label)}</b>${n.by === "agent" ? ` ${G.chip("inferred", "agent")}` : ""}${n.score !== null && n.score !== undefined ? ` <span class="mono muted">V = ${n.score}</span>` : ""}
        ${n.detail ? `<p class="pre">${G.esc(n.detail)}</p>` : ""}${n.kind === "answer" ? parts(n) : ""}</div></li>`).join("")}</ol>`);
      return;
    }
    const BW = 172, BH = 70, GX = 42, GY = 14, cols = {};
    t.nodes.forEach((n) => (cols[n.level] = cols[n.level] || []).push(n));
    const levels = Object.keys(cols).map(Number).sort((a, b) => a - b), pos = {};
    const hMax = Math.max(...levels.map((l) => cols[l].length)) * (BH + GY) - GY;
    levels.forEach((l, i) => {
      // keep children near their parents
      if (i) cols[l].sort((a, b) => { const y = (n) => { const p = n.parents.map((x) => pos[x]).filter(Boolean); return p.length ? p.reduce((s, q) => s + q.y, 0) / p.length : 1e9; }; return y(a) - y(b); });
      const h = cols[l].length * (BH + GY) - GY, top = (hMax - h) / 2;
      cols[l].forEach((n, j) => (pos[n.id] = { x: i * (BW + GX), y: top + j * (BH + GY) }));
    });
    const w = levels.length * (BW + GX) - GX;
    const onPath = new Set(); // ancestors of the chosen answer
    const by = Object.fromEntries(t.nodes.map((n) => [n.id, n])), todo = t.nodes.filter((n) => n.status === "chosen").map((n) => n.id);
    while (todo.length) { const id = todo.pop(); if (onPath.has(id)) continue; const n = by[id]; if (!n || (n.status === "pruned" && n.kind !== "root")) continue; onPath.add(id); todo.push(...n.parents); }
    const box = G.html(el, `<div class="trace"><div class="tree" style="height:${hMax + 24}px"><div style="position:relative;width:${w}px;height:${hMax}px">
      <svg width="${w}" height="${hMax}">${t.nodes.flatMap((n) => n.parents.filter((p) => pos[p]).map((p) => { const a = pos[p], b = pos[n.id], x1 = a.x + BW, y1 = a.y + BH / 2, y2 = b.y + BH / 2, m = (x1 + b.x) / 2; return `<path class="${onPath.has(n.id) && onPath.has(p) ? "best" : ""}" d="M${x1} ${y1} C${m} ${y1} ${m} ${y2} ${b.x} ${y2}"></path>`; })).join("")}</svg>
      ${t.nodes.map((n) => `<button class="tn ${n.status} ${n.by}" data-id="${n.id}" style="left:${pos[n.id].x}px;top:${pos[n.id].y}px;width:${BW}px;height:${BH}px"><span class="l">${G.esc(n.label)}</span><span class="m">${WORD[n.status] ? `<em>${WORD[n.status]}</em>` : ""}${n.score !== null && n.score !== undefined ? `V ${n.score}` : G.esc((n.detail || "").slice(0, 34))}</span></button>`).join("")}</div></div><div class="td"></div></div>`);
    const d = box.querySelector(".td");
    const show = (id) => { box.querySelectorAll(".tn").forEach((b) => b.classList.toggle("sel", b.dataset.id === id)); d.innerHTML = nodeDetail(by[id]); };
    box.querySelectorAll(".tn").forEach((b) => b.addEventListener("click", () => show(b.dataset.id)));
    const ans = t.nodes.find((n) => n.status === "chosen") || t.nodes[0];
    if (ans) show(ans.id);
  };

  // ---------- overview ----------
  const KEY = {
    ingest: (s) => `${(s.ecosystems || []).join(", ") || "no ecosystem"}`, sbom: (s) => `${s.components} components`, graph: (s) => `${s.transitive} indirect, depth ${s.max_depth}`,
    vulns: (s) => `${s.advisories} findings, ${s.critical} critical`, signals: (s) => `${s.signals} signals`, prioritise: (s) => `${s.critical + s.high} need attention`,
    investigate: (s) => `${s.agent_runs} agent answers`, remedies: (s) => `${s.actionable} of ${s.plans} fixable`, verify: (s) => `${String(s.verdict).toLowerCase()}, ${s.fixed} fixed`, report: () => "ready to download" };
  G.page("overview", {
    title: "Overview",
    render(el, ctx) {
      const ws = G.workspace();
      if (!ws) { location.hash = "#/ingest?new=1"; return; }
      const pl = ws.pipeline || {}, v = (ws.stages.verify || {}).status === "ok" ? ws.stages.verify.summary : null, src = ws.source;
      G.html(el, `<div class="stage-head"><div class="col"><h1>${G.esc(String(src.filename || src.value).split(/[\\/]/).filter(Boolean).slice(-2).join("/"))}</h1><div class="meta">${G.esc(src.filename || src.value)}${ws.sha ? ` · commit ${G.esc(String(ws.sha).slice(0, 10))}` : ""} · started by ${G.esc(ws.consent.by)}</div></div>
        <div class="row"><button class="btn btn-primary" data-all ${pl.status === "running" || ws.busy ? "disabled" : ""}>${pl.status === "running" ? "Running" : pl.status ? "Run everything again" : "Run everything"}</button></div></div>`);
      if (v) {
        const t = { VERIFIED: "ok", PARTIAL: "med", FAILED: "crit" }[v.verdict];
        G.html(el, `<a class="verdict ${t}" href="#/verify"><b>${G.esc(v.verdict)}</b><span>${G.esc(v.fixed)} targeted findings fixed, ${v.new} new, tests: ${G.esc(String(v.tests || "").replace("-", " "))}${v.attempts > 1 ? `, after ${v.attempts} attempts` : ""}</span></a>`);
      }
      if (pl.error && pl.status !== "running") G.html(el, `<div class="err">${G.esc(pl.error)}</div>`);
      G.html(el, `<div class="stages">${G.meta().stages.map((s, i) => { const x = ws.stages[s.id] || {}, st = x.status || "not_run"; let k = "";
        try { k = x.summary && KEY[s.id] ? KEY[s.id](x.summary) : ""; } catch { k = ""; }
        return `<a href="#/${s.id}" class="sg ${st}"><span class="n">${i + 1}</span><b>${G.esc(s.title)}</b><span class="k">${st === "running" ? "working" : st === "failed" ? G.esc((x.error || "failed").slice(0, 70)) : G.esc(k || (st === "not_run" ? "" : st.replace("_", " ")))}</span><span class="s">${x.seconds && st !== "running" ? G.secs(x.seconds) : ""}</span></a>`; }).join("")}</div>`);
      const m = G.html(el, '<div class="card"><h3>Agents</h3><div data-map></div></div>');
      G.agentMap(m.querySelector("[data-map]"), G.agentState(), () => G.go("investigate"));
      const feed = G.feed(el, { skip: (e) => ["thought", "agent_tool", "agent_note"].includes(e.kind) });
      el.querySelector("[data-all]").addEventListener("click", async () => {
        const by = ws.trial_authorisation ? ws.trial_authorisation.by : "";
        try { await G.api(`/api/ws/${ws.id}/run-all`, { method: "POST", body: { by: by || ws.consent.by, trial: !!by } }); } catch (e) { alert(e.message); return; }
        await G.refresh(); G.rerender();
      });
      this.sig = this.sign(ws);
      this.live = () => { const w = G.workspace(); if (this.sign(w) !== this.sig) { G.rerender(); return; } feed.draw(); G.agentMap(m.querySelector("[data-map]"), G.agentState(), () => G.go("investigate")); };
    },
    sign: (ws) => JSON.stringify([Object.entries(ws.stages).map(([k, s]) => [k, s.status]), (ws.pipeline || {}).status]),
  });
})();
