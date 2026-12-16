/* Stage 7 page: the agent team. Backend: guardian/v2/stages/s07_investigate.py, guardian/agents/ */
G.page("investigate", {
  title: "Agent investigation",
  render(el, ctx) {
    G.header(el, ctx, { title: "Agent investigation", subtitle: "agents investigate and argue; code checks every quote and changes the score", noFeed: true });
    const r = ctx.result, running = ctx.status === "running";
    const map = G.html(el, '<div class="card"><div data-map></div></div>').querySelector("[data-map]");
    const pick = (k) => { const c = document.querySelector(`[data-agent="${k}"]`); if (c) { c.open = true; c.scrollIntoView({ behavior: "smooth", block: "center" }); } };
    const drawMap = () => G.agentMap(map, merge(G.agentState(), r), pick);
    drawMap();
    const feed = running ? G.feed(el, { stage: "investigate", title: "What the agents are doing now" }) : null;
    this.live = () => { drawMap(); if (feed) feed.draw(); };
    if (!r || !r.framework) {
      if (!running) G.html(el, '<div class="note">The agents have not run yet. They need the prioritised list from stage 6.</div>');
      return;
    }
    if (running) G.html(el, '<p class="muted">Below: the answers of the previous run.</p>');
    if (r.mode === "skipped") G.html(el, `<div class="note">The agents were skipped: ${G.esc(r.reason)}. Scores and fixes come from rules only.</div>`);

    G.tiles(el, [
      { label: "agent answers", value: r.runs.filter((x) => x.status === "ok").length, tone: "info" }, { label: "tool calls", value: r.runs.reduce((a, x) => a + x.tool_calls.length, 0) },
      { label: "quotes found in the evidence", value: r.quotes_kept, tone: "ok" }, { label: "quotes rejected by code", value: r.quotes_dropped, tone: r.quotes_dropped ? "med" : "none" },
      { label: "scores changed", value: r.adjustments.filter((a) => a.before.score !== a.after.score).length }]);

    const sec = G.html(el, '<div class="section"><h2>What they found</h2></div>');
    const refs = [...new Set(r.runs.map((x) => x.ref))];
    refs.forEach((ref, i) => {
      const runs = r.runs.filter((x) => x.ref === ref), adj = r.adjustments.find((a) => a.ref === ref);
      const moved = adj && adj.before.score !== adj.after.score;
      const d = G.html(sec, `<details class="card case" ${i ? "" : "open"}><summary><b>${G.esc(runs[0].title)}</b>
        ${adj ? `<span class="score">${moved ? `<s>${adj.before.score}</s> ` : ""}${G.badge(`${adj.after.band} ${adj.after.score}`, G.sevTone(adj.after.band))}</span>` : ""}</summary>
        <div class="talk">${runs.map(answer).join("")}${adj ? `<div class="turn code"><h4>Code decides</h4><ul>${adj.notes.map((n) => `<li>${G.esc(n)}</li>`).join("")}</ul></div>` : ""}</div></details>`);
      d.querySelectorAll("a[data-ev]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); const t = d.querySelector(`[id="${a.dataset.ev}"]`); if (t) { t.closest("details").open = true; t.scrollIntoView({ behavior: "smooth", block: "center" }); } }));
    });
    if (!refs.length) G.html(sec, '<p class="muted">There was no finding for the agents to investigate.</p>');

    const team = G.html(el, '<div class="section"><h2>The team</h2></div>');
    r.agents.forEach((a) => G.html(team, `<details class="card" data-agent="${G.esc(a.key)}"><summary>${G.esc(a.name)} <span class="muted">${G.esc(a.what)}</span></summary>
      <dl class="kv"><dt>How it thinks</dt><dd>${G.esc(a.method)}</dd><dt>What code does with it</dt><dd>${G.esc(a.how_code_uses_it)}</dd><dt>Model</dt><dd class="mono">${G.esc(a.model)}, then the fallback list in guardian.toml</dd>
      <dt>Built as</dt><dd>${a.stage === "investigate" ? "ADK SequentialAgent: an investigator with read-only tools, then a reporter with a fixed JSON schema" : "ADK LlmAgent with a fixed JSON schema; its facts come from code"}</dd></dl></details>`));
    G.sources(el, [{ label: "stages/investigate/result.json", path: "stages/investigate/result.json" }, { label: "events.jsonl", path: "events.jsonl" }]);

    function merge(live, res) {
      if (Object.keys(live).length || !res || !res.agents) return live;
      return Object.fromEntries(res.agents.map((a) => [a.key, { state: a.ok ? "ok" : a.skipped ? "skipped" : "idle", runs: a.ok, tools: a.tool_calls }]));
    }
    function answer(x) {
      const v = x.result, id = `${x.ref}-${x.agent}`;
      const head = `<h4>${G.esc(G.role(x.agent))} <span class="muted">${G.esc(x.model || "")}${x.seconds ? ` · ${G.secs(x.seconds)}` : ""}</span></h4>`;
      if (!v) return `<div class="turn"><h4>${G.esc(G.role(x.agent))}</h4><p class="muted">Skipped: ${G.esc(x.reason)}</p></div>`;
      const verdict = v.verdict ? G.badge(v.verdict, { upheld: "high", downgraded: "med", refuted: "ok", inconclusive: "info" }[v.verdict]) : v.app_reaches ? G.badge({ yes: "the app uses it", no: "the app does not use it", unknown: "use unknown" }[v.app_reaches], { yes: "high", no: "ok", unknown: "info" }[v.app_reaches]) : "";
      const site = v.call_site_quote && v.app_reaches === "yes" ? `<pre>${G.esc(v.call_site_file)}:${G.esc(v.call_site_line)}\n${G.esc(v.call_site_quote)}</pre>` : "";
      return `<div class="turn ai">${head}<p>${verdict} ${G.esc(v.summary || v.argument || "")}</p>${site}
        ${v.benign_explanation ? `<p><b>Harmless explanation:</b> ${G.esc(v.benign_explanation)}</p>` : ""}
        <ul class="claims">${v.claims.map((c) => `<li>${G.esc(c.text)} ${c.support_checked ? G.chip("verified", "quote checked") : G.chip("unknown", "no checked quote")} ${c.evidence_ids.map((e) => `<a href="#" data-ev="${id}-${G.esc(e)}" class="mono">${G.esc(e)}</a>`).join(" ")}</li>`).join("")}</ul>
        ${x.tool_calls.length ? `<details><summary>${x.tool_calls.length} tool call${x.tool_calls.length > 1 ? "s" : ""}</summary>${x.tool_calls.map((t) => `<div class="tool" id="${id}-${G.esc(t.evidence_id)}"><span class="mono"><b>${G.esc(t.evidence_id)}</b> ${G.esc(t.tool)}(${G.esc(Object.values(t.args).join(", "))})</span><pre>${G.esc(t.excerpt)}</pre></div>`).join("")}</details>` : ""}</div>`;
    }
  },
});
