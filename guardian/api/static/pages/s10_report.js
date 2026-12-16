/* Stage 10 page: Report. Backend: guardian/v2/stages/s10_report.py */
G.page("report", {
  title: "Report",
  render(el, ctx) {
    G.header(el, ctx, { title: "Report", subtitle: "what was found, what was recommended, what was proven, and who decided" });
    const r = ctx.result;
    if (!r) { if (ctx.status !== "running") G.html(el, '<div class="note">The report is written at the end of a run. It can be made at any time and lists missing stages as not run.</div>'); return; }
    if (!r.agents) { G.html(el, '<div class="note">This report comes from an older version. Run this stage again.</div>'); return; }
    const v = r.verification || {}, f = r.files || {}, vs = (r.vulnerabilities || {}).by_severity || {};
    G.html(el, `<div class="verdict ${{ VERIFIED: "ok", PARTIAL: "med", FAILED: "crit" }[v.verdict] || "none"}"><b>${G.esc(v.verdict || "not run")}</b><span>${G.esc(v.headline || "No fix was tested in this run.")}</span></div>`);
    G.html(el, `<div class="row section">${[["Report (Markdown)", f.md], ["Report (JSON)", f.json], ["Tested patch", f.patch], ["SBOM CycloneDX", f.sbom_cdx], ["SBOM SPDX", f.sbom_spdx], ["Audit log", f.audit]].filter((x) => x[1]).map(([l, p]) => `<a class="btn" href="${G.fileUrl(p)}" target="_blank" rel="noopener">${G.esc(l)}</a>`).join("")}</div>`);
    G.tiles(el, [{ label: "components", value: (r.sbom || {}).components }, { label: "critical", value: vs.critical, tone: "crit" }, { label: "high", value: vs.high, tone: "high" },
      { label: "vulnerabilities after the fix", value: v.after_total ?? undefined, tone: "ok" }, { label: "agent answers", value: r.agents.answers }, { label: "sandbox attempts", value: r.attempts.length }]);
    G.card(el, { title: "Recommended fixes", body: `<table class="table"><tr><th>Package</th><th>Recommendation</th><th>Reasoning</th><th>Removes</th><th>Decision</th></tr>${r.plans.map((p) => `<tr><td><b>${G.esc(p.package)}</b> <span class="mono">${G.esc(p.from)}</span></td><td>${G.esc(p.kind === "manual" ? "No automatic fix: " + p.reason : p.title)}</td><td>${G.esc(G.method(p.method))}</td><td>${p.removes}</td><td>${G.esc(p.decision.status)}${p.decision.by ? ` by ${G.esc(p.decision.by)}` : ""}</td></tr>`).join("")}</table>` });
    G.card(el, { title: "Top risks", body: r.top_risks.map((t) => `<div class="risk"><b>${t.rank}. ${G.esc(t.title)}</b> ${G.badge(`${t.band} ${t.score}`, G.sevTone(t.band))}${t.after_agents && t.after_agents.score !== t.score ? ` ${G.badge(`${t.after_agents.score} after the agents`, "info")}` : ""}<div class="muted">${G.esc(t.why)}</div></div>`).join("") || '<span class="muted">not run</span>' });
    const two = G.html(el, '<div class="split"><div></div><div></div></div>');
    G.card(two.children[0], { title: "Stages", body: `<table class="table">${r.stages.map((s) => `<tr><td><span class="status ${s.status}"></span> <b>${G.esc(s.title)}</b></td><td>${G.esc(s.status.replace("_", " "))}</td><td>${G.secs(s.seconds)}</td><td>${s.file ? `<a href="${G.fileUrl(s.file)}" target="_blank" rel="noopener">data</a>` : ""}</td></tr>`).join("")}</table>` });
    G.card(two.children[1], { title: "Evidence", body: `<dl class="kv"><dt>Commit</dt><dd class="mono">${G.esc(r.sha)}</dd><dt>Audit log</dt><dd>${r.audit.ok ? G.badge("intact", "ok") : G.badge("not intact", "crit")} ${G.esc(r.audit.detail)}</dd><dt>Started by</dt><dd>${G.esc((r.consent || {}).by)}</dd>
      <dt>Sandbox trials</dt><dd>${r.trial_authorisation ? `allowed by ${G.esc(r.trial_authorisation.by)}` : "reviewed one by one"}</dd><dt>Quotes</dt><dd>${r.agents.quotes_kept ?? 0} confirmed, ${r.agents.quotes_dropped ?? 0} rejected</dd>
      <dt>Models</dt><dd>${r.agents.models.map(G.esc).join(", ") || "none"}</dd><dt>Tools</dt><dd>${Object.entries(r.tool_versions).map(([k, x]) => `${G.esc(k)} ${G.esc(x || "missing")}`).join(", ")}</dd></dl>` });
    G.sources(el, [{ label: "stages/report/result.json", path: "stages/report/result.json" }]);
  },
});
