/* Stage 9 page: the proof. Backend: guardian/v2/stages/s09_verify.py, guardian/v2/sandbox.py */
G.page("verify", {
  title: "Sandbox verification",
  render(el, ctx) {
    G.header(el, ctx, { title: "Sandbox verification", subtitle: "the fix is installed, tested and rescanned in an isolated container" });
    const r = ctx.result;
    if (!r) { if (ctx.status !== "running") G.html(el, '<div class="note">Nothing was tested yet. Approve fixes on the <a href="#/remedies">Remedies</a> page, or start a run that allows sandbox trials.</div>'); return; }
    if (!r.attempts) { G.html(el, '<div class="note">This result comes from an older version. Run this stage again.</div>'); return; }
    if (ctx.status === "running") G.html(el, '<p class="muted">Below: the result of the previous attempt.</p>');
    const T = { VERIFIED: "ok", PARTIAL: "med", FAILED: "crit" }, S = { pass: ["ok", "passed"], fail: ["crit", "failed"], warn: ["med", "passed with a warning"], "not-run": ["none", "not proven"] };
    G.html(el, `<div class="verdict ${T[r.verdict]}"><b>${G.esc(r.verdict)}</b><span>${G.esc(r.headline)}<br><small>${G.esc(r.why_verdict)}</small></span></div>`);

    const two = G.html(el, '<div class="split"><div></div><div></div></div>'), L = two.children[0], R = two.children[1];
    G.card(L, { title: "Checks", body: `<ul class="checks">${r.checks.map((c) => `<li class="t-${S[c.status][0]}"><i></i><div><b>${G.esc(c.label)}</b> <span class="muted">${S[c.status][1]}</span><br>${G.esc(c.detail)} ${c.log ? `<a href="${G.fileUrl(c.log)}" target="_blank" rel="noopener">log</a>` : ""}</div></li>`).join("")}</ul>` });

    if (r.after_total !== null) {
      const m = Math.max(r.before_total, r.after_total, 1);
      G.card(R, { title: "Known vulnerabilities in the project", body: `<div class="ba"><span>Before</span><i><b class="crit" style="width:${100 * r.before_total / m}%"></b></i><strong>${r.before_total}</strong></div><div class="ba"><span>After</span><i><b class="ok" style="width:${100 * r.after_total / m}%"></b></i><strong>${r.after_total}</strong></div>
        <p class="muted">Same scanners, same databases, counted per package version.</p>` });
    }
    Object.entries(r.tests || {}).forEach(([root, t]) => {
      const row = (n, x, log) => `<tr><td>${n}</td><td>${G.esc({ ok: "yes", fail: "no", none: "nothing to install", error: "not run" }[x.install] || x.install)}</td><td>${x.tests === "none" ? "no tests run" : x.counts ? `${x.counts.passed} passed, ${x.counts.failed} failed` : G.esc({ ok: "passed", fail: "failed" }[x.tests] || x.tests)}</td><td>${G.secs(x.seconds)}</td><td>${log ? `<a href="${G.fileUrl(log)}" target="_blank" rel="noopener">log</a>` : ""}</td></tr>`;
      G.card(R, { title: `Project tests${root === "." ? "" : " in " + root}`, body: `<table class="table"><tr><th></th><th>Installs</th><th>Tests</th><th>Time</th><th></th></tr>${row("Without the fix", t.before, t.baseline_log)}${row("With the fix", t.after, t.log)}</table>
        <p class="muted">${G.esc(t.after.image || "")}${t.after.network_off ? ". The container was taken off every network before any project code ran." : ""}</p>` });
    });

    if (r.attempts.length > 1 || r.attempts[0].diagnosis) {
      const s = G.html(el, '<div class="section"><h2>Attempts</h2><ol class="attempts"></ol></div>').querySelector("ol");
      r.attempts.forEach((a, i) => {
        const prev = i ? r.attempts[i - 1] : null, d = a.diagnosis;
        const dropped = prev ? prev.plans.filter((p) => !a.plans.some((q) => q.title === p.title)).map((p) => p.title) : [];
        G.html(s, `<li class="t-${T[a.verdict]}"><div class="row"><b>Attempt ${a.attempt}</b> ${G.badge(a.verdict, T[a.verdict])} <span class="muted">${a.plans.length} fixes, ${a.fixed} of ${a.total} targeted findings gone</span></div>
          ${dropped.length ? `<p>Changed from the attempt before: no longer "${dropped.map(G.esc).join('", "')}".</p>` : ""}<p>${G.esc(a.why)}</p>
          ${d ? `<div class="${d.by === "agent" ? "ai-box" : "note"}"><b>Diagnosis:</b> ${G.esc(d.root_cause)}${d.culprit ? `<br><b>Responsible fix:</b> ${G.esc(d.culprit.title)}` : ""}${d.disagreement ? `<br>${G.esc(d.disagreement)}` : ""}</div>
            <details><summary>How code ranked the suspects</summary><ul>${d.ranked.slice(0, 5).map((x) => `<li>${G.esc((a.plans.find((p) => p.id === x.plan) || {}).title || x.plan)}: <span class="mono">${x.points}</span> ${G.esc(x.why)}</li>`).join("")}</ul></details>` : ""}</li>`);
      });
    }

    if (r.per_plan.length) {
      const s = G.html(el, '<div class="section"><h2>Result per fix</h2></div>');
      G.table(s, [{ key: "title", label: "Fix", render: (p) => `<b>${G.esc(p.title || p.package)}</b>` }, { key: "gone", label: "Gone", render: (p) => `${p.gone.length} of ${p.targets}` },
        { key: "still_present", label: "Still there", render: (p) => p.still_present.map((x) => `<div class="mono">${G.esc(x.advisory)}</div>`).join("") || "none" },
        { key: "unknown", label: "Could not recheck", render: (p) => p.unknown.length || "none" }], r.per_plan, { search: false });
    }
    if (r.new_vulnerabilities.length) G.card(el, { title: "New vulnerabilities after the fix", tone: "crit", body: r.new_vulnerabilities.map((x) => `<div>${G.badge(x.severity, G.sevTone(x.severity))} <b>${G.esc(x.package)}</b> ${G.esc(x.version)} <span class="mono">${G.esc(x.ids[0])}</span></div>`).join("") });
    if (r.sbom_diff) {
      const d = r.sbom_diff;
      G.card(el, { body: `<details><summary>What changed in the dependency tree: ${d.changed.length} changed, ${d.added.length} added, ${d.removed.length} removed</summary><table class="table"><tr><th>Package</th><th>Before</th><th>After</th></tr>${[...d.changed, ...d.added.map((x) => ({ ...x, before: "not installed" })), ...d.removed.map((x) => ({ ...x, after: "removed" }))].slice(0, 80).map((x) => `<tr><td><b>${G.esc(x.name)}</b></td><td class="mono">${G.esc(x.before)}</td><td class="mono">${G.esc(x.after)}</td></tr>`).join("")}</table></details>` });
    }
    if (r.remaining.length) {
      const s = G.html(el, `<div class="section"><h2>Still open</h2><p class="muted">Known vulnerabilities that no tested fix covers. They are listed so nobody reads "${G.esc(r.verdict.toLowerCase())}" as "clean".</p></div>`);
      G.table(s, [{ key: "severity", label: "Severity", render: (x) => G.badge(x.severity, G.sevTone(x.severity)) }, { key: "name", label: "Package", render: (x) => `<b>${G.esc(x.name)}</b> <span class="mono">${G.esc(x.version)}</span>` },
        { key: "advisory", label: "Advisory", render: (x) => `<span class="mono">${G.esc(x.advisory)}</span>` }, { key: "fixed", label: "Fixed in", render: (x) => G.esc((x.fixed || []).join(", ") || "no fix") }], r.remaining, { pageSize: 15 });
    }

    if (r.patch && ctx.status !== "running") {
      const a = r.adoption;
      const c = G.card(el, { title: "Use this fix", body: a ? `<p><b>${G.esc(a.by)}</b> ${G.esc(a.decision)} this fix on ${G.fmtTime(a.at)}. ${G.esc(a.note || "")}</p><a class="btn btn-primary" href="${G.fileUrl(r.patch)}" download="guardian-fix.patch">Download the patch</a> <span class="muted">Apply it in your repository with <span class="mono">git apply guardian-fix.patch</span></span>`
        : `<p>Guardian has only changed a throwaway copy. Whether the fix goes into your project is your decision.${r.verdict === "FAILED" ? " This fix failed, so it can only be rejected." : ""}</p><div class="row"><input type="text" data-by placeholder="Your name" style="max-width:220px" aria-label="Your name"><input type="text" data-note placeholder="Comment (optional)" style="max-width:320px" aria-label="Comment">
          <button class="btn btn-primary" data-d="accept" ${r.verdict === "FAILED" ? "disabled" : ""}>Accept the fix</button><button class="btn" data-d="reject">Reject</button><a href="${G.fileUrl(r.patch)}" target="_blank" rel="noopener">View the patch</a></div>` });
      c.addEventListener("click", async (e) => {
        if (!e.target.dataset.d) return;
        try { await G.api(`/api/ws/${ctx.wsId}/adoption`, { method: "POST", body: { decision: e.target.dataset.d, approver: c.querySelector("[data-by]").value, note: c.querySelector("[data-note]").value, patch_sha256: r.patch_sha256 } }); G.rerender(); } catch (x) { alert(x.message); }
      });
    }
    G.sources(el, [{ label: "stages/verify/result.json", path: "stages/verify/result.json" }, { label: "fix.patch", path: r.patch }, { label: "audit.jsonl", path: "audit.jsonl" }]);
  },
});
