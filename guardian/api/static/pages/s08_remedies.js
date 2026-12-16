/* Stage 8 page: recommended fixes with their reasoning, and the human decision. Backend: s08_remedies.py + routes_approval.py */
G.page("remedies", {
  title: "Remedies",
  render(el, ctx) {
    G.header(el, ctx, { title: "Remedies", subtitle: "agents propose and compare fixes; code measures them and chooses" });
    const r = ctx.result;
    if (!r) { if (ctx.status !== "running") G.html(el, '<div class="note">Not run yet. It needs the prioritised list from stage 6.</div>'); return; }
    if (!r.traces) { G.html(el, '<div class="note">These plans come from an older version. Run this stage again.</div>'); return; }
    const act = r.plans.filter((p) => p.kind !== "manual"), pending = act.filter((p) => p.decision.status === "pending"), busy = ctx.status === "running";
    const count = (m) => r.plans.filter((p) => p.reasoning.method === m).length;
    G.tiles(el, [
      { label: "packages planned", value: r.plans.length, tone: "info" }, { label: "can be fixed automatically", value: act.length, tone: "ok" },
      { label: "findings these fixes remove", value: act.reduce((a, p) => a + p.target_pairs.length, 0), tone: "ok" },
      { label: "chain, tree, graph", value: `${count("cot")}, ${count("tot")}, ${count("got")}` }, { label: "npm dry runs", value: r.cost.dry_runs }]);
    if (r.agent.mode === "skipped") G.html(el, `<div class="note">The planner agent was skipped: ${G.esc(r.agent.reason)}. The options were compared by score only.</div>`);
    (r.blocked || []).forEach((b) => G.html(el, `<div class="note warn"><b>Planned again without ${G.esc(b.key.split(":").slice(1).join(":"))} ${G.esc(b.all ? "" : b.version || "removal")}.</b> Attempt ${b.attempt} failed in the sandbox: ${G.esc(b.why)} <a href="#/verify">See the attempts</a></div>`));
    if (r.joint) G.html(el, `<div class="note ${r.joint.ok ? "" : "warn"}"><b>All fixes together:</b> ${G.esc(r.joint.text)}.${(r.joint.set_aside || []).map((x) => ` ${G.esc(x.package)} was set aside.`).join("")}</div>`);

    if (!r.sent && act.length) {
      const bar = G.html(el, `<div class="card review"><h3>Your review</h3><p>Approve what may be tried in the sandbox. The sandbox works on a throwaway copy; your repository is not changed.</p>
        <div class="row"><input type="text" data-by placeholder="Your name" style="max-width:240px" aria-label="Your name"><button class="btn btn-primary" data-all ${busy ? "disabled" : ""}>Approve ${pending.length === act.length ? "all" : "the other " + pending.length} and test</button>
        <button class="btn" data-send ${pending.length || busy ? "disabled" : ""}>Test the approved fixes</button><span class="muted">${act.length - pending.length} of ${act.length} decided</span></div></div>`);
      if (G.lastName) bar.querySelector("[data-by]").value = G.lastName;
      const send = async () => { await G.api(`/api/ws/${ctx.wsId}/remedies/send-to-sandbox`, { method: "POST" }); location.hash = "#/verify"; await G.refresh(); };
      bar.querySelector("[data-all]").addEventListener("click", async () => { try { for (const p of pending) await decide(p, "approve"); await send(); } catch (e) { alert(e.message); G.rerender(); } });
      bar.querySelector("[data-send]").addEventListener("click", () => send().catch((e) => alert(e.message)));
    }
    async function decide(p, decision) {
      const by = (el.querySelector("[data-by]") || {}).value || "";
      if (!by.trim()) throw new Error("Enter your name first: it is recorded with the decision.");
      G.lastName = by;
      await G.api(`/api/ws/${ctx.wsId}/plans/${p.id}/decision`, { method: "POST", body: { decision, approver: by, plan_hash: p.plan_hash } });
    }

    const shown = new Set(); let opened = false;
    r.plans.forEach((p) => {
      const t = r.traces.find((x) => x.id === p.reasoning.trace), st = p.decision.status, f = p.facts;
      const open = t && t.method !== "cot" && !opened; if (open) opened = true;
      const c = G.html(el, `<section class="card plan ${p.kind === "manual" ? "manual" : ""}">
        <div class="row"><h2>${G.esc(p.kind === "manual" ? p.name + ": no automatic fix" : p.title)}</h2>${G.badge(`${p.priority.band} ${p.priority.score}`, G.sevTone(p.priority.band))}<span class="grow"></span>${p.kind === "manual" ? "" : G.badge({ pending: "waiting for review", approved: p.decision.mode === "trial-authorised" ? "sandbox trial allowed" : "approved", rejected: "rejected", deferred: "deferred" }[st], { approved: "ok", rejected: "crit" }[st] || "info")}</div>
        ${p.kind === "manual" ? `<p>${G.esc(p.reason)}</p>` : `<p>Removes <b>${p.target_pairs.length} of ${f.total}</b> findings. ${f.new === null ? "New advisories: unknown." : f.new.length ? `Adds ${f.new.length} advisories.` : "Adds no known advisory."} ${{ major: "Major version change.", minor: "Minor version change.", patch: "Patch release." }[f.jump] || ""} ${f.dry_run ? `Dry run: ${G.esc(f.dry_run.text)}.` : ""}</p>
          ${p.breaking_notes ? `<div class="ai-box">${G.esc(p.breaking_notes)}</div>` : ""}`}
        ${p.not_covered.length && p.kind !== "manual" ? `<p class="muted">Not covered: ${[...new Set(p.not_covered.map((x) => `${x.advisory} in ${x.version} (${x.why})`))].slice(0, 4).map(G.esc).join("; ")}</p>` : ""}
        <details class="how" ${open ? "open" : ""}><summary>How this was chosen</summary><div class="tabsbox"></div></details></section>`);
      const tabs = [];
      if (t) tabs.push(G.method(t.method));
      if (p.edits.length) tabs.push("Changes");
      if (p.options.length > 1) tabs.push("Options");
      const body = document.createElement("div");
      if (tabs.length) {
        const holder = c.querySelector(".tabsbox");
        G.tabs(holder, tabs, (n) => {
          body.innerHTML = "";
          if (n === "Changes") {
            G.html(body, `<ul class="edits">${p.edits.map((e) => `<li><span class="mono">${G.esc(e.file)}${e.line ? ":" + e.line : ""}</span> ${G.esc(e.note || "")}</li>`).join("")}</ul><pre data-d>Loading</pre>`);
            fetch(G.fileUrl(p.patch)).then((x) => x.text()).then((x) => { const d = body.querySelector("[data-d]"); if (d) d.innerHTML = x.split("\n").map((l) => `<span class="${l[0] === "+" && !l.startsWith("+++") ? "add" : l[0] === "-" && !l.startsWith("---") ? "del" : ""}">${G.esc(l)}</span>`).join("\n"); });
          } else if (n === "Options") {
            G.html(body, `<table class="table"><tr><th>Option</th><th>Score V</th><th>Measured facts</th></tr>${[...p.options].sort((a, b) => b.value - a.value).map((o) => `<tr><td><b>${G.esc(o.title)}</b></td><td class="mono">${o.value}</td><td class="muted">${G.esc(o.facts)}</td></tr>`).join("")}</table>
              <p class="muted">V = ${r.weights.fixed} × removed − ${r.weights.new} × added − ${r.weights.breaking} × breaking risk − ${r.weights.size} × size. Each part is between 0 and 1; unknown counts as one half. An option known to add a vulnerability loses 1 more, because the sandbox would reject it.</p>`);
          } else {
            G.html(body, `<p class="muted">Why this method: ${G.esc(t.route_reason)}.</p>`);
            if (t.method === "got" && shown.has(t.id)) { G.html(body, `<p>This package is part of the joint plan drawn above (${G.esc(t.title)}).</p><button class="btn btn-s">Draw it here too</button>`).addEventListener("click", (e) => { e.target.remove(); G.trace(body, t); }); } else { shown.add(t.id); G.trace(body, t); }
            if (t.comparison) G.html(body, `<div class="ai-box">${G.esc(t.comparison)}</div>`);
            G.html(body, `<p class="muted">Decision: ${G.esc(p.reasoning.because)}.</p>`);
          }
        });
        holder.appendChild(body);
      }
      if (!r.sent && p.kind !== "manual") {
        const b = G.html(c, `<div class="row"><button class="btn btn-s" data-x="approve">Approve</button><button class="btn btn-s" data-x="reject">Reject</button><button class="btn btn-s" data-x="defer">Defer</button><span class="mono muted" title="${G.esc(p.plan_hash)}">plan ${G.esc(p.plan_hash.slice(0, 12))}</span></div>`);
        b.addEventListener("click", async (e) => { if (!e.target.dataset.x) return; try { await decide(p, e.target.dataset.x); G.rerender(); } catch (x) { alert(x.message); } });
      } else if (st !== "pending") G.html(c, `<p class="muted">${G.esc(p.decision.by)}, ${G.fmtTime(p.decision.at)}. ${G.esc(p.decision.note || "")} <span class="mono">plan ${G.esc(p.plan_hash.slice(0, 12))}</span></p>`);
    });
    if (!r.plans.length) G.html(el, '<div class="note">No vulnerable package was found, so there is nothing to fix.</div>');
    G.sources(el, [{ label: "stages/remedies/result.json", path: "stages/remedies/result.json" }, { label: "approved_set.json", path: r.approved_set }]);
  },
});
