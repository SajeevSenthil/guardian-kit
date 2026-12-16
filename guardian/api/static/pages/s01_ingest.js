/* Stage 1 page: Start & intake (M1). Backend: guardian/v2/stages/s01_ingest.py */
G.page("ingest", {
  title: "Start & intake",
  async render(el, ctx) {
    if (ctx.isNew || !ctx.wsId) return renderForm(el);
    G.header(el, ctx, { title: "Start & intake", subtitle: "a read-only snapshot of the repository and the ecosystems found in it" });
    const r = ctx.result;
    if (!r) { G.html(el, '<div class="note">The repository has not been fetched yet.</div>'); return; }

    const eco = r.ecosystems || {};
    G.tiles(el, [
      { label: "ecosystems detected", value: Object.keys(eco).length, tone: "info" },
      { label: "manifests + lockfiles", value: Object.values(eco).reduce((a, v) => a + v.manifests.length + v.lockfiles.length, 0) },
      { label: "Dockerfiles", value: (r.dockerfiles || []).length },
      { label: "CI workflows", value: (r.workflows || []).length },
      { label: "repo size (MB)", value: r.size_mb },
      { label: "code reachability for npm", value: r.deep_npm ? "yes" : "no", tone: r.deep_npm ? "ok" : "info" },
    ]);
    const src = r.source || {};
    G.card(el, {
      title: "Snapshot",
      body: `<div class="col"><div><b>Source:</b> ${G.esc(src.kind)} · <span class="mono">${G.esc(src.filename || src.value)}</span></div>
        <div><b>Ref:</b> <span class="mono">${G.esc(r.ref || "default")}</span> · <b>commit:</b> <span class="mono">${G.esc(r.sha)}</span></div>
        <div><b>Consent:</b> ${G.esc((r.consent || {}).by)} at ${G.fmtTime((r.consent || {}).at)} ${G.chip("verified", "audited")}</div></div>`,
    });
    (r.notes || []).forEach((n) => G.html(el, `<div class="note">${G.esc(n)}</div>`));
    const rows = Object.entries(eco).map(([k, v]) => ({ ecosystem: k, manifests: v.manifests, lockfiles: v.lockfiles, pinned: v.pinned }));
    const sec = G.html(el, '<div class="section"><h2>Ecosystems and the files they came from</h2></div>');
    G.table(sec, [
      { key: "ecosystem", label: "Ecosystem", render: (x) => G.badge(x.ecosystem, "info") },
      { key: "manifests", label: "Manifests", render: (x) => x.manifests.map((m) => `<div class="mono">${G.esc(m)}</div>`).join("") || '<span class="muted">—</span>' },
      { key: "lockfiles", label: "Lockfiles", render: (x) => x.lockfiles.map((m) => `<div class="mono">${G.esc(m)}</div>`).join("") || G.chip("unknown", "no lockfile") },
      { key: "pinned", label: "Pinning", render: (x) => G.esc(x.pinned) },
    ], rows, { search: false });
    if ((r.dockerfiles || []).length || (r.workflows || []).length) {
      G.card(el, { title: "Build and CI files (checked in stage 5)", body: [...(r.dockerfiles || []), ...(r.workflows || [])].map((f) => `<div class="mono">${G.esc(f)}</div>`).join("") });
    }
    G.sources(el, [{ label: "stages/ingest/result.json", path: "stages/ingest/result.json" }, { label: "workspace.json", path: "workspace.json" }, { label: "audit.jsonl", path: "audit.jsonl" }]);
  },
});


function renderForm(el) {
  G.html(el, `<div class="start"><h1>Find, fix and prove</h1><p class="lead">Give Guardian a repository. It lists the dependencies, finds the vulnerable ones, reasons about the best fixes and tests them in a sandbox.</p>
    <form class="card" data-f>
      <div class="seg3" role="radiogroup" aria-label="Where is the code?"><label><input type="radio" name="kind" value="git" checked><span>Git URL</span></label><label><input type="radio" name="kind" value="path"><span>Local folder</span></label><label><input type="radio" name="kind" value="zip"><span>Zip file</span></label></div>
      <div data-val><input type="text" name="value" placeholder="https://github.com/owner/repo" aria-label="Repository" required></div>
      <div data-zip hidden><input type="file" name="zip" accept=".zip" aria-label="Zip file"></div>
      <div><label for="by">Your name</label><input type="text" id="by" name="by" autocomplete="name" required></div>
      <label class="check"><input type="checkbox" name="consent" required><span>I am allowed to analyse this repository.</span></label>
      <label class="check"><input type="checkbox" name="trial" checked><span>Test the recommended fixes without asking me first.<small>Only in a throwaway copy inside a container. Accepting a fix stays your decision. Untick this to review every fix before it is tested.</small></span></label>
      <details><summary>More options</summary><div class="col"><div><label for="ref">Branch, tag or commit</label><input type="text" id="ref" name="ref" placeholder="default branch"></div>
        <label class="check"><input type="checkbox" name="offline"><span>Run without AI agents (rules only)</span></label></div></details>
      <div class="row"><button class="btn btn-primary btn-l" type="submit">Analyse and fix</button><span data-msg role="status"></span></div>
    </form>
    <p class="muted">Guardian reads the files and never runs project code on this computer. Project code runs only in the container, without network access during the tests.</p></div>`);
  const form = el.querySelector("[data-f]"), val = form.elements.value;
  form.addEventListener("change", () => {
    const k = form.elements.kind.value;
    form.querySelector("[data-val]").hidden = k === "zip"; form.querySelector("[data-zip]").hidden = k !== "zip";
    val.required = k !== "zip"; val.placeholder = k === "git" ? "https://github.com/owner/repo" : "C:\\path\\to\\project";
  });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = form.elements, msg = form.querySelector("[data-msg]"), btn = form.querySelector("button");
    msg.textContent = "Starting"; btn.disabled = true;
    try {
      let res;
      const opts = f.offline.checked ? { mode: "offline" } : {};
      if (f.kind.value === "zip") {
        if (!f.zip.files[0]) throw new Error("Choose a zip file.");
        const fd = new FormData();
        fd.append("file", f.zip.files[0]); fd.append("consent_by", f.by.value); fd.append("consent", f.consent.checked); if (f.ref.value) fd.append("ref", f.ref.value);
        fd.append("auto", "true"); fd.append("trial", f.trial.checked); fd.append("offline", f.offline.checked);
        res = await G.api("/api/ws/upload", { method: "POST", body: fd });
      } else {
        res = await G.api("/api/ws", { method: "POST", body: { kind: f.kind.value, value: f.value.value, ref: f.ref.value || null, consent_by: f.by.value, consent: f.consent.checked, auto: true, trial: f.trial.checked, opts } });
      }
      await G.selectWorkspace(res.id);
      location.hash = "#/overview";
    } catch (err) { msg.innerHTML = `<span class="err">${G.esc(err.message)}</span>`; btn.disabled = false; }
  });
}
