# Guardian v2: architecture and approach

Guardian v2 analyses **any repository** in a web UI. **One click runs all ten stages**, and every page shows its
results as soon as its stage is done:
- an SBOM, then a dependency graph with evidence;
- vulnerabilities from two scanners, then supply-chain signals;
- a prioritised risk report, then an investigation by AI agents (Google ADK);
- remedies chosen by agentic reasoning (Chain, Tree or Graph of Thoughts) and measured by code;
- a sandbox proof with a repair loop, a person's decision, then a report.

Start it with `python -m guardian ui` and open http://127.0.0.1:8080.

![Guardian v2 architecture](architecture_v2.png)

Diagram source: [`architecture_v2.mmd`](architecture_v2.mmd). GitHub draws Mermaid, so the source
can also be pasted into any Markdown file.

---

## 1. The approach in six rules

1. **Tools first, our code second.** Standard tools do the heavy lifting: Syft (SBOM), OSV-Scanner
   and Grype (vulnerabilities), deps.dev (dependency trees), EPSS and CISA KEV (exploit data). Our
   code merges, cross-checks, scores and explains.
2. **Code decides, AI explains.** Scores, verdicts, plans and pass/fail are computed by
   deterministic code. The AI agents only investigate, explain and challenge. Their claims are
   labelled *inferred*, and every quote is checked word for word against the evidence.
3. **A person allows every sandbox trial and decides on every fix.** There are two ways to allow a trial. On the start form, a
   named person can allow sandbox trials of whatever Guardian recommends (ticked by default). Otherwise the run waits, and each plan is
   approved, rejected or deferred in the UI. Both are bound to the plan's SHA-256 hash and written to a hash-chained audit log, with the
   mode (`trial-authorised` or `reviewed`). **Accepting** the tested fix is always a separate decision by a named person. Guardian
   never changes the source repository; the person downloads a patch.
4. **Nothing from the repository runs on the host.** Clones run with git hooks off, npm only resolves versions (`--package-lock-only
   --ignore-scripts`), and the project is installed and tested only in a container: no host folder mounted, no environment variables
   passed in, limits on memory and processes, and no network before any test runs. If the network cannot be cut, the tests do not run.
5. **Unknown is never zero.** A tool that did not run shows **not run**, never "0 found". An unknown
   scoring factor lowers confidence instead of lowering the score.
6. **Everything is a file.** Each stage writes `workspaces/<id>/stages/<stage>/result.json`. Every
   page ends with "Source files" links to the exact files behind its numbers.

---

## 2. The 10 stages: what, how, where

Each stage is one backend file (`guardian/v2/stages/sNN_<name>.py`, function `run_<name>`) and one
page (`guardian/api/static/pages/sNN_<name>.js`) with the same number and name.

| # | Stage (page) | What it does | Built with | Output |
|---|---|---|---|---|
| 1 | Start & intake | Fetches the repo (git URL, zip or folder) and detects every ecosystem, Dockerfile and CI workflow; records consent | git (`--depth 50`, hooks off, size cap), safe unzip | `stages/ingest/result.json` |
| 2 | Inventory & SBOM | Lists every package; direct/transitive and dev from the manifests; cross-checks npm against the v1 parser | **Syft 1.57.2** → CycloneDX + SPDX | `stages/sbom/` |
| 3 | Dependency graph | Who pulls in what, with evidence for every edge; depth, paths, fan-in | Syft relationships, v1 lockfile lines, **deps.dev** API, BFS | `stages/graph/result.json` |
| 4 | Vulnerabilities | Finds advisories, merged across tools by alias (CVE/GHSA/PYSEC); tool agreement; EPSS and KEV | **OSV-Scanner 2.7.1**, **Grype 0.122.1**, v1 OSV (npm), FIRST EPSS, CISA KEV | `stages/vulns/` |
| 5 | Supply-chain signals | Risks with no CVE: unpinned versions, URL/VCS sources, custom index, floating images, `curl \| sh`, unpinned actions, write-all tokens | Rules over files (+ v1 rules for npm) | `stages/signals/result.json` |
| 6 | Prioritised risk | `30·severity + 25·exploitability + 20·reachability + 15·exposure + 10·fix`, guardrails, confidence and range, code-written reasons | v1 scoring (npm, with reachability) + an adapter for every ecosystem | `stages/prioritise/result.json` |
| 7 | Agent investigation | Agents read the advisory, the code and the dependency path with tools; code checks every quote and adjusts the score | **Google ADK**, Gemini, quote checker, JSON schema | `stages/investigate/result.json` |
| 8 | Remedies | Builds and measures the options for every package, reasons with Chain, Tree or Graph of Thoughts, checks all fixes together; patch and `plan_hash` per plan | Google ADK, npm dry runs, PyPI metadata, OSV, SHA-256 | `stages/remedies/` |
| 9 | Sandbox verification | Tests the project **without and with** the fix in a container, rescans, compares; on failure: diagnosis, new plan, new trial (at most 2 times) | git, npm, Docker, Syft, Grype, OSV-Scanner | `stages/verify/` |
| 10 | Report | Stage coverage, top risks, plans, verdict, audit-chain check, downloads | own code | `stages/report/` |

**Stage dependencies** (`guardian/v2/runner.py`):
- sbom ← ingest;
- graph, vulns and signals ← sbom;
- prioritise ← vulns + signals + graph;
- investigate and remedies ← prioritise;
- verify ← remedies (after a trial permission or "Approve and test");
- report ← whatever has run.

Re-running a stage marks every later stage **stale**.

**Verify verdicts:**
- **VERIFIED:** every check passed, including the tests in Docker.
- **PARTIAL:** nothing failed, but something did not run or passed only with a warning.
- **FAILED:** any check failed.

---

## 3. The AI agents (5) on Google ADK

Each agent is an ADK `LlmAgent` with its own instruction, its own read-only tools and a fixed answer schema
(`guardian/agents/team.py`). The *Agent investigation* page draws the team and shows who is working, live.

| Agent | When | What it produces | What code does with it |
|---|---|---|---|
| Change Detective | Supply-chain signals | What the change does and what attack it resembles | Shown only; never changes the score |
| Risk Analyst | Top vulnerabilities | Vulnerable function and whether the app calls it, with quotes | Changes reachability only if the quoted call site exists |
| Refuter | After the analyst | upheld / downgraded / refuted / inconclusive | Fixed rules; "refuted" only marks a *candidate* for a person |
| Remediation Planner | Stage 8 | Reasoning steps, reviews of options, joint plans | Every option is measured by code; code makes the choice |
| Diagnostician | A failed sandbox trial | Root cause and the responsible fix | Accepted only if the log does not clearly point at another fix |

- **Order:** the Change Detective and the Risk Analyst work first, then the Refuter argues against each result. Guardian's code passes
  the results on; agents do not talk to each other directly.
- **Tools:** finding, advisory, use in the code, source lines, dependency path. At most 6 tool calls per run.
- **Failure:** a slow or overloaded model is replaced by the next key or model in `guardian.toml`. If nothing answers, the step
  is shown as skipped with the reason, and the rule-based result is used.

---

## 3b. Remedy recommendation: Chain, Tree and Graph of Thoughts

**1. Options (code).** For each vulnerable package Guardian lists real versions from the registry, removal when nothing imports the
package, and "change nothing". It measures every option: advisories fixed, advisories added, size of the version jump, conflicts with
other packages, supported runtime.

**2. Score (code).** `V = 0.55·fixed − 0.20·new − 0.20·breaking − 0.05·size`, each part from 0 to 1. Unknown counts as one half.
An option known to add a vulnerability loses 1 more, so it never beats changing nothing.

**3. Router (code).** The reasoning method depends on the problem, and the reason is shown:

| Situation | Method | What happens |
|---|---|---|
| One option fixes everything without a major change | **Chain of Thoughts** | One line of reasoning over the measured options |
| Every complete fix has a side effect | **Tree of Thoughts** | Options are reviewed, the best two are checked with a dry run, the rest is pruned; if both fail, the next one is opened |
| Packages limit each other's versions | **Graph of Thoughts** | Options of several packages are merged into one joint plan, checked, and refined with the conflict as feedback |

**4. Choice (code).** The agent's choice counts when its score is within 0.05 of the best. Otherwise the best measured option wins, and
the page says so. An invented version is rejected because the registry does not list it.

**5. All fixes together (code).** npm resolves the whole tree with all fixes, and every package it adds is looked up in OSV. PyPI pins
are compared by their published requirements. A fix that brings in a vulnerability is swapped for its next best option or set aside.

**6. Proof and repair.** If the sandbox rejects the result, code ranks the suspects from the error message, the first application line
in the stack trace and the dependency tree; the Diagnostician explains. That version and all later ones are ruled out, and Guardian plans
again. A package that fails twice is left out, and the last attempt leaves out every package blamed so far, so the other fixes still get their proof.
An npm override that gives a package a version outside the range it declares (with a breaking jump) is detected in the resolved tree and replaced by a version that fits, when one exists. A person's rejection survives planning again.

Code: `guardian/v2/reasoning/candidates.py` (options, facts, score), `engine.py` (router, chain, tree, graph, joint check),
`guardian/agents/diagnose.py`, `guardian/v2/pipeline.py` (the loop). To compare the methods: `scripts/evaluate.py`.

---

## 4. Code map: where to find what

```
guardian/
  cli.py                       commands: ui · ws create|status|list · stage <name> --ws <id> [--until]
  api/
    app.py                     FastAPI app: mounts the two routers and the static UI
    routes_workspaces.py       POST /api/ws, /api/ws/upload · GET /api/ws/{id} · run a stage / run until · files
    routes_approval.py         POST …/plans/{plan}/decision · /remedies/send-to-sandbox · /adoption (the decisions of a person)
    static/
      index.html               page shell: top bar, left navigation, page area
      live.js                  run bar, live activity, agent map, reasoning graphs, overview page
      app.js                   shared helpers (G.*): api, header, tiles, table, tabs, badges, chips, sources
      styles.css               the one stylesheet (light and dark)
      pages/s01_ingest.js … s10_report.js     one page per stage
  v2/
    workspace.py               Workspace: workspaces/<id>/ (workspace.json, src/, stages/, audit.jsonl)
    pipeline.py                one-click run, waiting for a review, repair loop, recovery after a restart
    reasoning/                 options, score, router, Chain / Tree / Graph of Thoughts
    sandbox.py                 the container: create, copy in, install, cut the network, test
    edits.py, registry.py, semver.py   manifest edits and npm dry runs · npm, PyPI and OSV lookups · version rules
    runner.py                  stage registry, order, dependencies, stale marking, run_until
    bridge.py                  runs the v1 engine on a workspace (npm deep layer)
    tools.py                   find_tool / tool_version (tools/bin first, then PATH)
    proc.py                    run() for subprocesses, offline(), now()
    identity.py                norm_name, norm_version, purl_type, norm_purl, vkey (shared by all stages)
    stages/
      s01_ingest.py            check_git_url, _safe_unzip, detect, run_ingest
      s02_sbom.py              run_syft, direct_deps, components_from_syft, run_sbom
      s03_graph.py             depsdev_resolve, _paths (BFS), run_graph
      s04_vulns.py             records_from_osv_scanner / _grype / _v1, merge, run_vulns
      s05_signals.py           repo_signals, manifest_signals, run_signals
      s06_prioritise.py        _generic_vuln_factors, why_text, vs_next_text, initial_vs_final, run_prioritise
      s07_investigate.py       run_investigate, apply_findings (what an agent answer may change)
      s08_remedies.py          run_remedies, record_decision, apply_trial_authorisation, freeze_approved
      s09_verify.py            judge_tests, rescan, compare, run_verify, record_adoption
      s10_report.py            run_report
  agents/                      adk_runtime.py (Google ADK, keys, models), team.py, repo_tools.py, diagnose.py; the rest is v1
  prioritise.py, scoring.py, reachability.py, enrich.py, remediate.py, validate.py, …   v1 engine (reused)
fastpath/build.py              v1 day-1 engine (npm lockfile → SBOM, graph, OSV, sabotage rules)
scripts/setup_tools.py         downloads Syft / OSV-Scanner / Grype into tools/bin and checks SHA-256
tests/unit/test_v2_core.py     workspace, allow-list, zip safety, runner, file endpoint, API
tests/unit/test_v2_detect.py   tool merge, not-run handling, explanations
tests/unit/test_v2_reasoning.py  options, score, router, the three methods, npm edits, checks of the resolved tree
tests/unit/test_v2_pipeline.py   sandbox verdicts, repair loop, diagnosis, agent rules, HTTP security
scripts/evaluate.py            comparison of the reasoning methods
demo/apps/                     py-shop and npm-shop: small real apps with real vulnerable versions and tests
tests/unit/test_v2_fix.py      plans, hash binding, approvals only via HTTP, verify verdicts, Docker isolation
docs/planning/                 the plans and team prompts used to build v2 (historical)
```

**Workspace layout** (one per analysis, git-ignored):

```
workspaces/<id>/
  workspace.json               source, ref, sha, consent, v1_run, per-stage status/summary/timing
  src/                         the repository snapshot (read-only for Guardian)
  stages/<stage>/result.json   what each page renders (+ raw tool outputs, patches, logs)
  v1runs/, v1out/              v1 engine outputs (npm repos only)
  work/plan, work/verify       throwaway clones for patches and the sandbox
  events.jsonl                 what the live pages show
  audit.jsonl                  consent, stage runs, decisions, verdicts (SHA-256 hash chain)
```

---

## 5. Run it

```powershell
pip install -r requirements.txt          # Python 3.12
python scripts/setup_tools.py            # once: Syft, OSV-Scanner, Grype into tools\bin (SHA-256 checked)
python -m guardian doctor                # tools, keys
python -m guardian ui                    # http://127.0.0.1:8080 → "New analysis"

# the same without the UI
python -m guardian ws create --kind git --value https://github.com/anxolerd/dvpwa --ref 5ee2dc2 --by "Your Name"
python -m guardian stage remedies --ws <id> --until    # runs stages 1–8
python -m guardian ws status --id <id>

python -m pytest -q                      # unit tests, no network, no Docker
```

Configuration (`guardian.toml`):
- `[sources] allow = ["*"]`: any https repository (consent is still required). To restrict, list
  `host/owner` entries instead.
- `[score]`: weights, priors and bands.
- `[agents.gemini]`: models.
- `[run] agent_concurrency`: parallel agent calls.

Gemini keys go in `.env` as `GEMINI_API_KEY_1`, `GEMINI_API_KEY_2`, and so on. Only the count is
ever shown.

---

## 6. Known limitations (honest)

- **Docker is required for "tests pass".** Without it, the tests are *not run* and the best verdict
  is PARTIAL.
- **Reachability is npm-only.** Other ecosystems score reachability as *unknown*, which lowers
  confidence.
- **Automatic fixes cover npm and pinned `requirements.txt` files.** For Poetry, yarn, pnpm, Go, Maven and others the findings are
  shown, but the fix is manual.
- **A test suite that fails without the fix proves nothing about it.** The verdict is then PARTIAL at best.
- **PyPI conflicts are read from published requirements**, not resolved by pip. The container install is the real check.
- More in [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md).
- **Unpinned requirements** (e.g. `flask>=2`) cannot be matched to advisories; they are listed as
  such.
- **deps.dev-resolved edges** show what a resolver would choose today; a real install can differ.
  They are labelled.
