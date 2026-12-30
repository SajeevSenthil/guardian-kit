# Progress

Tick a phase only when its acceptance checks pass. Note cuts and waivers.

| # | Phase | Done | Commit | Notes / cuts |
|---|---|---|---|---|
| 0 | Setup, preflight, verify tools | [ ] | | |
| 1 | Skeleton: ledger, audit, events, CLI | [ ] | | |
| 2 | Discover | [ ] | | |
| 3 | Vulnerabilities | [ ] | | |
| 4 | Suspicious changes + scorecard | [ ] | | |
| 5 | Day-1 agents | [ ] | | |
| 6 | UI v1 | [ ] | | |
| 7 | Day-1 wrap + checkpoint | [ ] | | |
| 8 | Prioritise | [ ] | | |
| 9 | Risk Analyst + Refuter | [ ] | | |
| 10 | Remediation, policy, approval | [ ] | | |
| 11 | Validate | [ ] | | |
| 12 | Report + exports + UI | [ ] | | |
| 13 | Stretch pack | [ ] | | |
| 14 | Docs + deliverables | [ ] | | |
| 15 | Hardening + rehearsal | [ ] | | |

## Final year project (from 2026-12-16)

| Step | Done | Measured |
|---|---|---|
| Sandbox: container without host mounts, tests without and with the fix, network cut | [x] | py-shop 53 of 53, VERIFIED |
| Reasoning engine: Chain, Tree, Graph of Thoughts, router, measured options | [x] | unit tests and four repositories |
| Agents on Google ADK, agent map | [x] | live runs with 0 skipped agent calls |
| One-click run with live pages | [x] | from the browser, py-shop in 294 s |
| Repair loop | [x] | npm-shop: attempt 1 FAILED, attempt 2 VERIFIED |
| Review path: zip upload, reject, approve, accept | [x] | npm-shop without agents: 27 of 27, VERIFIED |
| Real repositories | [x] | nodejs-goof 81 of 81, PARTIAL; dvpwa `5ee2dc2` 72 of 72, PARTIAL (their own tests cannot run) |
| Comparison of the reasoning methods (`scripts/evaluate.py`, protocol in `EVALUATION.md`) | [ ] | round 1 of 3 complete (2026-12-16): 8 setups on 7 repositories, 56 runs, no skipped agent calls. Round 2 stopped after 3 runs, one of them with skipped calls (Gemini overloaded). Rounds 2 and 3 are still to run |
| Report | [ ] | waits for the template |

### Evaluation, round 1 (preliminary: one run per setup and repository)

Average share of the findings of the planned packages that were safely fixed after the repair loop. A plan that the sandbox rejected counts as 0.

| Setup | 3 unseen repositories | 4 development repositories |
|---|---|---|
| Rule only | 33% | 43% |
| Single prompt | 21% | 25% |
| Chain | 97% | 91% |
| Tree | 97% | 91% |
| Graph | 76% | 90% |
| Adaptive | 97% | 91% |
| Adaptive, no tool scoring | 99% | 87% |
| Adaptive, no agents | 64% | 91% |

The gap between "adaptive" and "adaptive, no agents" on the unseen repositories comes from one repository, flaskr-tdd: without agents the
plan added 2 vulnerabilities and was rejected. On the other two, both setups fixed the same number of findings. One run per setup is too
little for a conclusion.
