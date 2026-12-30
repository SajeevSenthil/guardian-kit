# Evaluation protocol

Written on 2026-12-16, before any result on the unseen repositories. Planner code: commit `ee55501`. If the planner changes, all runs start again.

**Question.** Which way of choosing a fix gives the most vulnerabilities removed without breaking the project or adding new ones?

**Setups.** Rule only, single prompt, chain, tree, graph, adaptive, adaptive without tool scoring, adaptive without agents. Every setup gets the
same findings, sandbox and repair loop. Setups with agents run three times per repository; the two without agents run once.

**Counting.** A fix counts only when the sandbox did not reject the plan. Runs with a skipped agent call (quota, timeout) are left out of the
averages and reported. Command: `python scripts/evaluate.py run --by NAME --repeats 3 <workspace ids>`.

## Repositories

| Repository | Commit | Group |
|---|---|---|
| nodeshift-starters/nodejs-rest-http | `a51576f4b232` | unseen |
| mjhea0/flaskr-tdd | `305122f48823` | unseen |
| greyli/watchlist | `5dd104f8c32a` | unseen |
| demo npm-shop, py-shop | in `demo/apps` | used during development, written by us |
| nodejs-goof, dvpwa (`5ee2dc2`) | public | used during development |

Results of the two groups are reported separately: the planner was corrected after a pilot on the second group.

**How the unseen ones were chosen.** Public, and the project's own tests pass unmodified in the sandbox. Of those, the three with the most known
advisories. No fix was planned on any candidate before the choice.

| Candidate | Own tests in the sandbox, without a fix |
|---|---|
| nodejs-rest-http, flaskr-tdd, watchlist | pass: taken |
| node-js-getting-started | pass, fewest advisories: spare |
| flasky, http-server 0.12.3, node-express-realworld-example-app | fail |
| json-server 0.16.3, bluelog | do not install |
| microblog, NodeGoat | check not completed |
| dvna, node-express-boilerplate, express-rest-boilerplate, node-express-mongoose-demo, django-realworld, flask-realworld, Vulnerable-Flask-App | not tried or timed out; no self-contained suite expected for most |

**Limits.** The sample is small, the projects are small, and the candidates were picked by hand rather than at random.
