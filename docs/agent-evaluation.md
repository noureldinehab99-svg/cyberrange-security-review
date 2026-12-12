# Security Review Agent: evaluation

This file compares what the agent reported with the findings the team found by hand. All numbers come from real runs
of `python -m security_agent.m4_cli pipeline` (Bandit 1.9.4 and pip-audit, the final agent code). The reports are in
`security_reports/`. They can be reproduced with the commands in section 6.

## 1. Two questions

1. **Does the agent raise noise or real problems on the team's own Pull Requests?** (section 2)
2. **Would the agent have caught the vulnerabilities of the original application if they had arrived in a PR?**
   (sections 3 and 4) This is the question that matters. A PR that *fixes* a flaw shows only the fixed code, so the
   original flaws were measured by reviewing the starter project as one big "PR" (base = empty tree, head = starter commit).

## 2. The team's own PRs

| PR | Change | Findings | Actionable | Needs review | Likely false positive |
|---|---|---|---|---|---|
| #4 | F-01 login SQL injection fix | 7 | 0 | 0 | 7 |
| #6 | F-02 session secret fix | 7 | 0 | 0 | 7 |
| #10 | F-03 role escalation fix | 1 | 0 | 0 | 1 |
| #11 | F-04 path traversal fix | 18 | 2 | 0 | 16 |
| #13 | Agent part 1 | 72 | 0 | 4 | 68 |
| #19 | F-05 fix and agent part 2 | 186 | 0 | 0 | 186 |
| #20 | F-06 fix | 13 | 0 | 1 | 12 |
| #21 | F-07 fix | 17 | 0 | 1 | 16 |
| **Total** | | **321** | **2** | **6** | **313** |

What this shows:

- **Most findings are noise, and the agent knew it.** 290 of the 321 findings (90%) are Bandit `B101` (`assert`) in our
  own test files. The validator marked all of them `likely_false_positive`, so they are collapsed in the report and a
  reviewer does not have to read them one by one.
- **The 2 actionable findings are `B105` hard-coded passwords in `repro_f04.py` (PR #11).** They are the demo account
  passwords from the README, written in an evidence script. The scanner is technically right; the risk is low because
  these are published demo credentials. A reviewer would decide this and could record it with `approve-fp --scope file`.
- **The 6 needs-review findings are explainable.** Four are the agent's own `subprocess` use in PR #13 (a fixed `git` call
  with a list of arguments, and the refs are validated), and two are `debug=True` in the `__main__` block of `app.py`
  (PR #20 and #21), a development-only launch that Bandit reports every time `app.py` changes.
- **No fix PR introduced a new real vulnerability, and the agent did not invent one.** That matches the manual review.
- **Scanner failures:** none. `pip-audit` was skipped on every PR because `requirements.txt` did not change, and this is
  shown in the *Not scanned* section of every report.

## 3. Original application: what the agent caught

Run on the starter commit (`security_reports/starter-vulnerable/`): 8 findings, 5 actionable, 1 needs review, 2 likely
false positives. Both scanners ran.

| Agent finding | Where | Verdict | Severity / confidence | STRIDE |
|---|---|---|---|---|
| SA-001 `B608` / CWE-89 | `app.py:142` (login query built with `%`) | actionable | high / high | Tampering |
| SA-002 `B608` / CWE-89 | `app.py:258` (search query built with an f-string) | actionable | high / high | Tampering |
| SA-003 `B201` / CWE-94 | `app.py:320` (`debug=True`) | needs review | unknown / low | Information Disclosure |
| SA-004 to SA-006 `pip-audit` | `requirements.txt` (flask, werkzeug, pytest) | actionable | medium / high | Tampering |
| SA-007, SA-008 | `tests/test_smoke.py` | likely false positive | low / low | |

## 4. Original application: manual findings versus the agent

| Finding | What it is | Agent result | Why |
|---|---|---|---|
| F-01 | SQL injection in `/login` | **Caught** (SA-001, actionable, high/high) | Bandit rule `B608` recognises SQL built from strings, and the validator saw user input reaching `execute()` |
| F-02 | Session secret with a known default | **Missed** | The default sits in `os.environ.get("SECRET_KEY", "...")`; Bandit has no rule for it. The agent reported only `debug=True`, a different problem |
| F-03 | Role escalation through `/profile` | **Missed** | A logic flaw: the code is valid Python, the rule "a user must not set their own role" is not known to any scanner |
| F-04 | Path traversal in `/challenge-file/<path>` | **Missed** | Bandit has no rule for `send_file()` with a user-controlled path |
| F-05 | Duplicate scoring and unlimited guesses | **Missed** | Business logic and concurrency, not a code pattern |
| F-06 | Team data readable by non-members (IDOR) | **Missed** | A missing authorization check cannot be found by looking for dangerous calls |
| F-07 | Flag hash and drafts in the API, invite-code brute force | **Missed** | `SELECT *` returned as JSON is valid code; the leak is a design problem |

**Result: 1 of 7 manual findings caught (14%).**

The agent also reported things the manual review did not list: the second SQL injection at `app.py:258` (search, an area
assigned to the output-rendering and search findings), the `debug=True` launch, and three dependency advisories. The
dependency advisories come from the pip-audit database at the time of the run, so the count can change; they were not
triaged by hand and would need a dependency-upgrade decision.

## 5. Conclusions

**What the agent is good at.** Pattern-based flaws in the lines a PR changes (SQL built from strings, hard-coded secrets,
shell calls, dangerous dependencies); explaining each finding with STRIDE, severity and the reviewed code; sorting the real
candidates above the noise; and saying plainly what was not scanned.

**What it cannot do.** It does not understand who is allowed to do what. All six findings it missed are authorization,
configuration or business-logic problems, and these were the most serious ones in this project. A report with 0 actionable
findings, as on PR #20 and #21, means "no known dangerous pattern", not "secure". The human review, the threat model and the
regression tests are still what caught the access-control flaws.

**Ideas to improve it (not implemented):**

- Add Semgrep with Flask-specific rules for `send_file()` with user input, `render_template_string()`, the `|safe` filter,
  `SELECT *` returned from an API route, and `os.environ.get("SECRET_KEY", "<default>")`.
- A small AST check that lists every `@app.route` without `@login_required` or `@role_required`, so a reviewer sees new
  unauthenticated routes immediately.
- Treat `B101` in `tests/` as a configured exclusion instead of 290 collapsed findings, after a human approves it once
  with `approve-fp --scope rule`.
- Run the agent on the whole file for a PR that touches a security-sensitive function, not only on the changed lines, so the
  surrounding authorization code is part of the context.

## 6. How to reproduce

The runs use the final agent code on each historical PR. From the repository root (PowerShell):

```powershell
$agent = (Resolve-Path security_agent).Path
$runs = @(
  @{n="PR4-F-01";  b="5695cff"; h="02a3f68"},
  @{n="PR6-F-02";  b="266db73"; h="405929d"},
  @{n="PR10-F-03"; b="dcd9d7b"; h="589fb5e"},
  @{n="PR11-F-04"; b="96ef371"; h="970baae"},
  @{n="PR13-agent-part1"; b="970baae"; h="c6ab2bf"},
  @{n="PR19-F-05-agent-part2"; b="c6ab2bf"; h="4e5062e"}
)
foreach ($r in $runs) {
  $wt = "..\eval-$($r.n)"
  git worktree add --detach $wt $r.h | Out-Null
  Remove-Item -Recurse -Force "$wt\security_agent" -ErrorAction SilentlyContinue
  Copy-Item -Recurse $agent "$wt\security_agent"
  Push-Location $wt
  python -m security_agent.m4_cli pipeline --base $r.b --head $r.h --out "security_reports/$($r.n)" --repo .
  Pop-Location
  Copy-Item -Recurse "$wt\security_reports\$($r.n)" "security_reports\$($r.n)"
  git worktree remove --force $wt
}
```

The starter project has no parent commit, so an empty commit is used as the base:

```powershell
$e = git commit-tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904 -m "empty"
$s = git commit-tree "27fe189^{tree}" -p $e -m "starter"
git worktree add --detach ..\eval-starter 27fe189 | Out-Null
Remove-Item -Recurse -Force "..\eval-starter\security_agent" -ErrorAction SilentlyContinue
Copy-Item -Recurse (Resolve-Path security_agent).Path "..\eval-starter\security_agent"
Push-Location ..\eval-starter
python -m security_agent.m4_cli pipeline --base $e --head $s --out security_reports/starter-vulnerable --repo .
Pop-Location
Copy-Item -Recurse "..\eval-starter\security_reports\starter-vulnerable" "security_reports\starter-vulnerable"
git worktree remove --force ..\eval-starter
```