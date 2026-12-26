# Security Advisory — <Site Name> (Censor, <date>)

**What this is:** advice. The audit only read; it changed neither the source nor the site. **Secret values are never reproduced** — exposed secrets are named by `file:line` so you
can find and rotate them. Findings verified live are tagged **[VERIFIED LIVE]** (HTTP status/type
only — no secret bodies were downloaded); everything else is static/source analysis.

**Baseline used:** <title or file name only, never a private path>. Findings cite its rule IDs, or its sections (§).

## Coverage — read this before trusting the result

**What ran:** <depth A/B/C and which stages, e.g. "depth C: probe + web-root inventory + semgrep/gitleaks + a
parallel-reviewer source audit with separate checkers">.
**Scans that did not finish, or only in part:** <each stage, and the files or paths it named: not parsed, too large, no
answer; or "none">.
**Left out by the secret scan:** lock files, images, PDFs, fonts and similar, by gitleaks' own fixed list, and installed packages.
**Code without scan rules:** <how many files, by ending, such as "12 .go"; or "none">. Only the reviewers looked at these.

**Files reviewed:** <reviewed> of <total> <"in the plan", if anything was left out on request>. <Depth A, without Python, or
without a result from the coverage script: "not measured", and no table.>

| Skipped, by reason | Files or folders | Note |
|---|---|---|
| <reason, one row for each> | <count> | <for `secret-name`, name every file: "not opened: check these yourself"> |

- **Plan note:** <the `note` in the plan, if there is one>.
- **Left out on request:** <each `--exclude` path, "docs", "tests" and how many files; or "nothing">.
- **Not reviewed (gaps):** <each file and why, after the re-review; or "none">.
- **Work that is missing:** <a reviewer's job that did not finish, and scanner hits that nobody answered; or "none">.
- **What the reviewers say they did not check:** <every entry, in their words; or "nothing named">.
- **Access control:** <files the access-control reviewer did not read, and each `gap` row; or "no gaps">.
- **Evidence:** <"every quote was checked against the source by a script", or which findings could not be verified,
  or "not measured: Python was missing">.
- **Second check:** <"each finding was challenged by a reviewer who did not write it", or "the disprove pass was done by the
  same session and was not independent", or "none (depth A)">.
- **Muted by `.censorignore`:** <each line, how many findings it names, and whether they were left out because the user
  confirmed the line, or are in the advisory with that mark; or "nothing">.

**NOT covered / NOT a clean bill of health for:** <the dimensions you did not genuinely assess, and git history, which
the secret scan does not read. If the reasoning review (depth B/C) did NOT run, state it outright: "deterministic scan
only — access control / IDOR / CSRF / business-logic were NOT assessed." If the deployed document root was not
enumerated, say so. If subagents couldn't spawn and this fell back to B (or A), say so.>
This section is mandatory and must be honest — a scan that lists a few issues and implies the
rest is fine manufactures false confidence. Absence of a finding in a dimension you did not
examine is not evidence the dimension is safe.

---

## Fix today
<One line for each finding that an outsider can use now, or that is Critical: its id and title. The detail is
below. If none, say "Nothing in this tier.">

<Every finding below has this form. An uncertain one goes in the section of the higher of its two levels, after the
confirmed ones, with both levels in its heading.

### <id> — <title>
**Severity:** <level>  or  **Severity:** <level>, uncertain (<if_proven level> if <the open step, in a few words>)
**Where:** <file:line, routes or URL>  **Baseline:** <rule ID or §>
**Labels:** <those that apply: [VERIFIED LIVE], [static-only], "evidence not verified by script", "commit not checked by
the script", "not checked by a second reviewer", "from the web-root listing, not checked by the script">
**What an attacker does and gains:** <...>
**Fix:** <...>
**What would settle it:** <uncertain findings only>
>

## Critical
<Findings, or "None found.">

## High
<Findings, or "None found.">

## Medium
<Findings, or "None found.">

## Low
<Findings, or "None found.">

## Info
<Facts the owner should know that are not weaknesses, or "None.">

---

## What's already solid
<Balanced — this goes to a site owner, not a hit piece. List the baseline items the site
passes: parameterized SQL, gated endpoints, correct escaping, env-based secrets, etc.
This section matters: it keeps the advisory credible and collaborative.>

## Suggested order
<Numbered remediation sequence, most-urgent first. Include the uncertain findings that could be High or Critical: settle
those early. Note rotations needed regardless of exposure path (any secret that lived in a served file or committed
source is rotated, not just hidden).>

---

## Verification notes / caveats
- **Live-verified <date>:** <the exact paths/probes that returned what — status/type only>.
- **Corrected during verification:** <one line for each rejected finding: what was claimed, and the `file:line` or probe
  that disproved it; or "nothing">.
- **Path coverage is not exhaustive (state this whenever a probe ran).** Censor probes a
  *curated* path list plus any operator-supplied paths. It finds conventional exposures; it
  cannot guess a name that only this site uses. **A clean probe says that the paths it tried are
  closed, not that every path is.** Only enumerating the web root from the filesystem
  or source gives that assurance. Say so explicitly: a site owner reading "clean" as an
  all-clear is the failure mode this note exists to prevent.
- **A `3xx` is not remediation.** A redirect shows only what an anonymous request gets. The old
  page may still be on the server and respond differently to a signed-in or forged session.
  List it as possibly still present until someone confirms that it is removed.
- Static findings are from a point-in-time source copy — confirm each against live code
  before applying (line numbers may drift). This is advisory; nothing was applied.

## Appendix — routes
<The access-control reviewer's table, with every row: route, method, read or write, identifier, where identity comes
from, where ownership is checked, verdict. Depth A: "No route table: access control was not reviewed.">
