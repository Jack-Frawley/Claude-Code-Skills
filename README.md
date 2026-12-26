# Claude Code Skills

A small marketplace of [Claude Code](https://claude.com/claude-code) skills, built from
real work and sharpened by using them. Each one is installable on its own.

```
/plugin marketplace add https://github.com/Jack-Frawley/Claude-Code-Skills
```

| Skill | What it does | Install |
|---|---|---|
| **[Censor](#censor)** | Audits a web app against a security baseline and returns a severity-ranked advisory. Read-only. | `/plugin install censor` |
| **[Vesper](#vesper)** | Governs unattended end-of-day work: hand off on your way out, get one clean resume point in the morning. | `/plugin install vesper` |

Plugin skills are always namespaced `/plugin:skill`, so installed the way above, invoke
them as `/censor:censor` and `/vesper:vesper` (sub-commands follow the skill name, e.g.
`/vesper:vesper resume`). Copied straight into `~/.claude/skills/<name>/` instead (see each
section's "Quick, for testing" note), the same skill is invoked bare — `/censor`, `/vesper`.

---

## Censor


A **Claude Code skill** that audits a web application against a web security baseline and
produces a severity-ranked, baseline-mapped findings advisory. It runs **read-only** — it
detects and reports; it never exploits a target or edits the audited code.

A repeatable tool: the same three-stage sweep, every time, mapped to an explicit baseline.


### Why

Security audits are often one-off and manual, and a security standard tends to be a document that people share
but never run against their code. Censor turns the standard into an executable tool:
point it at a site or a source tree, get back an advisory an owner can act on.

### How it works — three stages, deterministic-heavy

The scans need no LLM. The review finds what they cannot, and is part of every audit except depth A.

1. **Probe** (black-box, no LLM) — security headers, TLS/HTTPS posture, and a curated
   exposed-path list, via `curl`. Read-only; status codes only, never downloads response bodies
   (so an exposed secret file's contents are never captured). If the deployed document root can be read, an
   **inventory of the web root** lists the backups, dumps, exports and key files that lie in it.
2. **Rules** (source, no LLM) — [`semgrep`](https://semgrep.dev) with the baseline encoded as
   rules (`plugins/censor/rules/`), covering **PHP, Python, JavaScript/TypeScript, Java, C#,
   Dockerfiles and GitHub Actions**;
   [`gitleaks`](https://github.com/gitleaks/gitleaks) for in-tree secrets; and
   [PSScriptAnalyzer](https://github.com/PowerShell/PSScriptAnalyzer) for **PowerShell**
   (`.ps1`/`.psm1`/`.psd1`), and [ShellCheck](https://www.shellcheck.net) for **shell scripts**.
   **The baseline is an executable ruleset**, not just a document. Every rule is checked in CI:
   `semgrep --validate`, and a test against marked fixtures.
3. **Reason** (source, LLM, depths B and C) — a guided source review for the logic
   bugs static rules can't judge: IDOR, auth bypass, missing checks. Runs in your own Claude
   session. Scripts then measure what was read and check every quote, and a second pass tries to
   prove each finding wrong (see below).

Every "outsider-exploitable" claim is confirmed by a live probe **before** it's reported as such
— reviewers propose, probes verify.

### New in 0.2.0

- **Coverage is measured.** The source is split into batches, and a script compares what the
  reviewers read with what is there. The advisory says "148 of 152 files reviewed" and names the
  other four, and every file that was skipped is listed with the reason.
- **Quotes are checked.** Each finding quotes the lines it is about. A script looks for them in the
  file, so a finding about code that does not exist is caught.
- **Findings are challenged.** A second reviewer gets each finding and tries to show that it is
  false. What it disproves is listed as corrected. What nobody could settle is reported as
  uncertain, with the level it would reach and what would settle it.
- **One severity scale** (`references/severity.md`), based on who can do it and what they gain.
- **Access control starts from a table of every route**, which is included in the advisory.
- **The audited project cannot switch the scans off.** Its own ignore files and "do not scan" comments are not used,
  and every file that a scanner could not read is named. What `.censorignore` would hide is listed, and each of
  those hits needs an answer.
- **The bundled baseline was rewritten.** Sections 1 to 20 keep their numbers, but the section titles changed, and
  sections 21 (working files) and 22 (data about people) are new. Each rule has a name and a reference to a public
  standard, or says that it is good practice.
- **Code in package folders is scanned** when git tracks it, so nobody can hide a file by putting it in `vendor`.
  Installed packages stay out.
- **No report quotes the source.** The scans name the rule, the file and the line. A line of code can hold a password, and
  the reports get uploaded.
- **You can bring your own baseline** (see [The baseline](#the-baseline)).

These checks need Python 3.9 or later, and so does the rule scan. Without it Censor still runs, and says what it could not check.

### Upgrading from 0.1

Update the plugin in a terminal, then restart Claude Code:
```
claude plugin marketplace update claude-code-skills
claude plugin update censor@claude-code-skills
```

- **An audit runs at depth C where subagents are available.** Ask for A or B if you want a smaller run.
- **The bundled baseline was rewritten.** Sections 1 to 20 keep their numbers, but their titles and rules changed: look at
  every place that quotes it. `CENSOR_BASELINE` or a path keeps your own text in use.

The rest matters if `run_deterministic.sh` runs in your build:

- **Exit 4 is new.** The gate could not decide: a scan failed, a tool is missing, a file could not be read, or
  there is code but none of it was scanned. Before, that could pass. Treat it as a failure.
- **Write the baseline again** with `--update-baseline`. The old format is refused. The new one also holds the files that
  could not be scanned, so review it before you commit it. A file in it that changes is new again.
- **The project's own ignore files and comments are no longer honoured by default:** `.semgrepignore`, `.gitleaks.toml`,
  `.gitleaksignore`, `.shellcheckrc`, `nosemgrep`, `gitleaks:allow` and suppressions in PowerShell scripts. Expect new
  findings at first.
- **More files are scanned:** those that git ignores, tests, and files named in `.semgrepignore`.
- **Code in package folders is scanned** (`vendor`, `node_modules` and similar) when git tracks it: expect findings if you
  commit your packages. If git cannot say what is tracked, for example in a copy without `.git`, such a folder with code in
  it gives exit 4. `--exclude <folder>` leaves one out, and the output says so.
- **A source without git that holds installed packages gives exit 4** until each such folder is left out with `--exclude`.
- **The rule scan needs Python 3.9 or later.** Without it the exit is 4.
- **Reports hold no code.** `rules.json`, `ps.json`, `sh.json` and the SARIF files give the rule, the file and the line, but
  no longer the matching line or a message that quotes it.
- **Accepted findings belong in the baseline now.** The gate no longer uses `.censorignore`, and an
  audit lists what the file names instead of dropping it.
- **PowerShell and shell findings do not fail the gate.** Their number is printed above the verdict.
- **Exit 2 has new causes:** an output folder, a result file or a baseline that is a link, a source on a Windows network
  path, an address with a login or a query in it, and an `--exclude` that names no package folder.
- **`--trust-source-ignores`** honours those files and comments again, and `.censorignore` too. Only for code that you own.
- **`--allow-incomplete`** gates on the results there are when a scan did not finish, and prints what is missing.

### Depth modes

Chosen at invocation. A request for "an audit" gets **C**, or **B** where subagents cannot run:

- **A — Deterministic only:** probe, web-root inventory, semgrep, gitleaks, and the PowerShell and shell scans, as far as they
  apply → findings list.
- **B — Deterministic + guided review:** A, then the full source review in your own session. The same
  session checks its own findings, and the advisory says so.
- **C — Deterministic + reviewer fleet:** A, then parallel subagents: reviewers who share out the
  files, one for access control across the whole application, and separate checkers.

If source isn't reachable, it degrades honestly to a black-box (Stage 1) pass and says so.

### Requirements

- **[Claude Code](https://docs.claude.com/en/docs/claude-code)** (v2.1.x+).
- **Python 3.9+** for the rule scan, and the coverage and evidence checks (standard library only).
- **Scanners:** `curl` (Stage 1), `semgrep` and `gitleaks` (Stage 2), `openssl` (optional, TLS
  cert expiry). On its first run the skill checks these, prints the **OS-appropriate** install
  command for anything missing (`winget` on Windows, `brew`/`pipx` on Mac/Linux), and **offers to
  install them for you** (with your confirmation). Any missing tool degrades gracefully.
- **Windows note:** everything runs natively in Git Bash, which comes with Git for Windows:
  `winget install Gitleaks.Gitleaks` and `pip install semgrep`. WSL is not needed. Without a native
  semgrep, `scan_rules.sh` uses Docker (`semgrep/semgrep`) if it is present; without either, the
  probe, gitleaks and the source review still run.

### Install

**Via marketplace (recommended):**
```
/plugin marketplace add https://github.com/Jack-Frawley/Claude-Code-Skills
/plugin install censor
```

**Quick (local, for testing):** copy `plugins/censor/` into `~/.claude/skills/`.

### Usage

```
/censor:censor                       # opens: asks for target + depth
/censor:censor https://example.com   # black-box (Stage 1) if no source is given
/censor:censor ./path/to/source      # source review (Stages 2–3)
```

The advisory is written **off-repo by default** (it names live exposures), and secret values are
never reproduced — secrets are referenced by `file:line` for rotation.

### Safety model

Read-only GET/HEAD only; no injection, brute-force, or fuzzing. Never modifies the target or its
code. Never reproduces secret values. Verifies exposure claims with a live probe before alarming.
Advisory-only — fixes happen in the owner's own session, by their choice.

### Exit codes of `run_deterministic.sh`

| Exit | Meaning |
|---|---|
| `0` | Done. With `--fail-on`: nothing at that level |
| `2` | Bad usage: a wrong option, a path that does not exist, an address with a login or a query, an `--exclude` that names no package folder, an output that is a link, or, on Windows, a source on a network path or a link to one |
| `3` | The gate tripped: findings at or above the level |
| `4` | The gate could not decide. **Never a pass** |

`plugins/censor/docs/CI-INTEGRATION.md` has the details and a GitHub Actions workflow.

### The baseline

`plugins/censor/SECURITY_BASELINE.md` is a general security baseline for web applications,
written from public standards: secrets, database queries, output encoding, CSRF, sign-in and sessions, access control,
uploads, headers and CSP, errors, monitoring, cryptography, and rules for each language. The semgrep rules encode
what a pattern can find; `rules/RULES.md` maps each rule to a baseline section **and**
documents what's LLM-only (IDOR, missing-check absences, CSRF) — so a green scan is never mistaken
for full coverage.

**To use your own baseline**, name it when you start an audit, or set `CENSOR_BASELINE` to a file, or
to a folder whose `SECURITY_BASELINE*.md` files are all read:
```
export CENSOR_BASELINE="$HOME/standards/SECURITY_BASELINE.md"
```
A relative path starts from the folder you run Claude Code in. If the path does not exist, the audit
stops and says so; it never quietly uses the bundled copy. Findings cite your document's rule IDs if it
has them. The scan rules stay the bundled ones: a baseline changes what reviewers check against, not what
semgrep looks for.

### Testing

```
bash tests/run_tests.sh
```
Runs every semgrep rule against marked fixtures (what it must hit, and must not), a `gitleaks` check against a
generated fixture, `probe.sh --selftest`, and the Python unit tests.


---

## Vesper

A **Claude Code skill** governing **unattended end-of-day work**. You hand off work on your
way out — *"heading home, keep going on the export bug"* — and Vesper runs a fixed protocol:
maximise what gets done without a human, never block on a question, defer only what genuinely
must wait, and leave exactly one committed resume point. The next morning a hook surfaces that
handoff before anything else happens, and the resume leg closes out every deferred decision.

### Why

The hour or two of session budget you waste walking out the door is real capacity, and
"I'll pick it up tomorrow" reliably loses the thread of what you were doing. The hard part
isn't working unattended — it's *ending* well: leaving a record precise enough that tomorrow
you resume rather than reconstruct.

### The two-signal trigger

It fires only when a departure cue and a continue-working instruction arrive **in the same
message**. A bare goodbye deliberately does nothing. A multi-hour autonomous session started
off "see you tomorrow" is a far worse failure than a missed trigger, so when in doubt it
stands down and you type `/vesper:vesper`.

### What it will and won't do while you're gone

**Will:** edit files, run tests, commit, push to origin, run read-only checks against
production.

**Won't:** deploy anywhere, write to production, send email, or take any outward-facing or
irreversible action. Hitting one of those doesn't stop the run — it becomes a deferred action
in the handoff carrying the exact command for you to run in the morning.

The line is repo state versus live-system state. Repo state is recoverable by anyone reading
git history; live-system state is not.

### Configuration

Almost everything environment-specific lives in one file, `.vesper/config.json`, written
for you:

```
/vesper:vesper setup
```

Setup is **attended by design** — the only part of Vesper permitted to ask questions. It
detects your repo's shape, prints every guess, asks before writing, and offers to install the
hooks. A wrong guess has to be visible now, not discovered three weeks later as a gate that
silently never fired.

The **protocol** — the prose the model actually follows — names no path, folder convention or
tool. The scripts have a few fallback names for when no config is present; once you have a
config, yours replace them.

The one thing setup cannot write for you lives in the hook it installs: a regex naming your
deployable project paths, shipped as `PLACEHOLDER_PROJECT_A|PLACEHOLDER_PROJECT_B`. Replace it
or the deploy guard never fires — and it fails silently, which is the failure mode everything
else here exists to avoid. `Merge-VesperHooks.ps1` prints this when it finishes.

Then run the state probe and read its `errors[]` — that is the acceptance test:

```powershell
pwsh <skill dir>/scripts/Get-VesperState.ps1 -RepoRoot . -ConfigPath .vesper/config.json
```

It is read-only and always exits 0. Anything Vesper cannot do in your repo is named there —
an inert deploy gate, an unmatched project filter, an unreadable settings file.

### The hooks are not optional

Vesper's entire return leg lives in a `SessionStart` hook, because **a skill cannot fix a
session it never loads in** — the morning you most need the reminder is a morning you opened
Claude to work on something else, and the skill never fires. `/vesper:vesper setup` offers to
install them; take the offer.

### Requirements

PowerShell 7+, a git repository, and a session running with edits non-prompting
(`acceptEdits` or bypass). That last one is a precondition, not a preference: every step
writes files, so under the default `ask` mode the run stops on a prompt with nobody there.

### Usage

```
/vesper:vesper           # departure, standard mode
/vesper:vesper full      # departure, using the rest of the session budget
/vesper:vesper resume    # work through the open handoff
/vesper:vesper setup     # detect this repo and write .vesper/config.json (attended)
```

**Quick (local, for testing):** copy `plugins/vesper/` into `~/.claude/skills/` — invoked
bare as `/vesper` there.

## License

MIT — see [LICENSE](LICENSE).
