# Running Censor in CI (SARIF + gate)

Censor's deterministic core can run in a pipeline so the security baseline is
enforced on every push instead of audited by hand. Two pieces:

- **`--sarif`** — emit `semgrep.sarif` + `gitleaks.sarif`. Upload them to GitHub
  code scanning and findings appear inline on the PR diff and in the Security tab;
  the same files open in the VS Code SARIF viewer.
- **`--fail-on error|high`** — exit non-zero when a finding at/above that level
  exists, so the build fails. `error` = semgrep ERROR, any secret, a web-root
  CRITICAL, or a probe HIGH. `high` also includes semgrep WARNING and web-root HIGH.

```
run_deterministic.sh --source . --sarif --fail-on error --out-dir censor-out
```

| Exit | Meaning |
|---|---|
| `0` | Done. With `--fail-on`: nothing at that level |
| `2` | Bad usage: a wrong option, a path that does not exist, an address with a login or a query, an `--exclude` that names no package folder, an output that is a link, or, on Windows, a source on a network path or a link to one |
| `3` | The gate tripped: findings at or above the level |
| `4` | The gate could not decide. **Never a pass** |

A `4` means that Python 3.9+ is missing, or that a part you asked for did not finish: a scan
failed, semgrep or gitleaks is not installed, a source file could not be opened or parsed, is in UTF-16 or is larger than
5 MB, a script was not read by its scanner, git cannot say whose the code in a package folder is, there is code
but none of it was scanned, gitleaks read nothing although the source has files, the site gave no usable answer for a path, or a folder of the web root
could not be read. It also means that the baseline is of an older version. The output names the part. Without `--fail-on` or `--baseline` there is no gate: the exit is
`0`, and the output still says what was not checked. `--allow-incomplete` gates on the results there are, and still
prints what is missing. A part you did not ask for does not count, nor do the PowerShell and shell scans when
PSScriptAnalyzer or shellcheck is not installed. The number of scripts that were not read is then printed right above the
verdict, unless scripts are the only code: then the exit is `4`.

**PowerShell and shell findings do not fail the gate.** When there are any that need an answer, their number is printed
right above the verdict, with the file to read them in: `ps.json` or `sh.json`.

**Version-control data in the web root.** A `.git`, `.svn` or `.hg` at the top of `--webroot` is a warning (MEDIUM) and
does not fail `--fail-on error` or `high`: a checkout always has one, and the scan cannot tell whether it is deployed.
Deeper in the web root, and inside package folders, it is CRITICAL and does. That includes the `.git` file of a submodule.

**What the probe cannot settle.** If the site answers `401` or `403` even for a path that cannot exist, those answers say
nothing. They are named as "not settled" and do not stop the gate. A site that answers `200` to every path without an
`ETag`, as some single-page apps do, gives exit `4`, because no path can be judged. The only way out is
`--allow-incomplete`, and that accepts every other gap too: gate such a site in a run of its own, without `--source`.

The output folder must be a real folder. If it, or a result file in it, is a link, the run stops with `2`. So does a
link inside the audited project in a folder above the output or the baseline, and a baseline with more than one name.
Keep the output folder outside the source where you can: a run warns when it is inside, because the next one scans it.

**Files that a scanner cannot read.** `--update-baseline` also records the files that were not scanned: the path, the
reason and a SHA-256 of the content, and for a link also where it leads. Later runs accept a file only if all of that is
the same, and print how many they accepted. A new or changed one gives `4` again, and so does a checkout with other line
endings. What cannot be read at all cannot be accepted, such as a link to nothing or to a folder outside the source. The
baseline is the narrow way out; `--allow-incomplete` accepts everything. A project whose code has no rules at all, such as
one in Go, needs `--allow-incomplete` in practice, because the baseline accepts files by their content and every change
makes them new.

**What can mute a finding in the gate.** Only the baseline. The project's `.semgrepignore`, `.gitleaks.toml`,
`.gitleaksignore`, `.shellcheckrc` and `.censorignore`, and comments such as `nosemgrep` and `gitleaks:allow`, are not
used: otherwise a pull request could switch the scan off. The number that `.censorignore` would mute is printed, and
an audit lists what it would hide. A pull request can change a baseline too when it is in the repository, so
review changes to it.
`--trust-source-ignores` honours all of these files and comments. Use it only for code that you own; the output says
that it was on. gitleaks then sees full paths, so an allowed path in `.gitleaks.toml` must not start with `^`, and
`.inc`, `.mts`, `.cts` and `.pyw` files, and those with an ending in upper case such as `A.PHP`, are scanned even if
`.semgrepignore` names them. If your `.gitleaks.toml` leaves every file out, that does not give `4`. The output then says
right above the verdict that gitleaks read no file, and `secrets.json` holds one line with the rule `NotChecked`,
which is no finding. Code that the project's ignore files leave out is listed. That does not give `4`, unless no
other code was scanned.

**What is left out.**
- Installed packages in folders such as `node_modules` and a real `vendor`. The files in such a folder that git tracks
  are the project's own to answer for: all scans read them, and the output gives their number by folder. If git cannot
  say what is tracked (no repository, a `.git` that is a file as in a worktree, or an empty index) and the folder holds
  code, the folder is named as not checked and the exit is `4`. A baseline cannot accept a folder.
  **`--exclude <folder>`** leaves a package folder out, for example `--exclude node_modules --exclude web/vendor`. The
  output then says so. It takes nothing but package folders.
- `*.min.js`, by the rule scan, which lists them.
- gitleaks skips lock files, images, PDFs, fonts and similar, by a fixed list of its own, and does not look inside
  archives and office files.
- gitleaks finds nothing in UTF-16 text, which some Windows programs write. Such files are listed, and their number is
  printed above the verdict. The rules and shellcheck cannot read UTF-16 either, so code in it gives `4`.
  PSScriptAnalyzer can.
- Code that no rule reads is counted by ending, for example `12 .go`, also right above the verdict. An ending that is not
  known to be a document, data or a setting counts as code, and so does a file without an ending, such as a `Makefile`,
  unless its name is that of a document, such as `LICENSE`. HTML counts when it holds a script, PHP or template code. If none of the code was scanned, the exit is `4`.
- Compiled and build files, such as `.dll`, `.pdb`, `.class` or `.cache`, have a count of their own. They are not read, and
  a source with nothing else that could be scanned gives `4`.
- A finding of a source scan in a package folder counts if git tracks the file, or if nobody can tell, as in a
  repository of its own. Otherwise, and with `--exclude`, only the folder and the number are printed. Findings in the web root and on the
  site always count.
- Sensitive files in a package folder of the web root give one finding for each folder and kind of file, at the usual
  level. So a test key that a package ships fails the gate, until a baseline accepts it. If the list of files changes,
  the finding is new again.
- A link counts as scanned when its target lies in the source and was scanned as the kind of code that the link's own
  name says. Others are listed as not scanned.

## GitHub Actions

semgrep and gitleaks both run on the Linux runner. This scans the repo's own source on every push/PR. What it downloads
is fixed: each action by its commit, with the version as a comment, and gitleaks by a checksum that is compared before the
file is unpacked. When you take a newer version, take the commit from the action's tag and the checksum from the
`checksums.txt` of the gitleaks release.

```yaml
name: censor
on: [push, pull_request]
jobs:
  censor:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # required to upload SARIF to code scanning
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6.3.0
        with:
          python-version: '3.12'
      - name: Install scanners
        env:
          SEMGREP: semgrep==1.190.0
          GITLEAKS: 8.30.1
          # from gitleaks_8.30.1_checksums.txt of the same release
          GITLEAKS_SHA256: 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
        run: |
          set -euo pipefail
          python -m pip install "$SEMGREP"
          file="gitleaks_${GITLEAKS}_linux_x64.tar.gz"
          curl -fsSL --retry 3 -o "$RUNNER_TEMP/$file" "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS}/$file"
          echo "$GITLEAKS_SHA256  $RUNNER_TEMP/$file" | sha256sum --check --strict -
          mkdir -p "$RUNNER_TEMP/bin"
          tar -xzf "$RUNNER_TEMP/$file" -C "$RUNNER_TEMP/bin" gitleaks
          echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
          semgrep --version
          "$RUNNER_TEMP/bin/gitleaks" version
      - name: Censor deterministic scan
        run: |
          bash path/to/censor/scripts/run_deterministic.sh \
            --source . --sarif --fail-on error --out-dir censor-out
      # Upload results even if the gate failed, so reviewers see them on the PR.
      - name: Upload semgrep SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: censor-out/semgrep.sarif
          category: censor-semgrep
      - name: Upload gitleaks SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: censor-out/gitleaks.sarif
          category: censor-gitleaks
```

Notes:
- **Windows runners work too**: semgrep installs natively with pip, and gitleaks has a Windows file in the same release.
  Linux runners are just cheaper and faster for CI.
- Start with **`--fail-on error`** (only the serious tier gates the build) and a baseline
  for any accepted findings, so the pipeline is green on day one and only new
  serious issues break it.
- **Adopting the gate over an existing backlog — `--baseline`:** by default the gate
  trips on *any* qualifying finding, so a legacy codebase fails the first build on
  its accumulated issues. Instead, accept the backlog once and gate only on *new*
  findings:
  ```
  # one time — accept the current findings as the baseline, commit the file:
  run_deterministic.sh --source . --baseline .censor-baseline.json --update-baseline
  # every build after — fail only on findings NEW since that snapshot:
  run_deterministic.sh --source . --baseline .censor-baseline.json --fail-on error
  ```
  Findings are fingerprinted by rule + path + line, so unrelated code elsewhere
  doesn't resurrect a baselined finding. (semgrep CE doesn't expose a content
  fingerprint — its `extra.fingerprint` is a gated placeholder — so editing a file
  can make its baselined findings look new; that errs toward *failing*, which is
  the safe direction, and you re-run `--update-baseline` after intentional edits.)
  The path is the one below the source, so the snapshot fits on every machine. A snapshot from before 0.2.0 is refused:
  write it again with `--update-baseline`. Files that git ignores, tests and files named in `.semgrepignore` are
  scanned since then, so look at what is new in it.
  Re-baseline deliberately, in a reviewed commit, so the accepted set is auditable.
- Stage 1 (probe) and Stage 1.5 (web-root inventory) are for **live/deployed**
  targets, not the CI checkout — run those against the running app or its document
  root, not the repo. `--source` is the CI-relevant input.
