# Censor — Stage-2 semgrep ruleset (`web-security-baseline.yml`)

Deterministic pattern rules that encode the **Web Security Baseline**
(`../SECURITY_BASELINE.md`) for the Censor security-audit skill. These are **defensive** rules:
they DETECT insecure patterns and flag them for human/LLM review. They do not exploit anything.

Stance: **precision-with-some-false-positives over misses.** Where a rule is inherently noisy it is
scored WARNING/INFO and says so in its `message`. A false positive means "a human should look at
this line," which is an acceptable cost for a review tool.

## Rule catalog

| Rule id | Baseline § | Severity | Enforces / detects |
|---|---|---|---|
| `sqli-string-interpolation` | §2 | ERROR | Request data (`$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`) interpolated or concatenated into SQL reaching `->query`/`->exec`/`mysqli_query`/`sqlsrv_query` or a `$sql`/`$query` var — use prepared statements. |
| `php-display-errors-on` | §12 | WARNING | `ini_set('display_errors', 1/'On'/true)` — leaks stack traces/SQL/paths in prod. |
| `php-error-reporting-all` | §12 | INFO | `error_reporting(E_ALL)` — context signal; dangerous only when paired with display_errors on. |
| `session-cookie-insecure` | §5 | WARNING | `'secure' => false` in `session_set_cookie_params`, or `session.cookie_secure` disabled — session cookie must be Secure. |
| `cookie-as-identity` | §5 | ERROR | A `$_COOKIE[...]` value assigned to an identity var (`$user`, `$username`, …) — identity taken from a cookie, which the client can forge. Best-effort; FP acceptable. |
| `phpinfo-call` | §9 | ERROR | Any `phpinfo(...)` call — config/env dump in the web root. |
| `var-dump-getenv` | §9 / §1 | ERROR | `var_dump`/`print_r`/`echo` of `getenv()`/`$_ENV` — env-leaking debug endpoint. |
| `echo-request-unescaped` | §3 | ERROR | `echo`/`print`/`<?=` of `$_GET`/`$_POST`/`$_REQUEST` not wrapped in `htmlspecialchars`/`htmlentities`/`h(`/`e(` — reflected XSS. |
| `eval-or-dynamic-exec` | §8a | ERROR | `eval(`, `assert($var)`, `create_function(`, or `call_user_func(_array)` on request data — dynamic code execution. |
| `extract-request` | §8a | ERROR | `extract($_GET/$_POST/$_REQUEST/$_COOKIE)` — variable injection. |
| `error-detail-echoed` | §12 | WARNING | `die`/`echo`/`print_r` of `$e->getMessage()`, `sqlsrv_errors()`, or `mysqli_error()` — leaks exception/DB detail to output. |
| `upload-trusts-client-name` | §7 | WARNING | `move_uploaded_file(..., ... $_FILES[...]['name'] ...)` — client filename used in the destination path. |
| `hardcoded-secret-define` | §1 | WARNING | `define('*_SECRET'/'*_KEY'/'*_PASSWORD', '<literal>')` or a literal given to a variable, array key, constant or property with such a name, or one that ends in `token` or `pass` — hardcoded-looking secret. |
| `innerhtml-string-build` | §3 | WARNING | `.innerHTML`/`.outerHTML` assigned a string built by concatenation or a template literal with interpolation — DOM XSS. `languages: [javascript, typescript]`. |
| `php-unserialize-untrusted` | §3/§14 | ERROR | `unserialize()` of `$_GET/$_POST/$_REQUEST/$_COOKIE` — PHP object injection / RCE. Use `json_decode`. CWE-502. |
| `php-ldap-injection` | §3 | ERROR | Request data in an LDAP filter (`ldap_search`/`list`/`read`) not wrapped in `ldap_escape` — LDAP injection. CWE-90. |
| `php-weak-hash` | §15 | WARNING | `md5()`/`sha1()`/`hash("md5"/"sha1")` — weak for passwords/tokens (use `password_hash` ARGON2ID). CWE-916/328. |
| `php-weak-random-token` | §15 | WARNING | `rand()`/`mt_rand()`/`uniqid()` — not a CSPRNG; for tokens/nonces/salts use `random_bytes`/`random_int`. CWE-338. |
| `php-open-redirect` | §8 | WARNING | `header()` built from `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE` — open redirect / header injection; allowlist the target or use a same-origin path. CWE-601. |
| `php-debug-constant-true` | §12 | WARNING | `const DEBUG = true` / `define('DEBUG', true)` — app debug flag left on; often makes error handlers show raw exception messages. CWE-489/209. |

**Rule count: 23 PHP+JS** (19 PHP, 4 JS/TS) + 11 Python + 5 Java + 6 C# + 3 Dockerfile + 3 GitHub-Actions + 6 taint (PHP/Py/JS) = **57 total**
(see the per-language sections below). Fixtures for the crypto/injection additions:
`tests/php_unserialize.php`, `tests/php_ldap.php`, `tests/php_crypto.php`.

## Test fixtures

Native semgrep test fixtures live in `tests/`, using the annotation convention: a line that SHOULD
match is preceded by `// ruleid: <rule-id>`, a line that should NOT match by `// ok: <rule-id>`.
Every rule has at least one positive and one negative case, and the test fails when one has not. Fixtures are
grouped by topic, and there are more than this table names, for instance for Java, C#, Docker, GitHub Actions and the
taint rules:

| Fixture | Rules exercised |
|---|---|
| `tests/sqli.php` | `sqli-string-interpolation` |
| `tests/config.php` | `php-display-errors-on`, `php-error-reporting-all`, `session-cookie-insecure` |
| `tests/auth.php` | `cookie-as-identity` |
| `tests/debug.php` | `phpinfo-call`, `var-dump-getenv` |
| `tests/xss.php` | `echo-request-unescaped` |
| `tests/dynexec.php` | `eval-or-dynamic-exec`, `extract-request` |
| `tests/errors.php` | `error-detail-echoed` |
| `tests/upload.php` | `upload-trusts-client-name` |
| `tests/secrets.php` | `hardcoded-secret-define` (values are obvious fakes — `REDACTED_FAKE_SECRET`) |
| `tests/innerhtml.js` | `innerhtml-string-build` |

Run them from the top of the repository, on Windows, Linux or Mac:

```
python tests/check_fixtures.py plugins/censor/rules
```

It scans the fixtures with all rules together and compares each hit with the marks. A marked line without its hit, a
hit on an `ok` line and a hit on a line without a mark are all failures. So are a rule without a `ruleid` or `ok` line,
a fixture without marks and an error of semgrep. `tests/run_tests.sh` runs it. Without semgrep the test is skipped on
your own computer, and fails in CI.

Do not use `semgrep --test` here. It pairs a rule file with fixtures of the same file name, and no fixture has the name
of its rule file. So it tests nothing, and it still exits 0. Earlier versions of this page relied on it and said that all
rules pass; some did not.

### What the patterns match on purpose

- **`assert($X)`** in `eval-or-dynamic-exec` matches every `assert` with one argument, because PHP before 8 can run
  a string given to it as code.
- **`hardcoded-secret-define`** and **`py-hardcoded-secret`** fire on one string literal that is given to a name for a
  secret, in upper or lower case: an assignment, a `define`, an array or dictionary item, a constant or a property of a
  class. The name decides: `secret`, `password`, `passwd`, `pwd`, `api_key`, `auth_key` and similar, or `token` or
  `pass` at the end, as in `AUTH_TOKEN`, `db_pass` and `$dbPass`. Not reported are names that end as a text or a
  setting (`password_label`, `token_url`, `password_min`), names with `csrf`, words such as `bypass`, `compass` and
  `first_pass`, values from the environment, empty values, and obvious placeholders such as `changeme`,
  `your-key-here`, `<key>` and `${KEY}`. So a real password that is `changeme` is missed.
- **Other secrets that these two rules miss.** gitleaks and the review have to find them:
  - a name in which `pass` follows other small letters, unless they are usual ones such as `db` or `user`: `$shoppass`;
  - an array or dictionary item whose value has a space and only letters, such as `correct horse battery`, or a space
    and a word that labels and form rules use, such as `password`, `key` or `min`;
  - an array or dictionary item whose value starts with a word such as `password`, `text` or `required`, as in
    `password-2024!`, and any value that starts with `your-` or `replace-`;
  - a secret given as an argument of a function, in a heredoc or an f-string, or put together from parts.

## Covered by Stage 1.5 (web-root inventory), not by rules

`scripts/scan_webroot.sh` covers a class no ruleset can reach, because the finding is not in
the code — it is a **file sitting in the served directory**. A rule can only match text it is
pointed at; a probe can only ask about paths it already knows. Neither enumerates the root.

| Category | Example |
|---|---|
| `archive` | a zipped backup of the site — the whole app, credentials included |
| `data-export` | `.csv` exports or spreadsheets holding personal data |
| `db-dump` | `.sql` dumps and schema files |
| `credential-file` | `*tokens*.json`, `*secret*.txt`, `.env`, private keys |
| `vcs-dir` | `.git`, `.svn` or `.hg`, also a `.git` file. At the top of the root MEDIUM: a checkout always has it, and the scan cannot tell whether it is deployed. The server must refuse it, or the deployment must leave it out. Deeper: CRITICAL |
| any of these in `vendor/`, `node_modules/` and similar | credential files, archives, dumps, exports, backup copies and version-control data only; one finding for each folder and kind |
| `backup-dir` | a `_backups/` folder, where `.php` copies can still **execute** |
| `source-disclosure` | `<?php` inside a `.html` file — served as text, source delivered verbatim |
| `root_structure` | the document root **is** the application directory (no `public/` boundary) |
| `server_config` | `web.config` with no `<requestFiltering>` — the structural cause |

Severity is coupled to structure: a missing deny-list on a dedicated `public/` root is
MEDIUM (defence-in-depth); on a root that *is* the app directory it is HIGH (the cause).

Stage 1.5 reports **existence**, not reachability — always confirm with a Stage-1 probe of the
exact path before calling something downloadable (`.json` is served; `.py` usually is not).

## Not covered by rules (LLM-only — need human/LLM judgment, not static patterns)

Static patterns can only catch syntactic shapes. The following baseline items require semantic or
contextual reasoning and are left to Censor's LLM stage (or a human reviewer). They are called out
so nobody mistakes a green semgrep run for full baseline coverage:

- **IDOR / missing ownership scoping (§6)** — "is this record read/write scoped to the current
  user?" A `WHERE id = ?` query is *syntactically* fine; whether the `id` is authorized for this
  user is a semantic question no pattern can answer.
- **Missing eligibility / server-side gate (§5, §6)** — a sensitive action guarded only by a hidden
  menu/UI, or a new endpoint that hand-rolls a query and bypasses a shared filter
  helper, is an *absence* of a check — undetectable by "look for pattern X."
- **Is-a-cookie-trust-actually-a-bypass (§5)** — `cookie-as-identity` flags the shape, but whether a
  given cookie read is a real auth bypass vs. a harmless preference read needs judgment.
- **No `session_regenerate_id(true)` at sign-in (§5)** — the defect is a call that should be there
  and is not, and a pattern can only match code that exists.
- **Missing CSRF token / state-change on GET (§4)** — requires understanding which requests are
  state-changing and whether a token is verified with a timing-safe compare.
- **CSP completeness / inline `style=`/`on*=` accumulation (§8, §8a)** — whether the deployed CSP is
  actually strict, and whether inline handlers exist across templates, is a whole-codebase +
  server-header question beyond single-file patterns.
- **Upload decode+re-encode validation, size caps, non-executable upload dir (§7)** — the *absence*
  of proper validation, not a bad call, is what matters.
- **URL scheme-checking for `href`/`src` from input (§3)** — needs dataflow + intent.
- **Failure-visibility / operability items (§13)** — timeouts on outbound calls, job-outcome
  recording, honest failure surfacing, failed-read-vs-empty-result, log rotation, `/health` — these
  are architectural presence/absence checks, not code smells.
- **Secrets in git history (§1)**: Censor's secret scan reads the files as they are now, not the history. Run `gitleaks` on
  the history separately. `hardcoded-secret-define` is only a lightweight addition to the secret scan.
- **Prepared-statement dynamic `IN (...)` and `ORDER BY` whitelisting (§2)** — a `?`-list or a
  whitelisted column is correct; distinguishing it from interpolation reliably needs semantic
  reasoning beyond the coarse `sqli-string-interpolation` shape.

---

# Python rules (`python-baseline.yml`)

A companion ruleset for insecure patterns in Python. Same stance: **precision-with-some-false-positives over
misses**; noisy rules are WARNING/INFO and say so in the message. § numbers name the section of
`SECURITY_BASELINE.md` that covers the weakness; §16 also has a part on Python. All rules are `languages: [python]`.

## Rule catalog

| Rule id | Baseline § | Severity | Enforces / detects |
|---|---|---|---|
| `py-sqli-format` | §2 | ERROR | Dynamic SQL (f-string / `%` / `.format()` / `+`) passed to `.execute()`/`.executemany()`, or assembled into a `sql`/`query`/`stmt`/`statement`-named variable — use parameterized queries. CWE-89. |
| `py-command-injection` | §8a | ERROR | `os.system()`/`os.popen()` on a non-literal, or `subprocess.*(shell=True)` with a non-literal command. Static literals excluded. CWE-78. |
| `py-eval-exec` | §8a | ERROR | `eval()`/`exec()` on a non-literal expression — arbitrary code execution. Static literals excluded. CWE-95. |
| `py-unsafe-deserialization` | §8a | ERROR | `pickle`/`cPickle`/`marshal` `load*()`, or `yaml.load()` without a safe loader, which can construct Python objects in older PyYAML versions. `safe_load`/`Loader=SafeLoader` not flagged. CWE-502. |
| `py-tls-verify-disabled` | §8 | WARNING | `requests.<verb>(..., verify=False)` or `session.<verb>(..., verify=False)` — disabled TLS verification (MITM). Also for an internal host: add its certificate authority to the trust store instead. CWE-295. |
| `py-hardcoded-secret` | §1 | WARNING | Non-empty string **literal** assigned to a `password`/`passwd`/`secret`/`api_key`/`token`-named var, attribute or dictionary key. `os.getenv`/`os.environ`/empty-string RHS excluded. Complements gitleaks. CWE-798. |
| `py-flask-debug` | §9 / §12 | WARNING | `*.run(..., debug=True, ...)` — Flask/Werkzeug debugger is RCE if reachable + leaks tracebacks. CWE-489. |
| `py-weak-hash-password` | §15 | WARNING | `hashlib.md5`/`sha1` / `hashlib.new("md5"/"sha1")` — broken for passwords/tokens/signatures (fine for checksums; message says so). CWE-328. |
| `py-assert-security` | §9 | WARNING | Every `assert`, because `python -O` removes them. A finding only when it is a security or input check: one that documents an assumption, or one in a test, is not. CWE-617 (the nearest entry). |
| `py-jinja-autoescape-off` | §3 | WARNING | `Environment(..., autoescape=False)` / `jinja2.Environment(..., autoescape=False)` — unescaped template output (XSS). CWE-79. |
| `py-odbc-trust-server-cert` | §14 / §15 | WARNING | `TrustServerCertificate=yes` in a connection string — the certificate of the database server is not checked. CWE-295. |

**Python rule count: 11.**

## Test fixtures

Native semgrep fixtures live in `tests/py_*.py`, same annotation convention (`# ruleid:` /
`# ok:`). Every rule has ≥1 positive and ≥1 negative. All secret values are OBVIOUS FAKES
(`REDACTED_FAKE`). Fixtures are deliberately-insecure test code, each labeled "NOT production code."

| Fixture | Rule exercised |
|---|---|
| `tests/py_sqli.py` | `py-sqli-format` |
| `tests/py_cmdi.py` | `py-command-injection` |
| `tests/py_eval.py` | `py-eval-exec` |
| `tests/py_deser.py` | `py-unsafe-deserialization` |
| `tests/py_tls.py` | `py-tls-verify-disabled` |
| `tests/py_secrets.py` | `py-hardcoded-secret` |
| `tests/py_flask.py` | `py-flask-debug` |
| `tests/py_hash.py` | `py-weak-hash-password` |
| `tests/py_assert.py` | `py-assert-security` |
| `tests/py_jinja.py` | `py-jinja-autoescape-off` |
| `tests/py_odbc.py` | `py-odbc-trust-server-cert` |

`python tests/check_fixtures.py plugins/censor/rules` tests these too, see above.

### What the patterns match on purpose

- **Method receivers** (`$SESSION.get`, `$APP.run`, `$CUR.execute`) are left open, to catch session objects and any
  application object. So `py-flask-debug` and `py-tls-verify-disabled` can match a `.run(debug=True)` that is not
  Flask's or a `.get(..., verify=False)` that is not from requests. Both are WARNING, and their messages say to check.

### Python items left to the LLM stage (not covered by patterns)

- **Taint provenance for `py-sqli-format`/`py-command-injection`** — the rules flag the dynamic-build
  *shape*, not whether the interpolated value is actually attacker-controlled. A constant f-string or
  a fully-internal command is a possible false positive; whether input is tainted is a dataflow
  question left to review.
- **Weak-hash *purpose* (`py-weak-hash-password`)** — MD5/SHA-1 for a cache key/ETag is fine; for a
  password/token/signature it is a real bug. The pattern cannot tell which; the message asks the
  reviewer to judge.
- **What an `assert` is for (`py-assert-security`)** — the rule flags every `assert`. One that protects something is a
  finding. One that only documents an assumption, or one in a test, is not (§9). A reviewer has to tell which it is.
- **Default-insecure Jinja `Environment()`** — an `Environment()` with *no* `autoescape` argument
  defaults to unescaped in older/base configs, but proving that *absence* across constructors is not a
  single-line pattern; only the explicit `autoescape=False` is flagged.

## JavaScript / TypeScript rule catalog

| Rule id | Baseline § | Severity | Enforces / detects |
|---|---|---|---|
| `innerhtml-string-build` | §3 / §18 | WARNING | Untrusted value string-built into `.innerHTML`/`.outerHTML`. CWE-79. |
| `js-child-process-exec-concat` | §16 | ERROR | String concatenation into `child_process.exec`/`execSync` — command injection. Use `execFile`/`spawn` with argv. CWE-78. |
| `js-eval-dynamic` | §16 | ERROR | `eval()`/`new Function()` on a non-literal — code injection. Literals excluded. CWE-95. |
| `js-jwt-alg-none` | §16 | ERROR | `algorithms: ['none']` in JWT verification — accepts forged unsigned tokens. CWE-347. |

**JS/TS rule count: 4** (shipped in `web-security-baseline.yml` alongside the PHP rules).

## Java rule catalog (`java-baseline.yml`)

| Rule id | Baseline § | Severity | Enforces / detects |
|---|---|---|---|
| `java-native-deserialization` | §19 | ERROR | `ObjectInputStream.readObject()` — native-deserialization gadget-chain RCE. CWE-502. |
| `java-runtime-exec-concat` | §16 | ERROR | String concatenation into `Runtime.exec()` — command injection. CWE-78. |
| `java-query-concat` | §16 | ERROR | Concatenation into `createQuery`/`createNativeQuery`/`executeQuery` — SQL/HQL/JPQL injection. CWE-89. |
| `java-spel-injection` | §16 | ERROR | `parseExpression()` on a non-constant — SpEL/OGNL server-side expression injection. CWE-917. |
| `java-xml-parser-xxe-review` | §19 | WARNING | XML parser factory constructed (XXE-vulnerable by default) — verify `disallow-doctype-decl`. CWE-611. |

**Java rule count: 5.**

## C# / .NET rule catalog (`csharp-baseline.yml`)

| Rule id | Baseline § | Severity | Enforces / detects |
|---|---|---|---|
| `csharp-insecure-deserializer` | §16 | ERROR | `BinaryFormatter`/`NetDataContractSerializer`/`SoapFormatter`/`LosFormatter`/`ObjectStateFormatter` — RCE gadgets. CWE-502. |
| `csharp-sql-raw` | §16 | ERROR | `FromSqlRaw`/`ExecuteSqlRaw`/`SqlCommand` on a non-literal (interpolated `$"..."`) — SQL injection. Literal+params excluded. CWE-89. |
| `csharp-html-raw` | §16 | ERROR | `Html.Raw()` on a non-constant — defeats Razor auto-encoding (XSS). CWE-79. |
| `csharp-json-typenamehandling` | §19 | ERROR | `TypeNameHandling.All`/`Auto`/`Objects`/`Arrays` — Json.NET polymorphic-typing deserialization RCE. CWE-502. |
| `csharp-process-start-concat` | §16 | ERROR | Concatenation into `Process.Start`/`ProcessStartInfo` — command injection. CWE-78. |
| `csharp-xxe-dtd-parse` | §19 | ERROR | `DtdProcessing.Parse` / `new XmlUrlResolver()` — XXE enabled. CWE-611. |

**C# rule count: 6.**

## Dockerfile rule catalog (`dockerfile-baseline.yml`)

| Rule id | Baseline § | Severity | Enforces / detects |
|---|---|---|---|
| `dockerfile-unpinned-base-latest` | §20 | WARNING | `FROM image:latest` — unpinned base; pin to a `@sha256:` digest. CWE-1357. |
| `dockerfile-secret-in-env-arg` | §20 / §1 | ERROR | Secret-looking value in `ENV`/`ARG` — baked into layer history. CWE-798. |
| `dockerfile-runs-as-root` | §20 | WARNING | `USER root` is set. Check that a later `USER` drops it. A missing `USER` is not reported. CWE-250. |

**Dockerfile rule count: 3.**

## GitHub Actions rule catalog (`actions-baseline.yml`)

YAML rules (self-scoping by content — the patterns only occur in workflow files).

| Rule id | Baseline § | Severity | Enforces / detects |
|---|---|---|---|
| `actions-untrusted-input-in-run` | §20 | ERROR | `${{ github.event.* }}` / `github.head_ref` (attacker-controlled PR/issue text) interpolated into a workflow expression — runner script injection. CWE-94. |
| `actions-pull-request-target` | §20 | WARNING | `pull_request_target:` trigger — runs with write-scoped secrets against forked code. CWE-829. |
| `actions-unpinned-uses` | §20 | WARNING | `uses: owner/action@<tag>` not pinned to a 40-char commit SHA — mutable-ref supply-chain risk. CWE-1357. |

**GitHub Actions rule count: 3.**

## Taint-tracking catalog (`taint-baseline.yml`) — PHP · Python · JS

semgrep CE `mode: taint` — tracks request data **flowing** to a sink across variable assignments
(the indirect case single-pattern rules miss), with sanitizers to stay quiet on handled input.

| Rule id | Baseline § | Severity | Enforces / detects |
|---|---|---|---|
| `php-taint-command-exec` | §16 | ERROR | Request data reaching exec/system/shell_exec/passthru/popen/proc_open/backticks — command injection. Sanitizers: escapeshellarg/intval/(int). Not escapeshellcmd: the value can still add arguments. `proc_open` with an array is reported too, although it starts no shell (§16): check it by hand. No single-pattern PHP rule covered this. CWE-78. |
| `php-taint-file-include` | §7/§16 | ERROR | Request data reaching include/require/fopen/file_get_contents/readfile — LFI / path traversal. Sanitizer: basename. That is enough only for data files: code to include comes from a fixed list (§7), so look at such an `include` by hand. CWE-22/98. |
| `php-taint-sql-query` | §2 | ERROR | Request data flowing (indirectly) into a SQL query STRING. `focus-metavariable` pins the query position, so a parameterized call passing the value in the params array is NOT flagged. CWE-89. |
| `py-taint-command-exec` | §16 | ERROR | External input (request/argv/input) -> os.system/os.popen/subprocess shell=True. Sanitizers shlex.quote/int. CWE-78. |
| `py-taint-sql-query` | §2 | ERROR | Request flowing into a SQL query string; focus-metavariable spares parameterized execute(sql, params). CWE-89. |
| `js-taint-command-exec` | §16 | ERROR | req.query/body/params flowing into child_process.exec/execSync. CWE-78. |

**Taint rule count: 6** (3 PHP, 2 Python, 1 JS).

## Language coverage vs the baseline

Statically ruled today: **PHP, Python, JavaScript/TypeScript, Java, C#, Dockerfile, GitHub-Actions
YAML** (semgrep) **+ PowerShell** (PSScriptAnalyzer) **+ Shell/Bash** (shellcheck, `scan_sh.sh`),
plus the probe / web-root / secret (gitleaks) stages. Baseline surfaces still **LLM-review-only**:
VBA/Office macros, and the reasoning-bound classes (CSRF absence, IDOR, missing-eligibility) that no
pattern can decide.
