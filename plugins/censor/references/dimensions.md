# Dimensions

These are the classes of weakness that scanners cannot judge. Do not confirm that a dimension exists: investigate it with
the technique given. A batch reviewer works all twelve for every file in the batch. The access-control reviewer works
2 and 4 for the whole application.

The section numbers (`§`) are those of the baseline that comes with this plugin. If you were given another baseline, find
the matching rule in it by subject.

1. **SQL injection** (§2). Is user input actually bound, or cast to a number, or taken from a fixed list? Confirm which
   queries are real problems and which are safe. Look in the same way for input that reaches a NoSQL query as an operator
   (§16) or an LDAP filter or name without escaping (§3).
2. **Access control and IDOR** (§6), the check that finds the most. For every endpoint that reads or writes a record: is
   the record tied to the caller, or is an `id` from the request used directly? Follow `access-control.md`.
   - Trace the write path separately from the read path. A page that checks eligibility before it shows a record does
     not mean that saving the record is checked.
   - If eligibility lives in a shared helper or a stored procedure, search the whole schema and all migrations to prove
     that every writer goes through it. A write procedure that skips the check lets any signed-in user create records
     for others.
   - Small sequential ids are trivial to go through one by one.
   - When a check runs before a write and is not part of it: is the state that was checked still guaranteed when the
     write happens? Think of two users, or two requests, at once: a limit, a balance, an approval or a status.
3. **CSRF** (§4). It is easy to miss, because nothing looks wrong. Does every request that changes something (POST, PUT,
   DELETE, and anything that deletes, sends mail or runs a command) carry a CSRF token, and is it verified? Search the
   application for `csrf`. If nothing comes back, that is the finding. Can a GET request change something? Is `SameSite`
   set?
4. **Missing eligibility and authorization** (§5, §6). Look for a sensitive action that is guarded only by a hidden form
   field, a button that is not shown, or a check in the browser. Work out the check again from the server's side. Look
   for endpoints that send mail to a recipient named in the request, without a list of allowed ones.
5. **Sign-in and sessions** (§5, §14, §15). Is a new session id issued at sign-in (fixation)? Is the OAuth `state` value
   checked? Are the cookie flags set? Above all, does the application believe an identity from a cookie or header that
   the client can forge? Does signing out end the session on the server, or only remove the browser's cookie?
   - When the person in a session changes (sign-in, sign-in as someone else, switching to another account), what
     stays in the session from before: a CSRF token, cached rights, a pending action? A new session id does not clear
     the data.
   - Can another host under the same parent domain set a cookie with the application's cookie name? Only the `__Host-`
     prefix rules that out. What does the application do with a request that carries the cookie twice?
   - If several applications share a host name: which of them receive each other's session cookies, and could their code
     use them?
6. **Secrets, configuration and the deployed web root** (§1, §9, §11, §17). Look for secrets that are committed or served,
   and for debug endpoints such as `phpinfo` or a dump of the environment. The deployed document root matters more than
   the repository: backups (`*.zip`, `_backups/`), data exports (`.csv`, `.xlsx`), `.sql` dumps, token files and
   installers are often found only there, and are often the worst finding. If you were not given its listing, say so.
   Does the server serve `.txt`, `.json` or configuration files as they are?
   Which one-off scripts, probes and test files does the deployment copy to the server? Read the deploy list if the
   source has one, and list every such file, not only the first.
7. **XSS and output** (§3, §18). Look for untrusted values shown without escaping, `innerHTML` built from strings, `href`
   or `src` from input without a check of the scheme, and the ways around a framework's escaping (`Html.Raw`,
   `dangerouslySetInnerHTML`, `th:utext`, `v-html`).
8. **File upload and path traversal** (§7). Is the client's file name trusted in a path? Is content checked by its bytes
   and not by its extension? Do download endpoints keep the requested path inside its folder?
9. **Command and code execution** (§16, §19). Look for `exec`, `shell_exec`, `proc_open`, `Runtime.exec`, `Process.Start`
   or PowerShell built from request data, deserialization of untrusted data, SpEL or OGNL, and XXE.
   Look also for requests that the server sends to an address from the user (SSRF, §14): webhooks, imports, previews.
10. **Dead and debug code** (§9). Look for old, copied or test versions of a page that can still be reached, leftover
    diagnostics, and `DEBUG=true`. A `302` to the sign-in page is not removal: a forged cookie may get past it.
11. **Headers, CSP and TLS** (§8, §8a). Use the probe's results if you have them. Look also for redirects that drop to
    plain HTTP, for redirects to an address from the request (§8), and for the canonical host.
12. **Errors and information disclosure** (§12). Look for stack traces or SQL errors shown to the user, and for a
    startup `die()` that answers 200 instead of 503. Read also the fixed texts that the code itself writes when something
    fails at startup or is missing: do they name files, paths, settings or accounts to a visitor?

## Before you finish

Ask yourself: which dimensions did I investigate, and which did I only skim? Did I check the write path of every data
endpoint, not only the read? Did I search for CSRF? Was the deployed root listed, or only the repository? What could a
person still find that I did not look for? Whatever you did not really assess goes in your reply as not checked.

These parts of the baseline have no dimension of their own: request fields copied onto an object, prices and mail headers
(§3), asking for proof again before sensitive actions (§5), steps that can be skipped (§6), §10 components, §13 and §13a
noticing failures and performance, incoming webhooks and GraphQL limits (§14), the cryptography rules in §15 other than
those on identity data, abandoned DNS names (§17), §20 build pipelines, §21 working files, and §22 data about people.
The rule scan covers part of §15 and §20, and `access-control.md` has the copied fields. Name them as not reviewed, unless
you did review them.
