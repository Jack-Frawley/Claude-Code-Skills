# Security Baseline

A general security baseline for web applications, written from public standards. Developers can use it as a checklist while they build. Reviewers can cite a section number together with the name of a rule, for example "§6, Random identifiers are not permission". Every rule name is used once.

**How to read a rule.** Each rule has a short name, then what must hold, then how to check it, then its references in brackets. "Must" marks something that a cited standard requires, or a condition without which the named weakness is present. "Should" marks good practice: a departure is worth a question, but it is not a defect by itself. A rule that begins with "if" applies only to applications of that kind.

**References.** ASVS is the OWASP Application Security Verification Standard, version 4.0.3. Version 5 numbers its requirements differently, so do not carry a number over. WSTG is the OWASP Web Security Testing Guide, version 4.2. "Top 10" is the OWASP Top 10 in its 2021 edition; the 2025 edition numbers its categories differently, so keep the year when you quote an identifier. "Cheat sheet" means the OWASP Cheat Sheet Series. CWE is the MITRE list of weakness types, version 5.1, and RFCs are published by the RFC Editor. "Good practice" means that no public standard fits the rule closely.

**What this is not.** It is a starting point, not a certification. Meeting every rule does not prove that an application is secure, and a rule that does not fit an application should be set aside with a written reason. Some ASVS requirements cited here belong to its levels 2 and 3; choose the level that fits the risk. Test only systems that you have permission to test. Checks that send, change or delete something belong on a test system with test data.

## 1. Secrets and settings

- **Secrets stay out of version control.** Passwords, API keys, tokens, private keys and connection strings with credentials must not appear in source code or in repository history. This includes scripts, notebooks, infrastructure definitions, mobile applications and test code. Search the current tree and the full history with a secret scanner, and look for string literals assigned to names such as `password`, `secret` or `api_key`. [CWE-798; ASVS 2.10.4, 6.4.1]
- **Secrets reach the application from outside the code.** A secret should come from a secrets manager, a protected file or the process environment, and only the process that needs it should be able to read it. Environment variables are visible to the process, to its children and to anything that dumps the environment, so they are a delivery method, not a vault. [Secrets Management Cheat Sheet; CWE-526]
- **Example configuration holds no real values.** A repository should carry a template that names every setting with an empty or plainly fake value. The real file must not be committed, and an ignore rule should make that hard to do by mistake. Check that no value in the template works anywhere. [CWE-798; good practice]
- **Secret files have narrow permissions.** Only the account that runs the application, and its administrators, may read a file that holds secrets; the web process should not be able to change it. Read the actual access list on the server, including inherited entries, not only the deployment script. [CWE-732; WSTG-CONF-09]
- **Missing secrets are never replaced by a default.** If a required secret is absent or empty, the application must not continue with a built-in key, an empty password or a disabled check. It should refuse to start, with a clear message in the server log. Look for fallbacks such as `getenv('KEY') ?: 'changeme'`. [CWE-636; CWE-1188]
- **Configuration is validated at startup.** Required settings should be checked once, early, for presence, type and range, so that a bad value fails at deployment and not in the middle of a request. Name the bad setting in the log, never its value. [Top 10 A05:2021; CWE-1188]
- **A leaked secret is replaced.** A secret that reached a repository, a log, a ticket or a public page must be treated as known to others: revoke it, issue a new one, and review its use while it was exposed. Deleting the file or the commit does not make the secret safe again. [Secrets Management Cheat Sheet]
- **Container images hold no secrets.** A secret in `ENV`, `ARG` or a copied file remains in the image layers or metadata. Supply it at run time, or use a build secret mount if the build itself needs it. Check with the image history as well as the Dockerfile. [CWE-798; Docker Security Cheat Sheet]

## 2. Working with the database

- **Queries are parameterized.** Every data value must reach the database as a bound parameter. Concatenation, interpolation or formatting that puts a value into query text is a finding, also when the value comes from the database itself. Text built only from constants, generated placeholders and names from a fixed list is safe. The result of converting a value to a number type, such as `(int)$id`, cannot inject either, although binding is still the better form; a check that leaves the text unchanged is not a conversion. Follow each query string back to where it was built, not only to the call that runs it. [CWE-89; ASVS 5.3.4]
- **List conditions are bound one by one.** For an `IN (...)` condition, generate one placeholder per value and bind each value. Handle the empty list separately, because `IN ()` is an error in many databases. [CWE-89; Query Parameterization Cheat Sheet]

  ```php
  if ($ids === []) {
      return [];
  }
  $marks = implode(',', array_fill(0, count($ids), '?'));
  $stmt = $pdo->prepare("SELECT id, title FROM document WHERE id IN ($marks) AND owner_id = ?");
  $stmt->execute([...array_values($ids), $userId]);
  ```

- **Names come from a fixed list.** Table names, column names and sort directions cannot be bound as parameters. Map the request value to a name written in the code, and reject or default anything else. Escaping or pattern matching alone is weaker than a fixed list. [CWE-89; SQL Injection Prevention Cheat Sheet]

  ```php
  $columns = ['name' => 'last_name', 'date' => 'created_at'];
  $sort = $_GET['sort'] ?? '';
  $column = is_string($sort) ? ($columns[$sort] ?? 'created_at') : 'created_at';
  $direction = ($_GET['dir'] ?? '') === 'desc' ? 'DESC' : 'ASC';
  $sql = "SELECT id, last_name FROM person ORDER BY $column $direction";
  ```

- **Stored procedures and ORMs are not exempt.** A procedure that builds dynamic SQL, and an ORM method that accepts raw query text, need the same binding. Search for the raw query methods of the framework in use. [CWE-89; ASVS 5.3.4]
- **Each application has its own limited account.** The account must hold only the rights that the application uses. It should belong to that one application, be limited to its own database or schema, not own the database, and not be able to change the schema at run time. List the account's effective rights, including those from group and role membership. [CWE-250; Database Security Cheat Sheet]
- **The database connection is encrypted and verified.** If the connection crosses a network, it must use TLS, and the client must check the certificate chain and the host name. Settings such as `TrustServerCertificate=yes`, `sslmode=require` in PostgreSQL clients or a disabled verify option encrypt the traffic without proving which server answers; `sslmode=verify-full` checks both. [CWE-295; ASVS 9.2.1, 9.2.2]

## 3. Safe output and untrusted input (XSS)

- **Output is encoded by default.** Untrusted data must be encoded for the place where it appears, at the moment of output. Use a template engine with automatic escaping, and treat every place that turns it off (`autoescape=False`, `|safe`, `{!! !!}`) as something to justify. Section 18 lists the contexts. [CWE-79; ASVS 5.3.1, 5.3.3]
- **Stored data is untrusted too.** Values from the database, from files, from other systems and from directory services need the same encoding as request data. Encode on output, not before storage. [CWE-79; WSTG-INPV-02]
- **Rich text goes through a sanitizer.** If users may submit HTML, it must pass a maintained HTML sanitizer with an allowlist of tags and attributes. Regular expressions and tag stripping are not a substitute. Do not change the markup after it was sanitized. Markdown needs the same step if its renderer lets raw HTML or `javascript:` links through. [CWE-79; ASVS 5.2.1, 5.2.8]
- **Scripts insert text as text.** In JavaScript, put untrusted values into the page with `textContent` or by creating elements and setting safe attributes. A string built for `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write` is a finding when it contains an untrusted value that was neither sanitized nor encoded for the exact place where it appears (section 18). A link target also needs the scheme check below. [CWE-79; DOM based XSS Prevention Cheat Sheet]
- **Link targets have an allowed scheme.** HTML encoding does not stop `javascript:` in an `href` or `src`. Parse the URL and accept only the schemes the feature needs, on the server when the value is stored or shown, and in the browser when a script sets it. [CWE-79; CWE-83]

  ```js
  function safeHref(value) {
    try {
      const url = new URL(value, window.location.origin);
      return ["http:", "https:", "mailto:"].includes(url.protocol) ? url.href : "#";
    } catch {
      return "#";
    }
  }
  ```

- **LDAP values are escaped for their position.** If the application queries a directory, user input in a search filter must be escaped for filters, and input in a distinguished name for names; the rules differ. In PHP these are `ldap_escape($value, '', LDAP_ESCAPE_FILTER)` and `LDAP_ESCAPE_DN`. [CWE-90; ASVS 5.3.7; LDAP Injection Prevention Cheat Sheet]
- **PHP never unserializes untrusted data.** `unserialize()` on data that a client can influence can create objects and run their magic methods. Exchange data as JSON. If old data has to be read, pass `['allowed_classes' => false]` and verify its integrity first. [CWE-502; ASVS 5.5.3]
- **Input is validated on the server.** Check type, length, range and allowed values where the application receives the data, and reject what does not fit. Browser checks help the user but protect nothing. Validation reduces what reaches the code; it does not replace binding, encoding or authorization. [ASVS 1.5.3, 5.1.3, 5.1.4; CWE-1284; CWE-1287]
- **Validation patterns match the whole value.** A pattern used to accept input must be anchored at both ends, with every alternative inside the anchors: `^(a|b)$`, not `^a|b$`. In PCRE, Python and .NET, `$` also matches before a final line break; use `\z` in PCRE and .NET, and `re.fullmatch()` in Python. In Ruby, `^` and `$` match at every line, so use `\A` and `\z`. [CWE-777]
- **Patterns cannot be made to hang.** A pattern with nested or overlapping repetition, such as `(a+)+$`, can take exponential time on crafted input in a backtracking engine. Limit input length first, simplify the pattern, or use a linear-time engine. [CWE-1333]
- **Only named fields are written.** If a framework copies request fields onto an object, the code must list the fields a user may set, so that `is_admin` or `owner_id` cannot be added to a request. Look for calls that pass the whole request body to a create or update method. [CWE-915; ASVS 5.1.2]
- **Prices and totals come from the server.** The request should say which items and how many. The server must look up prices, discounts, fees and totals itself, ignore any that the browser sends, and refuse a quantity that is negative, a fraction where only whole numbers make sense, or beyond a sensible limit. On a test system, change a price field and send a quantity of -1. [CWE-472; CWE-1284; ASVS 11.1.5; WSTG-BUSL-01]
- **Mail headers take no line breaks.** If request data reaches the subject, the sender, a recipient or another header of a message, a value with CR or LF must be refused. Otherwise a contact form can be made to add recipients. Build messages with a maintained mail library, not by joining strings. On a test system, send a request, not through the form, whose encoded subject holds `%0D%0ABcc:` and an address of your own. [CWE-93; ASVS 5.2.3; WSTG-INPV-10]

## 4. Cross-site request forgery (CSRF)

This section applies when the browser attaches credentials by itself: cookies, HTTP authentication or client certificates. An API that accepts only a token which a script must add to a header is not open to classic CSRF.

- **State-changing requests carry proof of origin.** Every such request must be protected, normally by an unpredictable token tied to the session and sent in the body or a custom header, never in a cookie alone or in a URL. Where tokens are used, repeat a request without the token and with the token of another session: both must be refused. Where request headers are judged instead, see the rule on Fetch Metadata below. [CWE-352; ASVS 4.2.2; Cross-Site Request Forgery Prevention Cheat Sheet]
- **Protection is enforced in one place.** The check should run in middleware or a front controller for all unsafe methods, with a short, explicit list of exceptions. A check that every handler must remember will be missed in one of them. Compare the route list with the exceptions, and look for handlers that bypass the common entry point. [CWE-352; ASVS 1.1.6]
- **Empty and malformed tokens are refused.** A missing token on both sides must not compare as equal, and an array or other type must not pass or cause an error page. Compare in constant time. [CWE-352]

  ```php
  $sent = $_POST['csrf_token'] ?? null;
  $held = $_SESSION['csrf_token'] ?? null;
  if (!is_string($sent) || !is_string($held) || $held === '' || !hash_equals($held, $sent)) {
      http_response_code(403);
      exit;
  }
  ```

- **Safe methods change nothing.** GET, HEAD and OPTIONS must not change application data. `SameSite=Lax` cookies still accompany top-level GET navigation, and crawlers and link previews follow links. Look for delete, approve, toggle and sign-out actions behind plain links. The callback of a federated sign-in is a usual exception: it often arrives by GET and creates a session, and `state`, PKCE or `nonce` protects it (section 5). [CWE-352; CWE-650; RFC 9110 section 9.2.1]
- **SameSite and Fetch Metadata support the check.** Set `SameSite` on session cookies, but do not rely on it alone: it treats sibling subdomains as the same site. Judging `Sec-Fetch-Site` on every unsafe request is a sound server-side control: accept `same-origin`, refuse `cross-site`, and refuse `same-site` unless `Origin` names a trusted sibling. The value `none` means that the user started the request directly, not another site. It can be accepted. When the header is missing, compare `Origin` with the application's own origin. Missing headers and `Origin: null` prove nothing, so a request that has only those needs another check, such as a token. [Cross-Site Request Forgery Prevention Cheat Sheet; CWE-1275]
- **Sign-in is covered as well.** The sign-in form should have CSRF protection, so that an attacker cannot sign a visitor in to the attacker's account. For federated sign-in, see the `state` rule in section 5. [CWE-352; Cross-Site Request Forgery Prevention Cheat Sheet]
- **Request metadata is not trusted by default.** The `Host` header, `X-Forwarded-*` headers and the requested path come from the client, also when the language exposes them as server variables. A security decision must not rest on them unless a trusted proxy sets them, removes the client's copy and is the only route in. A reset link or an origin check should use a configured host name. [CWE-807; WSTG-INPV-17]
- **Repeated submissions act once.** If an action must happen only once, such as a payment or an approval, the server must make it so with a unique constraint, a single-use key or a conditional update. Disabling the button does not do this. Send the same request twice at the same moment and count the results. [CWE-837; ASVS 11.1.6]
- **WebSocket handshakes check the origin.** If the application uses WebSockets with cookie authentication, the server must compare the `Origin` of the handshake with an allowlist, because the same-origin policy does not block the connection. [CWE-1385; WSTG-CLNT-10]

## 5. Signing in and staying signed in

**Signing in**

- **Identity comes from a source the client cannot forge.** Who the user is must be read from server-side session state, from a token or cookie whose integrity was verified, or from a trusted proxy as section 15 describes. A plain cookie, a form field or a header that the client can supply is a bypass when it names the user or the role. Follow the identity variable back to its source. [CWE-565; CWE-290; ASVS 4.1.2]
- **Federated sign-in is bound to the browser that began it.** If the application uses OAuth or OpenID Connect, use the authorization code flow with PKCE, and tie the response to the user's browser through a one-time `state`, PKCE or `nonce`. Redirect addresses must be registered in full and matched exactly. [CWE-352; RFC 9700; OAuth 2.0 Protocol Cheatsheet]
- **Federated accounts are matched by stable identifiers.** Accept tokens only from the expected issuer and, with a multi-tenant provider, only from allowed tenants. Link accounts by issuer and subject. An e-mail address or display name can change or be set by another tenant, so it must not decide access. [CWE-290; OpenID Connect Core 1.0 section 5.7]
- **Password rules follow current guidance.** If the application stores passwords, allow long ones (at least 64 characters), check new ones against known breached or common passwords, and do not demand character mixes or periodic changes. ASVS 4.0.3 asks for at least 12 characters; NIST SP 800-63B-4 asks for 15 where the password is the only factor. Store them as section 15 describes, never with MD5 or SHA-1. [ASVS 2.1; NIST SP 800-63B; CWE-521]
- **Guessing is slowed.** Limit failed sign-ins per account and per source, and do not let the limit become an easy way to lock others out. Test that the limit also holds on APIs, password reset and second-factor codes. [CWE-307; ASVS 2.2.1; WSTG-ATHN-03]
- **Stronger factors protect stronger rights.** Administrative access must use multi-factor authentication, and other users should be offered it. Phishing-resistant methods such as passkeys are preferable to codes sent by SMS. [CWE-308; ASVS 4.3.1, 2.2.2]
- **Sign-in and reset do not reveal accounts.** Messages, status codes and, as far as practical, response times should be the same for known and unknown accounts. [CWE-204; CWE-208; WSTG-IDNT-04]
- **Reset links are single-use and short-lived.** If the application has password recovery, the token must be random, expire soon and work only once, and it should be stored only as a hash. Changing a password must require the current one or a fresh recovery step. [CWE-640; CWE-620; ASVS 2.1.6, 2.5.6; Forgot Password Cheat Sheet]
- **Unauthenticated endpoints have limits.** Sign-in, search, contact forms, file conversion and similar public functions should limit request rate and size by a key the client cannot freely choose. [CWE-770; ASVS 11.1.4]

**Sessions**

- **A new session identifier is issued at sign-in.** The identifier must change when a user signs in, and should change when privileges rise. In PHP, look for `session_regenerate_id(true)` after the credentials are verified. Test by comparing the cookie before and after. [CWE-384; ASVS 3.2.1]
- **Session cookies carry the protective attributes.** They must have `Secure`, `HttpOnly` and an explicit `SameSite` value. Read the `Set-Cookie` header on a running site, because a proxy or a second framework can change it. [CWE-614; CWE-1004; CWE-1275; ASVS 3.4.1 to 3.4.3]
- **The cookie is limited to its host.** Use the `__Host-` prefix, which browsers accept only with `Secure`, `Path=/` and no `Domain`. If several applications share a host name, use distinct cookie names and narrow paths; this rules out `__Host-`, so use `__Secure-` instead, which requires only `Secure`. A path is not a security boundary, so applications that do not trust each other need separate host names. [ASVS 3.4.4, 3.4.5; RFC 6265 section 8.5]

  ```http
  Set-Cookie: __Host-session=<random value>; Path=/; Secure; HttpOnly; SameSite=Lax
  ```

- **Sessions end.** There must be an idle limit and an absolute limit, enforced on the server and chosen for the risk. A cookie lifetime alone is not enough, since the client controls the cookie. Replay an old session cookie after each limit. [CWE-1463; ASVS 3.3.2; Session Management Cheat Sheet]
- **Sign-out and credential changes invalidate sessions.** Sign-out must destroy the session on the server, not only the cookie. After a password change, a user must be able to end all other sessions. [CWE-1465; CWE-1466; ASVS 3.3.1, 3.3.3]
- **Background requests handle an expired session.** An API or script request with an expired session should receive 401, not a redirect to a sign-in page that the script reads as data. Automatic polling should not count as user activity, or the idle limit never takes effect. [ASVS 3.3; good practice]
- **Session storage is private to the application.** If sessions are stored in files, only the application's account and administrators may read them, so a directory of their own is better than a shared temporary one. Confirm that expired sessions are really removed. [CWE-732; Session Management Cheat Sheet]
- **Long requests do not hold the session lock.** If the session store locks per session, as PHP's file handler does, a polling or streaming request blocks the user's other requests. Read what is needed, then release the lock, for example with `session_write_close()`. [Good practice]

**After sign-in**

- **Eligibility is checked on the server.** A hidden button, a disabled field or a client-side route is not a control. Every request for a sensitive action must repeat the check on the server. Send the request directly as a user who should not have it. [CWE-602; ASVS 1.4.1, 4.1.1]
- **Sensitive actions ask for proof again.** Before a change that could hand over the account or cannot be undone, such as a new e-mail address, second factor or bank account, the server should ask for the password or second factor again unless that happened minutes ago. An open session alone may be a stolen one or an unlocked computer. Send the request directly from a session that signed in long ago. [CWE-306; ASVS 3.7.1; Transaction Authorization Cheat Sheet]
- **API tokens can be revoked.** If users receive API tokens, revocation must take effect on the server. The application should store only a hash, show the value once, and record owner, scope, expiry and last use. [CWE-522; Secrets Management Cheat Sheet]

## 6. Who may reach which record (access control, IDOR)

- **Every record access checks this user and this record.** An endpoint that takes an identifier must confirm that the signed-in user may perform this operation on that record. Best is to put the condition in the query itself. Sign in as two users, exchange identifiers in URLs, bodies and headers, and try read, change, delete and export. [CWE-639; ASVS 4.2.1; WSTG-ATHZ-04]
- **Random identifiers are not permission.** A UUID makes guessing harder, but identifiers leak through links, logs and exports. The check is still required. [CWE-639; Insecure Direct Object Reference Prevention Cheat Sheet]
- **Access is denied unless granted.** A route with no declared rule must be closed, an unknown role must have no rights, and an error in the check must refuse the request. Look for a missing `else`, a default role with rights, and exceptions that are caught and ignored. [CWE-636; ASVS 4.1.3, 4.1.5]
- **All ways to the same data apply the same filter.** List, detail, search, export, report, print view, attachment, autocomplete and API often have separate queries. Compare them: a filter that exists in one and is missing from another without a stated reason is a finding. Counts and totals can disclose hidden records too. [CWE-862; CWE-863]
- **Checks are shared code.** Permission logic should be in one tested function or policy layer that all callers use, not copied into handlers. Search for role names and permission strings compared directly in page code. [ASVS 1.1.6, 1.4.4]
- **Stored permissions start with the least.** A new user, role, record or permission column must default to no access or the lowest level, in the database definition as well as the code. Check what a null or unrecognized stored value means. [CWE-276; CWE-1188]
- **Administrators cannot grant without limit.** If the application lets some users manage others, the server must check that the grantor may assign that role, and to that person. Submit a higher role than the form offers. [CWE-863; WSTG-ATHZ-03]
- **Accounts that are disabled at the source lose access.** If users are synchronized from a directory, disabled and removed accounts must lose their access here too, and their open sessions should end. Incomplete input should stop the synchronization instead of being applied. Disable a test account at the source and try to use it. [CWE-286; NIST SP 800-53 AC-2]
- **Steps cannot be skipped.** If a process has an order, such as cart, payment and delivery, or request and approval, the server must keep the current state and refuse a request that does not follow from it. A step number in a hidden field or a cookie proves nothing. Send the last request of the process without the ones before it. [CWE-841; ASVS 11.1.1; WSTG-BUSL-06; Business Logic Security Cheat Sheet]
- **Cross-origin access is a short list.** If the application sends CORS headers, `Access-Control-Allow-Origin` must come from an exact allowlist; `*` is acceptable only for public data served without credentials. Reflecting any origin while allowing credentials, matching by suffix without the dot, or accepting `null` opens the data to other sites. If the header varies with the request, send `Vary: Origin`. [CWE-942; ASVS 14.5.3; WSTG-CLNT-07]

## 7. Uploaded files and file paths

The upload rules apply if the application accepts files. The path rule applies to every application that opens files by a name it receives.

- **The type is decided by content.** Allow a short list of types. Check the extension against the list and the content against the type. The `Content-Type` sent by the client and the file name prove nothing. [CWE-434; ASVS 12.2.1; File Upload Cheat Sheet]
- **Images are decoded and written again.** Decode the image with a maintained library, limit its pixel dimensions before the full decode, and save a new file. This removes most appended content and metadata such as location. SVG is a document that can hold script: refuse it, sanitize it, or serve it so that it cannot run. [CWE-434; ASVS 5.2.7]
- **Validation comes before permanent storage.** Keep a new file in a private temporary place until size, type and content checks have passed, then move it. A file that is reachable while it is being checked is already published. [CWE-434; CWE-367]
- **Files from untrusted users are scanned.** Uploaded files must pass a malware scan before others can open them. When the scanner is unavailable, the file should count as not scanned, not as clean. [ASVS 12.4.2; File Upload Cheat Sheet]
- **The server chooses the storage name.** Store under a random name and keep the original name only as data for display. A destination path that uses the client's file name as it was sent is a finding. A name that was reduced to a plain file name with a strict set of characters is not a traversal, but it is weaker than a random one: it is acceptable only if the extension is on the allowlist, names such as `.htaccess` and `web.config` are refused, and an existing file is never overwritten. [CWE-73; ASVS 12.3.1; File Upload Cheat Sheet]
- **A replacement gets a new name.** When a file is replaced, store it under a new name and switch the reference. Caches then cannot serve the old content, and a failed upload does not destroy the previous file. [Good practice]
- **Private files are served through a check.** Uploads must be stored outside the document root. Unless a file is meant to be public, deliver it through a handler that applies the access rule of the record it belongs to (section 6). Request a file address while signed out, and as another user. [CWE-552; ASVS 12.4.1]
- **Uploads cannot run.** Where the platform leaves no choice but a served directory, script execution and per-directory configuration files must be disabled there. Upload a harmless script and confirm that it is not executed. [CWE-434; ASVS 12.5.2]
- **Downloads have fixed response headers.** Send the type recorded by the server, `X-Content-Type-Options: nosniff`, and `Content-Disposition: attachment` unless the type is safe to show. HTML and SVG from users must not run on the application's own origin: send them as attachments, sanitize them, or serve them from a separate domain. For file names in the header, see section 19. [CWE-434; ASVS 1.12.2, 12.5.2, 14.4.4]
- **Size and number are limited.** The server must limit the size of a request, the number of files and the storage per user. Set the limit in the web server as well as the application, so that a large body is refused before it is read in full. [CWE-770; ASVS 12.1.1, 12.1.3]
- **Oversized requests fail clearly.** Confirm what the platform does above the limit. PHP, for example, leaves `$_POST` and `$_FILES` empty when `post_max_size` is exceeded, which can look like a missing token or an empty form. Return 413 or a clear message, and store nothing. [ASVS 12.1.1; RFC 9110 section 15.5.14]
- **A failed database write leaves no file behind.** If the record cannot be saved, remove the stored file; if the file cannot be stored, do not save the record. A periodic comparison should find what was missed. [CWE-459]
- **Cleanup deletes only what is known to be unused.** If a job removes unused files, it should act only on a complete list of the files in use, stay inside one directory after links are resolved, and leave recent files alone. A trial run that only lists the files makes it possible to check. [CWE-73; CWE-59; CWE-252]
- **Paths stay inside their base directory.** A name from a request that reaches `include`, `fopen`, `readfile` or similar must be mapped from a fixed list or, for data files, reduced to a plain file name, resolved to its full path and compared with the base directory. Never include code by a requested name. [CWE-22; CWE-98; ASVS 12.3.2, 12.3.3]

  ```php
  $base = realpath('/srv/example/files');
  $valid = is_string($name) && !str_contains($name, "\0");
  $path = $valid ? realpath($base . '/' . basename($name)) : false;
  if ($base === false || $path === false || !is_file($path)
      || !str_starts_with($path, $base . DIRECTORY_SEPARATOR)) {
      http_response_code(404);
      exit;
  }
  ```

## 8. Transport security and response headers

- **All traffic uses HTTPS.** Pages, APIs and assets must be available only over TLS 1.2 or later, and plain HTTP should do nothing but redirect. Cookies with session or identity data must be `Secure`. Request the site over HTTP and look for content, cookies and forms. [CWE-319; CWE-614; ASVS 9.1.1, 9.1.3]
- **HSTS is set.** Responses over HTTPS must send `Strict-Transport-Security` with a long `max-age`; one year (31536000) or more is usual. Add `includeSubDomains` only when every subdomain supports HTTPS, and `preload` only as a deliberate decision, because it is slow to undo. Browsers ignore the header over HTTP. [ASVS 14.4.5; RFC 6797; WSTG-CONF-07]
- **Outbound TLS is verified.** Code that calls other systems must verify the certificate and the host name. `verify=False`, `CURLOPT_SSL_VERIFYPEER => false`, `CURLOPT_SSL_VERIFYHOST => 0`, `rejectUnauthorized: false` and callbacks that always return true are findings. For an internal authority, add its certificate to the trust store. [CWE-295; ASVS 9.2.1]
- **Basic response headers are present.** Send `X-Content-Type-Options: nosniff`, a `Referrer-Policy` such as `strict-origin-when-cross-origin`, and framing control through the CSP directive `frame-ancestors`, with `X-Frame-Options` for older browsers. Check error pages, downloads and API responses as well as normal pages. [ASVS 14.4.4, 14.4.6, 14.4.7; HTTP Headers Cheat Sheet]
- **A content security policy is in force.** Every HTML response must have a CSP that limits script sources. For an existing site, start with `Content-Security-Policy-Report-Only`, correct what it reports, then enforce; a policy that only reports blocks nothing. Section 8a has the content. [ASVS 14.4.3; Content Security Policy Cheat Sheet]
- **Redirects never leave HTTPS.** Follow each redirect chain and check that no step goes to `http://`. The usual cause is an application behind a proxy that does not know the original request was HTTPS. [CWE-319]
- **There is one canonical host name.** The server should answer only for the names it is configured for, redirect alternatives to one name, and refuse unknown `Host` values. Send a made-up `Host` header and look for it in links, redirects and e-mails. [Top 10 A05:2021; WSTG-INPV-17]
- **Redirect targets are controlled.** A redirect must not go to an address taken from the request unless it is on an allowlist. For a "return to" value, accept only a local path. Browsers read `//example.com` and `/\example.com` as another host and drop tabs and line breaks, so check for all of these. [CWE-601; ASVS 5.1.5; Unvalidated Redirects and Forwards Cheat Sheet]

  ```php
  $next = $_GET['next'] ?? '/';
  if (!is_string($next) || preg_match('~\A/(?![/\\\\])[^\x00-\x1F\x7F\\\\]*\z~', $next) !== 1) {
      $next = '/';
  }
  header('Location: ' . $next);
  exit;
  ```

- **Header values cannot start a new header.** Request data in a response header must not contain CR or LF. Many current platforms refuse such values, but confirm this for the version in use. [CWE-113; ASVS 5.3.1]

## 8a. Building for a strict Content Security Policy

A strict policy is easy to keep and hard to add later. New applications should start with one. The rules on dynamic code also cover server code, since the same habit causes the same weakness there.

- **Start strict.** Begin with a policy that allows the application's own files and nothing inline, and widen it only for a known need. `base-uri`, `form-action` and `frame-ancestors` do not fall back to `default-src`, so state them. `'unsafe-inline'` or a wildcard in `script-src` removes most of the benefit. Browsers ignore `'unsafe-inline'` when the same directive also has a nonce or a hash, so there it is only a fallback for very old browsers, not a finding. [Content Security Policy Cheat Sheet; W3C CSP Level 3]

  ```http
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
  ```

- **A nonce is new in every response.** If inline scripts are needed, give each a nonce from a secure random source, created for each response and never reused. Load the page twice and compare. A fixed nonce, or a page cached together with its nonce, protects nothing. [Content Security Policy Cheat Sheet; W3C CSP Level 3]
- **No inline event handlers.** Replace `onclick=` and similar attributes with `addEventListener` in a script file. A nonce does not apply to event attributes. Search templates, and scripts that build markup, for `on*=` attributes and `javascript:` links. [Content Security Policy Cheat Sheet]
- **No inline styles.** Move `style=` attributes and `<style>` blocks to style sheets and use classes. A nonce can allow a `<style>` element, not a `style` attribute. [Content Security Policy Cheat Sheet; W3C CSP Level 3]
- **Scripts style through properties or classes.** Under a strict `style-src`, setting `element.style.width = "40%"` or a class works, while `setAttribute("style", ...)` and `style` attributes in inserted HTML are blocked. [Content Security Policy Cheat Sheet; MDN: style-src]
- **Know the signs of dependence on inline styles.** `'unsafe-inline'` in `style-src`, console messages about blocked styles, and parts of a page that lose size, color or visibility when the policy is enforced all show remaining inline styles. Search the source, and test with the policy enforced and the console open. [Content Security Policy Cheat Sheet]
- **No code from strings.** `eval`, `new Function`, string arguments to `setTimeout`, PHP `eval()`, `create_function()` and `assert()` on a string, and Python `eval()` or `exec()` must not receive untrusted data, and should not be used at all where a fixed map or a parser can do the work. Without `'unsafe-eval'`, the CSP blocks the browser forms. [CWE-95; ASVS 5.2.4]
- **Requests do not choose functions or variables.** `call_user_func()` with a requested name, and `extract()` or variable variables on request data, let a client call code or overwrite variables such as a permission flag. Read each expected field by name. [CWE-470; CWE-621]
- **Commands and serialized objects are code too.** Passing request data to a shell, or to a loader that can create objects, can run code just as `eval` does. Sections 16 and 19 have the safe forms for each language. [CWE-78; CWE-502]
- **Template source is fixed.** Values must be passed to a fixed template as variables, never joined into the template source, because the template engine would evaluate them. Send an expression such as `{{7*7}}` or `${7*7}` and look for 49 in the answer. [CWE-1336; ASVS 5.2.5; WSTG-INPV-18]

## 9. Debug and leftover code

- **No diagnostic pages in production.** `phpinfo()`, environment dumps, test pages, database consoles and profilers must not be deployed. Search the source for `phpinfo`, for `var_dump` or `print_r` whose output reaches a response, and for dumps of environment variables, and request the usual names on the running site. [CWE-489; ASVS 14.2.2, 14.3.2]
- **Development servers and debuggers are off.** An interactive debugger that can be reached is remote code execution: Flask or Werkzeug with `debug=True` is an example. Production must use a production server with debug mode off, set explicitly. [CWE-489; ASVS 14.3.2]
- **Assertions are not security checks.** Python removes `assert` when run with `-O`, and other languages have similar switches. A check that protects something must be an ordinary condition that raises an error or refuses the request. An assertion that only documents an assumption, or one in a test, is not a finding. CWE-617 is the nearest entry, not an exact one. [Python documentation: assert statement; CWE-617]
- **Unused code is removed.** Old copies such as `old_page` or `report2`, commented-out handlers and unused routes should be deleted; version control keeps the history. They can still run when requested, and they miss later fixes. [CWE-1164; ASVS 14.2.2]
- **Retired pages are really gone.** Removing the link to a page, or redirecting its visitors in the browser, does not remove the page. Request the old address directly, including with POST. The code should be removed, and the server must refuse the address or redirect before any of the old code runs. [WSTG-CONF-04; CWE-425]
- **Secrets and source cannot be downloaded.** Configuration, dependencies, templates, logs and repository data must not be reachable by any URL. Store them outside the served directory; where the platform does not allow that, the server must refuse them. Request `/.git/HEAD`, `/.env` and the configuration file by name. [CWE-538; CWE-527; ASVS 4.3.2]
- **Only known file types are served.** The web server must serve an allowlist of static extensions and refuse the rest, so that `.bak`, `.sql`, `.old`, `.zip` or an editor's copy is not delivered as text. [CWE-552; ASVS 12.5.1]
- **Command-line scripts cannot be requested.** Scripts for scheduled or manual use must not be reachable by a request, and should be outside the document root. A check at the top of the script that refuses web requests is a second barrier, not the first. [CWE-425]
- **Test and production are separate.** Each should have its own credentials, databases and keys, and a test site should not send real messages. If a test site holds real data, it needs the same protection as production. [Top 10 A05:2021; good practice]

## 10. Third-party components

- **Dependencies are locked and kept current.** Commit the lockfile, install from it exactly in builds (`npm ci`, `composer install`), and have a routine for updates. Check that no component is past its supported life. [CWE-1395; CWE-1104; ASVS 14.2.1]
- **Every environment runs the same packages.** The versions in development, test and production should come from one lockfile. Compare the installed list on the server with the lockfile, and look for libraries copied in by hand that no tool tracks. [Top 10 A08:2021; ASVS 14.2.5]
- **Known vulnerabilities are looked for.** Run a dependency scanner in the build and on a schedule, since new advisories appear for unchanged code. Include front-end libraries, base images and the language runtime. A finding needs an owner and a decision. [CWE-1395; ASVS 1.14.3; Vulnerable Dependency Management Cheat Sheet]
- **Externally hosted files have an integrity check.** A script or style sheet loaded from another host must have an `integrity` hash and `crossorigin`, or be hosted by the application itself. Where the provider changes the file in place and neither is possible, record the decision to trust that provider fully. [CWE-353; CWE-829; ASVS 14.2.3]
- **The origin of a package is known.** Use the official registry or an approved mirror, check names for look-alikes before adding a package, and reserve or scope internal package names so that a public package cannot take their place. [CWE-829; ASVS 14.2.4; Software Supply Chain Security Cheat Sheet]

## 11. Releasing and deploying

- **Production matches the repository.** What runs should be what a known commit contains. Compare hashes of the deployed files with the commit; report files that differ and files that exist only on the server. [ASVS 14.1.1, 14.1.5]
- **Deployment is scripted.** One repeatable command or pipeline should build, copy, set permissions and check. The script should stop at the first failure and refuse to deploy uncommitted changes. [ASVS 14.1.1, 14.1.4]
- **Dependent parts go out in a safe order.** Deploy what others need first: schema additions before the code that uses them, shared files before their callers. Remove old columns and files only when nothing uses them. Switching a complete new release into place avoids the problem for files. [ASVS 14.1.1; good practice]
- **Each file is verified after copying.** A copy that reports success can still be partial or go to the wrong place. Compare a hash for every deployed file. [ASVS 14.1.5; CWE-252]
- **The running site is checked after deployment.** Request a few real pages, including a protected one that must refuse an anonymous visitor, and check the version, the response headers and the error log. [ASVS 1.14.4, 14.1.1]
- **Tests must pass before a release.** The automated tests should run on the exact commit to be released, and a failure should stop it. Check that the pipeline cannot be passed with tests skipped or with none found. [ASVS 14.1.1; WSTG section 2.10]
- **A release can be traced.** Each deployment should record the version or commit, the time and who started it, and the running version should be visible to administrators. [ASVS 1.10.1, 14.1.4]
- **Warnings count in testing.** Turn on all runtime and compiler warnings in development and test, and make them fail the build where practical. In production, log them and never display them. [CWE-1127; ASVS 14.1.2]
- **Security controls have negative tests.** For each control, test that the forbidden case is refused: wrong user, missing token, wrong type, expired session. Then disable the control once and confirm that the test fails. [WSTG section 2.10; Authorization Testing Automation Cheat Sheet]
- **Tests use their own data.** Automated tests should not write to production databases or send real messages. They should create and remove their own records, and refuse to run when the target looks like production. [Top 10 A05:2021; good practice]
- **Permissions are tested with the real account.** A test run as an administrator does not show what the application's account can do. Run a check as the runtime account for what it needs, and for what it must not be able to do. [CWE-250; WSTG-CONF-09]

## 12. Errors and what they reveal

- **Users never see internal errors.** Stack traces, SQL messages, paths and server names must not appear in production responses. In PHP, `display_errors` and `display_startup_errors` must be off and `log_errors` on. A high `error_reporting` level is fine for logging and is a problem only when display is on. Send malformed input and wrong types, and read the raw responses, including JSON. [CWE-209; ASVS 7.4.1; WSTG-ERRH-01]
- **Debug switches are off in production.** An application constant or setting such as `DEBUG = true` that shows raw exception text must be false by default and off in the deployed configuration. [CWE-489; CWE-209; ASVS 14.3.2]
- **Error text is not echoed by handlers.** Search for exception messages and database errors passed to output, such as `echo $e->getMessage()`. Log the detail and show a general message. [CWE-209; Error Handling Cheat Sheet]
- **Errors carry a reference.** The general message should include a random identifier that is also in the log entry, so that support can find the detail without showing it. [ASVS 7.4.1]
- **One last handler catches everything.** The application must have a final handler for uncaught exceptions and fatal errors that logs, sends status 500 and shows the general page. It should not depend on parts that may be what failed, such as the database or the template engine. [CWE-248; ASVS 7.4.3]
- **Failure has a failure status.** A server-side failure during startup or in a request must return a 5xx status, not a 200 with an error page, so that monitors, caches and clients can see it. Break the configuration on a test site and read the status code. [CWE-392; RFC 9110 section 15.6]
- **Sign-in errors do not repeat untrusted text.** Messages from an identity provider or from a query parameter such as `error_description` must be mapped to the application's own texts, or at least encoded. Otherwise the sign-in page can show script or an attacker's wording. [CWE-79; WSTG-CLNT-03]

## 13. Noticing failures

**Calls and retries**

- **Outbound calls have time limits.** Every HTTP, database, mail and directory call must have a time limit, preferably one for connecting and one for the whole call; many libraries have none by default. Search for clients created without one. [CWE-1088]
- **Retries are limited in number and in time.** Retry only errors that can pass, with a growing and slightly random delay, a maximum count and a limit on the total time. Repeat an action that changes something only if it is safe to do twice. [CWE-770; good practice]
- **A read error is not an empty result.** Code must tell "the query failed" from "there are no rows", and must not act on or show the second when the first is true. Make the read fail on a test site and see what the page or job does. [CWE-252; CWE-390]

**Jobs and data**

- **Jobs report their real outcome.** A background job must end with a non-zero exit code or a recorded failure when any required step failed. Check that errors are not swallowed before the final "completed" line. [CWE-392]
- **Partial failures are counted.** A batch should record how many items succeeded, failed and were skipped, name the failed ones, and not report full success when some failed. [CWE-390]
- **Jobs do not overlap by accident.** If two runs at the same time would do harm, take a lock that is released when the process dies, or make the work safe to repeat. [CWE-362; CWE-820]
- **Destructive steps are verified.** Before deleting or overwriting in bulk, check that the input is complete and the count is plausible; afterwards, confirm the result. [CWE-252]
- **Old data is recognized.** Imported data should carry the time of its last successful import, and an import that is late or unchanged for too long should raise an alert. A page that depends on it should show the time. [CWE-392; good practice]
- **Change detection uses content.** Decide whether something changed from a hash, a version number or a change feed, not only from a timestamp or size, which can stay the same or move without a change. [Good practice]
- **Failed notifications are seen.** If the application sends mail or messages, a failure should be logged and counted. An alert that cannot be sent needs a second path. [CWE-392]
- **Browser polling shows failure.** A page that refreshes itself should tell the user when updates have stopped, and slow down after repeated errors instead of showing old data as current. [CWE-390; good practice]

**Monitoring and logs**

- **Jobs are monitored from outside.** Something other than the job must notice that it did not run, by a missed heartbeat or the age of the last success. A job that never starts sends no error. [Top 10 A09:2021; good practice]
- **Missing events raise alerts.** Alert also when an expected event is absent: no sign-ins on a working day, no backup file, no log entries. [Top 10 A09:2021; Logging Cheat Sheet]
- **The health check tests what matters.** A check for a monitor should prove that the application can do its work, such as reach its database and storage, and return a failure status if not. A static "OK" page shows only that the web server runs. [Top 10 A09:2021; good practice]
- **The public health answer is minimal.** Without authentication, return only a status. Versions, host names, dependency lists and error text belong behind authentication. [CWE-497]
- **Security events are logged.** Record sign-in success and failure, refused access, changes to rights and accounts, and administrative actions, with time, user, source, action and result. Perform each one and find its entry. [CWE-778; ASVS 7.1.3, 7.1.4, 7.2.1]
- **Log entries can be connected.** Create an identifier for each request and put it in every entry, and in calls to other services. If a client may supply one, restrict its length and characters. [Logging Cheat Sheet]
- **Logs hold no secrets.** Passwords, tokens and payment details must not be logged, and session identifiers only as an irreversible hash. Log other sensitive data only where there is a need and the law allows it. Look for whole requests, headers or connection strings written to logs. [CWE-532; ASVS 7.1.1, 7.1.2]
- **Log entries cannot be forged.** Line breaks and control characters in logged values must be encoded, or the log written in a structured format that encodes them. A log viewer must also encode for HTML. [CWE-117; ASVS 7.3.1]
- **Logs are protected.** Only those who need them may read logs, and the application should not be able to change past entries. Sending security logs to a separate system helps with this. [ASVS 1.7.2, 7.3.3]
- **Logs do not fill the disk.** Rotate by size or age, limit total size, and alert on free space. [CWE-770; Logging Cheat Sheet]
- **Audit records have a set lifetime.** Decide how long audit records are kept, from legal and business needs, protect them for that time, and then dispose of them, including copies in backups and exports. [Logging Cheat Sheet; ASVS 8.3.8]

## 13a. Performance and resource use

These rules concern availability and cost. They are good practice unless a slow path lets a client exhaust the server.

- **Versioned static files are cached for long.** Put a version or content hash in the address of each script and style sheet, and send a long `max-age`. Without the version, browsers may keep running an old script that lacks a security fix. [Good practice; RFC 9111]
- **File metadata is not read again and again.** Existence, size and time checks repeated for the same files in one request should be done once and kept, or worked out at deployment. [CWE-1050]
- **Generated images are cached safely.** Resizing or rendering for each request is expensive, so store the result, allow only fixed sizes, and limit the rate. An image that needs permission must be checked before the cache answers, and must not enter a shared cache. [CWE-770; CWE-524]
- **Pages do not run a query for each row.** Combine repeated queries on lists and dashboards into set-based ones. A combined query must keep the access rules of the queries it replaces, so test that both give the same result. [CWE-1050; section 6]
- **Lists have a maximum size.** The server should set an upper limit on page size, export size and date range, whatever the client asks for. [CWE-770; ASVS 11.1.4]

## 14. APIs, tokens and the life of a credential

**Credentials**

- **Credential files are out of reach.** Key files, service account files and token caches must not be reachable by any URL or committed to a repository, and must be readable only by the account that uses them and by administrators. [CWE-538; CWE-522]
- **Credentials are inventoried and rotated.** Keep a list of every integration credential with owner, purpose, scope, storage place and expiry. Rotation should be practiced, should follow risk and expiry, and should not need a code change. [Secrets Management Cheat Sheet; ASVS 1.6.3]
- **There is a plan for exposure.** The steps should be written down before they are needed: revoke, replace, remove, review use, inform. A secret that could be downloaded from a web server must be rotated even if the logs show no request for it. [CWE-522; Secrets Management Cheat Sheet]
- **Retired systems lose their credentials.** When an application, integration or server is shut down, revoke its keys, accounts, certificates and grants. Compare the inventory with what is still in use. [Secrets Management Cheat Sheet]
- **Tokens have the least scope.** Grant an integration only the operations and data it uses, and give the token an expiry. Compare granted scopes with the calls in the code. [CWE-272; CWE-250]
- **Certificate expiry is watched.** Monitor expiry of all certificates, including those for signing, client authentication and internal services, and alert in time to renew. Never answer an expired certificate by turning verification off. [CWE-324; CWE-298]

**Connections**

- **Every TLS client verifies the server.** This covers HTTP, database, mail, directory and message connections. In a SQL Server connection string, for example, use `Encrypt=yes;TrustServerCertificate=no`. [CWE-295; ASVS 9.2.1]
- **SSH host keys are verified.** Automated SSH and SFTP must check the server against a known key. `StrictHostKeyChecking=no` and policies that accept any key allow an impostor to take the session. Obtain the key through a trusted path, not by scanning at the moment of use. [CWE-322]
- **Server-side requests go only where intended.** If a user can influence an address that the server fetches, use an allowlist of hosts and schemes. If any public host must be allowed, resolve the name, refuse private, loopback and link-local addresses, connect to the address that was checked, and repeat the check for each redirect. Block access to cloud metadata services at network level too. [CWE-918; ASVS 5.2.6, 12.6.1; Server Side Request Forgery Prevention Cheat Sheet]

**APIs**

- **Tokens are fully validated.** Verify the signature with an algorithm fixed by the server, then issuer, audience, expiry and start time. A valid token meant for another service must be refused. An API must not accept an ID token in place of an access token. [CWE-347; CWE-1469; RFC 8725; JSON Web Token Cheat Sheet]
- **Each operation has its own check.** A valid token proves who calls, not what the caller may do. Check the right for every method and route, including those that no user interface calls, and check the record as in section 6. [CWE-862; ASVS 13.1.4]
- **No credentials in URLs.** Tokens, session identifiers and passwords must not be in a path or query string, because addresses are kept in logs, history and referrers. The exception is a link that has to carry its own token, such as a password reset link: make it single-use and short-lived. [CWE-598; ASVS 3.1.1, 13.1.3; RFC 9700]
- **APIs take data, not objects.** Request bodies must be read as a plain format such as JSON with a schema, never through native object serialization such as PHP `unserialize()`, Java serialization or Python `pickle`. [CWE-502; ASVS 1.5.2, 13.2.2]
- **Incoming webhooks prove their sender.** If the application receives webhooks, it must verify the sender's signature over the body exactly as it arrived, before parsing it and with a comparison in constant time, and refuse a message without a valid one. If the sender offers no signature, use the strongest proof it does offer, such as a secret header over TLS. An address that is hard to guess is not proof. Send a message without a signature, and a signed one with a changed byte. [CWE-347; ASVS 13.2.6; Webhook Security Cheat Sheet]
- **A webhook counts once.** A captured message keeps its valid signature. If the sender signs a time, refuse messages that are more than a few minutes off. Store the identifier of each event under a unique constraint, so that a repeated one changes nothing. This stops an attacker only if the signature covers the identifier. If it does not, take the identifier from the signed body, or make the action itself safe to repeat. Send the same valid message twice, again after the time limit, and once more with a changed identifier. [CWE-294; Webhook Security Cheat Sheet]
- **GraphQL queries have a limit.** If the application offers GraphQL, it must refuse a query that is nested too deeply or asks for too many objects before running it, with aliases and batched queries counted, or accept only known queries. Where fields differ much in cost, limit the total cost as well. On a test system, send a query nested far deeper than the user interface needs. [CWE-770; ASVS 13.4.1; GraphQL Cheat Sheet]
- **Audit failure is a decision.** Decide for each action what happens when its audit record cannot be written. If accountability is required, write the record in the same transaction, so that the action fails with it. Otherwise continue, and raise an alert through another path. Silence in both places is a finding. [CWE-636; NIST SP 800-53 AU-5; Logging Cheat Sheet]

## 15. Using cryptography

- **Passwords use a slow, salted hash.** Store passwords only with Argon2id, scrypt, bcrypt or PBKDF2 through a maintained library. The cheat sheet's minimum is 19 MiB of memory, 2 iterations and 1 degree of parallelism for Argon2id, 600,000 iterations for PBKDF2 with HMAC-SHA-256, and a work factor of 10 for bcrypt. Bcrypt uses at most 72 bytes, so refuse longer passwords or choose another algorithm. MD5, SHA-1 and plain SHA-2 are too fast for this. [CWE-916; ASVS 2.4.1; Password Storage Cheat Sheet]
- **Weak hashes are not used for security.** MD5 and SHA-1 must not protect tokens, signatures or integrity against an attacker. Use as a cache key or as a checksum against accidents is not a finding, and neither is HMAC-SHA-1 inside a standard protocol such as TOTP. Random, high-entropy tokens may be stored as a plain SHA-256 hash. [CWE-328; ASVS 6.2.5; RFC 6238]
- **Random values come from a secure generator.** Tokens, keys, reset codes and random nonces must use the platform's cryptographic source: `random_bytes()` or `random_int()` in PHP, `secrets` in Python, `crypto.randomBytes()` in Node.js, `RandomNumberGenerator` in .NET, `SecureRandom` in Java. `rand()`, `mt_rand()`, `uniqid()`, `Math.random()` and `java.util.Random` can be predicted; using them where nothing depends on the value being hard to guess is not a finding. [CWE-338; ASVS 6.3.1]
- **Identity data outside the session has integrity protection.** A cookie or token that carries identity or rights must be signed or encrypted with authentication, and verified before use. It must carry an expiry that the server checks, unless it only points to a session that the server can end. A header set by a proxy may be trusted only if the proxy removes the client's copy and clients cannot reach the application around the proxy. [CWE-565; ASVS 3.5.3, 14.5.4]
- **Private keys are protected.** Keep them in a key store, vault or hardware module, or in a file that only the service account can read. They must not be in repositories, images, tickets or mail. Mark keys as non-exportable where possible. [CWE-522; ASVS 1.6.2, 6.4.1]
- **Encryption is authenticated and standard.** Use a maintained library with an authenticated mode such as AES-GCM or ChaCha20-Poly1305. ECB mode, DES, 3DES, RC4 and self-made schemes are findings. CBC on its own lets an attacker alter data and may permit a padding oracle attack. It is sound only when a message authentication code with its own key covers both the initialization vector and the ciphertext, and is checked in constant time before decryption. [CWE-327; ASVS 6.2.2, 6.2.5, 6.2.7]
- **Keys are not in code, and nonces do not repeat.** Generate keys at random and store them as section 1 describes. Never use a GCM nonce twice with one key; a CBC initialization vector must be unpredictable. Store a key identifier with the data so that keys can be changed. [CWE-321; CWE-329; ASVS 6.2.6]
- **Secrets are compared in constant time.** Use `hash_equals()`, `hmac.compare_digest()`, `crypto.timingSafeEqual()` or the platform's equivalent. [CWE-208; ASVS 6.2.8]
- **Encryption without identity is not enough.** A TLS connection that skips certificate checks is encrypted but may be to the wrong party; see section 14. [CWE-295]

## 16. Code in each language

The rules of the other sections apply in every language. This section names the forms to look for in each.

**All languages**

- **Work runs with the least rights.** Scripts, services and scheduled tasks should run under a dedicated account without administrator rights. Compare the rights of the account with what the code does. [CWE-250; ASVS 1.2.1]
- **Temporary resources are cleaned up on failure.** Files, locks, connections and temporary accounts should be released in `finally`, `using`, `with` or a shell `trap`, not only at the end of the successful path. [CWE-460; CWE-459]
- **Privileged processes use private temporary directories.** A process with high rights must not read, run or write predictable names in a directory where other users can write. Use the platform's function for unique private files, such as `mkstemp` or `mktemp -d`. [CWE-379; CWE-59]
- **Secrets are not in process arguments.** Other users on the host may be able to read command lines, and tools log them. Pass secrets through standard input or a protected file. [CWE-214]
- **Unattended scripts never wait for a person.** A prompt in a scheduled job blocks it without an error. Use non-interactive switches, supply every value, and set a time limit for the job. [Good practice]
- **Batch files are a shell.** On Windows, a `.bat` or `.cmd` file is run by `cmd.exe` even when the program is started with an argument list, and some platforms do not escape the arguments for it. Do not pass untrusted values to a batch file: start the real program, or accept only values from a fixed list. [CWE-78; Python documentation: subprocess, security considerations]

**PHP**

- **PHP commands run without a shell.** Request data must not reach `exec`, `system`, `shell_exec`, `passthru`, `popen` or backticks unless each value went through `escapeshellarg()` or was converted to a number type. `escapeshellcmd()` is not enough, because it lets a value add arguments. Since PHP 7.4, `proc_open()` accepts an array and starts the program directly. Even then, a value that begins with `-` can be read as an option. [CWE-78; CWE-88; ASVS 5.3.8]
- **Files to include are never requested by name.** Map the request value to a fixed list of files; see section 7. [CWE-98]

**Python**

- **Python commands are argument lists.** Untrusted text must not become part of a command string for `os.system()`, `os.popen()` or `subprocess` with `shell=True`. Pass a list without a shell. `shlex.quote()` makes a single argument safe in POSIX shells only. For batch files on Windows, see the rule above. [CWE-78; ASVS 5.3.8]

  ```python
  subprocess.run(["/usr/bin/file", "--brief", "--", path], check=True, timeout=30)
  ```

- **No evaluation of input.** Replace `eval()` and `exec()` with a parser or a fixed map. `ast.literal_eval()` reads literals only, but large input can still exhaust it. [CWE-95]
- **Unsafe loaders do not read untrusted data.** `pickle`, `marshal`, `shelve` and `yaml.load()` with an unsafe loader can run code. Use JSON or `yaml.safe_load()`. [CWE-502]
- **Queries use driver parameters.** Pass values as in `execute(sql, params)`. An f-string, `%`, `.format()` or `+` that puts a value into `sql` is injection, even if the result is then passed to `execute()`. [CWE-89]
- **Each application has its own environment.** Use a virtual environment with pinned versions, preferably with hashes, and scan it, for example with `pip-audit`. [CWE-1395]

**PowerShell**

- **No text is run as code.** `Invoke-Expression`, `[scriptblock]::Create()` and a `-Command` string must not contain untrusted values. Call commands with parameters or splatting, and programs with `&` and an argument array. [CWE-95; CWE-78]
- **Errors stop the script.** Many cmdlet errors are non-terminating: the script continues and `catch` does not run. Set `$ErrorActionPreference = 'Stop'` or use `-ErrorAction Stop`, and check `$LASTEXITCODE` after native programs. [CWE-390; Microsoft: about_Preference_Variables]

  ```powershell
  $ErrorActionPreference = 'Stop'
  & 'C:\Tools\example.exe' '--input' $path
  if ($LASTEXITCODE -ne 0) { throw "example.exe failed with exit code $LASTEXITCODE" }
  ```

- **Credentials are not stored as text.** Use a managed identity, a vault or `Get-Credential` for interactive use. A `SecureString` built from a literal is still a hard-coded password. `Export-Clixml` encrypts a credential only on Windows, for one user on one computer; on other systems the file is not encrypted. [CWE-256; CWE-798; Microsoft: Export-Clixml]
- **Scripts are signed where that is the policy.** If script signing is used, verify the signature and restrict who holds the signing key. Execution policy prevents accidents and is not a security boundary; use application control where one is needed. [CWE-347; Microsoft: about_Execution_Policies]

**Custom URL schemes**

- **A custom URL is untrusted input.** If a desktop or mobile program registers a URL scheme, any web page can open it. The program must treat the URL as untrusted: accept only known actions and never build a command from it. It should ask the user before an action with consequences. [CWE-939; CWE-88]

**JavaScript and Node.js**

- **JavaScript does not evaluate input.** `eval()`, `new Function()` and string timers must not receive untrusted input; use `JSON.parse()` for data. The `vm` module is not a security sandbox. [CWE-95; ASVS 5.2.4, 5.5.4]
- **Programs start without a shell.** Use `execFile()` or `spawn()` with an argument array. `exec()`, `execSync()` and `shell: true` pass text to a shell, so they must not receive untrusted values. [CWE-78]
- **SQL and NoSQL values stay values.** Bind SQL parameters. For document databases, check that a value is a string or number before using it, since a JSON body can supply an operator such as `{"$ne": null}`. [CWE-89; CWE-943; WSTG-INPV-05]
- **Merges cannot change prototypes.** Code that copies untrusted keys into objects must refuse `__proto__`, `constructor` and `prototype`, or use a `Map` or `Object.create(null)`. [CWE-1321; Prototype Pollution Prevention Cheat Sheet]
- **JSON Web Tokens are verified, not only decoded.** Use the verifying function with an explicit algorithm list, which must not contain `none`. In the `jsonwebtoken` package, `jwt.decode()` checks nothing. [CWE-347; RFC 8725]
- **Browser bundles contain no secrets.** Everything sent to the browser is public, including build-time variables and source maps. Search the built files, not only the source. [CWE-540; ASVS 1.6.4]
- **Packages are installed with care.** Use `npm ci` with a committed lockfile, audit regularly, and block install scripts that are not needed. [CWE-1395; NPM Security Cheat Sheet]

**C# and .NET**

- **Dangerous serializers are gone.** Untrusted data must never reach `LosFormatter`, `NetDataContractSerializer`, `BinaryFormatter`, `ObjectStateFormatter` or `SoapFormatter`, because the input decides which types they create and no setting makes them safe. Read JSON with `System.Text.Json` instead, or use `DataContractSerializer` with the known types listed in code. [CWE-502; Microsoft: BinaryFormatter security guide]
- **Raw SQL has placeholders.** The text given to `FromSqlRaw`, `ExecuteSqlRaw` and `SqlCommand` must contain no request value: only constants, generated placeholders and names from a fixed list (section 2), or values that already have a number type, with all other values passed as parameters. `FromSql` and `FromSqlInterpolated` turn an interpolated string into parameters; the same string built beforehand and passed to a raw method is injection. [CWE-89]
- **Razor encoding stays on.** `@value` is encoded. `Html.Raw()` and `MarkupString` are not, and must not receive untrusted data that was not sanitized. [CWE-79]
- **Processes get an argument list.** Use `ProcessStartInfo.ArgumentList` instead of a joined string, and do not start `cmd.exe` or another shell with untrusted data. The property exists since .NET Core 2.1 and is missing in .NET Framework, where values from a fixed list are the safest choice. For batch files on Windows, see the rule above. [CWE-78; Microsoft: ProcessStartInfo.ArgumentList]
- **Antiforgery covers all unsafe methods.** In MVC, register `AutoValidateAntiforgeryTokenAttribute` as a global filter; it skips GET, HEAD, OPTIONS and TRACE. Review each `[IgnoreAntiforgeryToken]` and `DisableAntiforgery()`. Since .NET 11, applications built with `WebApplication.CreateBuilder` also have CSRF middleware that is on by default and judges `Sec-Fetch-Site` and `Origin`, but it judges only endpoints marked for antiforgery validation, and its result is enforced only where form data is read, so check cookie-authenticated endpoints that read JSON separately. [CWE-352; Microsoft: ASP.NET Core antiforgery]
- **Paths are checked after they are resolved.** `Path.Combine()` discards the base when the second part is an absolute path. `Path.GetFullPath()` removes `..` but does not follow symbolic links, so users must not be able to create links below the base directory. [CWE-22; CWE-59]

  ```csharp
  string root = Path.GetFullPath(baseDirectory);
  if (!Path.EndsInDirectorySeparator(root)) root += Path.DirectorySeparatorChar;
  string full = Path.GetFullPath(Path.Combine(root, name));
  if (!full.StartsWith(root, StringComparison.Ordinal)) throw new UnauthorizedAccessException();
  ```

- **XML readers refuse DTDs.** Keep `DtdProcessing.Prohibit` and do not set an `XmlUrlResolver` for untrusted XML. .NET Framework before 4.5.2 had unsafe defaults. See section 19. [CWE-611]
- **Settings files hold no secrets.** Use user secrets in development only, and a vault or the environment in production. `appsettings.json` is normally committed. [CWE-798]
- **The developer exception page is for development.** Confirm that production uses `UseExceptionHandler()` and that the environment name on the server is not `Development`. [CWE-209; ASVS 14.3.2]

**Java**

- **Native deserialization is avoided.** `ObjectInputStream.readObject()` on untrusted bytes can run code. Use a data format; if it cannot be removed, set a strict `ObjectInputFilter` allowlist. [CWE-502; ASVS 5.5.3; Deserialization Cheat Sheet]
- **SQL, HQL and JPQL are bound.** Use `PreparedStatement` or `setParameter()`. A request value concatenated into the text for `createQuery()`, `createNativeQuery()` or `executeQuery()` is injection. [CWE-89; CWE-564]
- **Templates escape.** In Thymeleaf use `th:text`, not `th:utext`, for untrusted data. In JSP, a plain `${value}` is not escaped; use `<c:out>` or `fn:escapeXml()`. [CWE-79]
- **Expressions are constant.** Request data must not be parsed as SpEL, OGNL or another expression language, for example through `parseExpression()`, nor become part of a template's source. [CWE-917; CWE-1336; ASVS 5.2.5]
- **Java commands are argument lists.** Use `ProcessBuilder` with separate arguments, never a string joined from untrusted values for `Runtime.exec()`. [CWE-78]
- **XML parsers are hardened.** Many Java parsers resolve external entities unless told not to. Section 19 has the setting for `DocumentBuilderFactory`; for StAX, set `XMLInputFactory.SUPPORT_DTD` and `XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES` to `false`. [CWE-611; XML External Entity Prevention Cheat Sheet]
- **Spring denies by default.** End the request rules with `anyRequest()` set to deny or to require authentication, enable method security where annotations are used, and leave CSRF protection on for applications with browser sessions. [CWE-862; CWE-352]
- **Dependencies are scanned.** Run a scanner in the Maven or Gradle build, including transitive packages. [CWE-1395]

**Shell**

- **Expansions are quoted.** Write `"$name"`, use `--` before file arguments where the program supports it, and never pass input to `eval` or `sh -c`. [CWE-78; CWE-88]
- **Scripts stop on errors.** Begin Bash scripts with `set -euo pipefail`. This has gaps, for example inside conditions, so check important results explicitly. [CWE-390]

  ```bash
  #!/usr/bin/env bash
  set -euo pipefail
  workdir=$(mktemp -d)
  trap 'rm -rf -- "$workdir"' EXIT
  tar -czf "$workdir/reports.tar.gz" -- "$1"
  ```

**Office macros**

- **Macros are signed and trusted.** If the application delivers documents with macros, sign them, and do not let a macro download code to run. Unsigned macros and macros from the internet should be blocked by policy. [CWE-494; CWE-347]
- **Macros hold no secrets.** A VBA project password does not protect the contents of the project. [CWE-798]
- **Macros treat cell values as input.** They must not be joined into SQL or into a command for `Shell`. [CWE-78; CWE-89]

## 17. Servers, infrastructure and stored data

- **Runtime security settings are explicit.** Set the options that matter (error display, session cookies, TLS versions, enabled modules, request limits) in managed configuration, since defaults differ between versions and packages. Read the effective values on the server. [Top 10 A05:2021; ASVS 14.1.3; PHP Configuration Cheat Sheet]
- **Source, backups and listings are not served.** Request copies of source and configuration files with extensions such as `.bak`, `.old` and `~`, archive names and directory addresses. The server must refuse them and must not list directories. [CWE-552; CWE-548; ASVS 4.3.2, 12.5.1]
- **No page shows the environment.** Status pages, server information modules and management endpoints that print variables or configuration must be removed or protected. [CWE-215; CWE-497]
- **Every listener uses HTTPS.** Check all ports and host names, including administration, internal APIs and the server's direct address behind a proxy. [CWE-319; ASVS 9.2.2]
- **Endpoints with personal data require sign-in.** Request every API, export, feed and image address without a session. They must refuse, unless the data is meant to be public or a single-use link was issued for it (section 14). A long address alone is not authentication. [CWE-306; ASVS 4.1.1]
- **Versions are not advertised.** Remove detailed product versions from headers, error pages and markup. This only slows an attacker; updating is the real control. [CWE-497; ASVS 14.3.3]
- **Administrative endpoints are limited by network and sign-in.** Management consoles, metrics and remote access should be reachable only from chosen networks and must still require authentication. [ASVS 1.14.1, 4.3.1; WSTG-CONF-05]
- **The database is not open to untrusted networks.** It should listen only where the application needs it, behind a firewall rule for named sources. Test from outside the server's network. [CWE-1327; ASVS 1.14.1; Database Security Cheat Sheet]
- **The application cannot change its own code.** The web process should have read-only access to code and configuration, and write access only to named data directories where nothing is executed. [CWE-732; WSTG-CONF-09]
- **Code that runs with high rights is protected.** Scripts, programs and libraries that a privileged task or service runs must be writable only by administrators, and so must each directory above them and each directory in their search path. [CWE-732; CWE-427]
- **Privileged work is separate from the web process.** If the application needs administrative actions, give them to a separate worker that accepts a small set of defined requests and checks each one. Do not raise the rights of the web account. [CWE-250; ASVS 1.14.5]
- **Document rendering is confined.** If the server turns HTML, URLs or office files into PDF or images, the renderer must not fetch internal addresses or local files. Disable scripts if they are not needed, restrict its network access, and set time and memory limits. [CWE-918; Server Side Document and Media Rendering Cheat Sheet]
- **Registration resists automation.** If the public can create accounts, limit the rate, verify the address before the account is usable, and watch for bulk creation. A CAPTCHA is one possible layer, not a complete control. [CWE-799; ASVS 11.1.4; WSTG-IDNT-02]
- **Abandoned DNS names are removed.** A name that still points to a cloud service, storage bucket or host that was given up can be claimed by a stranger, who then runs a site under your domain and may receive its cookies. Delete the record before giving up the service. Compare all DNS records with the services in use, and look for names that answer with a provider's "no such site" page. [ASVS 10.3.3; WSTG-CONF-10; Subdomain Takeover Prevention Cheat Sheet]
- **Default accounts are removed.** Change or disable every default account, password and key in applications, databases, devices and images before use. [CWE-1392; ASVS 2.5.4, 2.10.2; WSTG-ATHN-02]
- **Backups are separate and protected.** Keep backups off the web server and out of served directories, encrypt them, restrict who can read or delete them, and keep a copy that the backed-up system cannot change. Test restoring. [CWE-530; CWE-312; ASVS 8.1.5, 8.1.6]

## 18. Code and markup in the browser

- **Sources in the browser are untrusted.** Values from `location`, `document.referrer`, `postMessage`, storage and API responses must not reach a sink such as `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write` without encoding or sanitizing for that context, and must never reach `eval` or a script address. Follow each source to its sink. [CWE-79; WSTG-CLNT-01; DOM based XSS Prevention Cheat Sheet]
- **Messages are checked for origin.** If the page listens for `message` events, compare `event.origin` with an exact allowlist, and name the target origin when sending. [CWE-346; WSTG-CLNT-11]
- **Framework bypasses are justified.** Review every `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust...`, `{@html}` and similar. Each needs sanitized or constant content. Frameworks also may not check `javascript:` addresses in links. [CWE-79; ASVS 5.3.3]
- **Encoding fits the context.** HTML text, a quoted attribute, a JavaScript value, a URL parameter and CSS each need their own encoding. Always quote attributes. Put server data for scripts in a `data-` attribute or a JSON block with `<` escaped, not inside script code. [CWE-79; CWE-83; ASVS 5.3.1; Cross Site Scripting Prevention Cheat Sheet]
- **New windows cannot control the opener.** Links to other sites with `target="_blank"` should have `rel="noopener"`. Current browsers imply it for links, but `window.open()` needs the `noopener` feature. [CWE-1022]
- **Embedded content is sandboxed.** If the page frames content it does not control, use `sandbox` with only the permissions needed. `allow-scripts` together with `allow-same-origin` lets a same-origin document remove its own sandbox. [HTML5 Security Cheat Sheet; HTML Standard: iframe sandbox]
- **Browser storage holds no secrets.** Session tokens and personal data should not be in `localStorage`, where any script on the origin can read them. Clear what is stored at sign-out. [CWE-922; ASVS 8.2.2, 8.2.3; WSTG-CLNT-12]
- **Sensitive fields and pages are not kept.** Pages with sensitive data must send `Cache-Control: no-store`. Use fitting `autocomplete` values, such as `one-time-code` or `off`, on sensitive fields, but do not block password managers. [CWE-525; ASVS 8.2.1, 2.1.11]
- **CSS takes no untrusted text.** User input in a style can load external addresses, hide or cover content, and leak data through selectors. Accept only values from a list or a strict pattern, such as a hexadecimal color. [ASVS 5.2.8; WSTG-CLNT-05]
- **Pages cannot be framed by strangers.** Set `frame-ancestors` to `'none'` or to named sites. Try to frame a page with a sensitive button. If the application shows user content, that content should not be able to cover the application's own controls. [CWE-1021; ASVS 14.4.7; Clickjacking Defense Cheat Sheet]
- **Styles and fonts are hosted locally or checked.** A third-party style sheet can change the whole page, and its host sees each visitor. `integrity` works for a style sheet link, not for font files the sheet loads, so prefer to host fonts with the application. [CWE-353; CWE-829; ASVS 14.2.3]

## 19. Reading and writing data formats

- **XML parsers do not resolve external entities.** Refuse document type declarations in untrusted XML, or at least disable external entities and DTDs. This also covers formats built on XML, such as SVG, SOAP, SAML and office files. In PHP, do not pass `LIBXML_NOENT` or `LIBXML_DTDLOAD`; in Python, use `defusedxml`; in .NET, avoid `DtdProcessing.Parse` and `new XmlUrlResolver()`. [CWE-611; ASVS 5.5.2; XML External Entity Prevention Cheat Sheet]

  ```java
  DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
  factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  factory.setXIncludeAware(false);
  ```

- **Entity expansion is limited.** Nested entities can grow a small file to gigabytes. Refusing DTDs prevents this; where they are needed, keep the parser's limits on. [CWE-776]
- **YAML is loaded safely.** Use the loader that creates only plain data: `yaml.safe_load()` in Python, `SafeConstructor` in SnakeYAML. [CWE-502]
- **JSON is checked against a schema.** Validate types, required fields, lengths and unknown fields before use. [ASVS 13.2.2, 5.1.4; CWE-1287]
- **The data does not choose the class.** Polymorphic settings let input name the type to create. In Json.NET, `TypeNameHandling` must be `None` for untrusted data. In Jackson, do not activate default typing or use class names as type identifiers; use a fixed set of named subtypes. [CWE-502; Deserialization Cheat Sheet]
- **Native object formats are not used for exchange.** Java `ObjectInputStream`, PHP `unserialize()` and Python `pickle` must not read untrusted data. Sections 3 and 16 describe what to do when an old format cannot be removed at once. [CWE-502; ASVS 1.5.2]
- **Archives are unpacked within limits.** If archives are accepted, resolve each entry's path and refuse any outside the target, refuse links and special files, and limit entry count and total unpacked size while reading, because the sizes in the header can be false. In Python, `tarfile` extraction should state `filter="data"`, which does not limit size. [CWE-22; CWE-409; ASVS 12.1.2]
- **Spreadsheet exports neutralize formulas.** If exported CSV or spreadsheet cells contain user text, a value that starts with `=`, `+`, `-`, `@`, tab, carriage return or line feed may run as a formula. For CSV meant for people, prefix such a text value, for example with an apostrophe, and quote fields correctly. This changes the data, and no prefix is safe in every program. In a real spreadsheet file, write the cell as text. [CWE-1236; OWASP: CSV Injection]
- **Download file names are encoded.** Do not place an untrusted name directly in `Content-Disposition`. Remove control characters, quotes and path separators, send a simple ASCII `filename`, and add `filename*=UTF-8''...` with percent-encoding for others. [CWE-113; RFC 6266; RFC 8187]
- **Sensitive downloads are not cached.** Exports and documents with personal or confidential data must send `Cache-Control: no-store`, also when a CDN or proxy is in front. [CWE-525; CWE-524; ASVS 8.1.1, 8.2.1]

## 20. Build and delivery pipelines (CI/CD)

- **Secrets are not in pipeline files or logs.** Use the platform's secret store or short-lived identity federation. Masking fails when a value is transformed, so do not print secrets at all, and do not trace commands that use them. [CWE-798; CWE-532; CI CD Security Cheat Sheet]
- **Third-party actions are pinned.** Refer to an external action by its full commit hash, since a tag or branch can be moved. Keep the pins current with an update tool. [CWE-1357; CWE-829; GitHub: secure use reference]
- **Untrusted text never becomes script.** Titles, branch names and comments must not be placed in a shell step through an expression. Pass them as environment variables and quote them. [CWE-94; GitHub: secure use reference]

  ```yaml
  - env:
      TITLE: ${{ github.event.pull_request.title }}
    run: printf '%s\n' "$TITLE"
  ```

- **Untrusted code runs without privileges.** `pull_request_target` and `workflow_run` have access to secrets and a token that may write, so they must not check out, build or run code from a fork. Do that work in an unprivileged `pull_request` job. Do not use persistent self-hosted runners for public repositories. [CWE-94; CWE-829; GitHub: secure use reference]
- **Pipeline tokens have the least rights.** Declare `permissions:` with read-only access as the default, and add write access only in the job that needs it. [CWE-272; GitHub Actions Security Cheat Sheet]
- **Build inputs and outputs are verified.** Check hashes or signatures of downloaded tools, build from the lockfile, and sign or hash the result so that deployment can verify it. Piping a download straight into a shell, with nothing checked, is a finding. [CWE-494; ASVS 10.3.2; Software Supply Chain Security Cheat Sheet]
- **Base images are pinned.** Refer to an image by `@sha256:` digest, not `latest`, and rebuild regularly to receive updates. [CWE-1357; Docker Security Cheat Sheet]
- **Containers are minimal and not root.** Set a `USER` without administrator rights, use a small base image, copy only what is needed, and do not mount the container engine's socket. Secrets must not be in `ENV` or `ARG`; see section 1. [CWE-250; CWE-798; Docker Security Cheat Sheet]
- **Few people can publish updates.** Write access to every place from which software is installed or updated, such as package registries and release branches, must be limited, and should be logged and reviewed. If the application updates itself, the client must verify a signature before it installs an update. [CWE-494; CWE-732; ASVS 10.3.1]
- **Releases appear complete or not at all.** Upload to a temporary place, verify, then switch, and publish the version pointer last. A client should check a manifest of hashes and keep its old version if anything is missing. [Top 10 A08:2021; good practice]
- **Packages contain only what is intended.** Build from a clean checkout with an allowlist of files. List the finished package and look for credentials, tests, dumps and local settings. [CWE-538; CWE-552]

## 21. Sensitive files created during work

This section covers files that appear while people work: exports, database dumps, reports, logs, backups, screenshots and temporary copies. They often hold the same data as the application without any of its controls.

- **Ignore rules are broad.** The repository should ignore whole classes of data files (`*.sql`, `*.bak`, `*.csv`, `*.log`, `.env*`, export folders), with explicit exceptions for files that belong in it. An ignore rule has no effect on a file that is already tracked, so also search the tracked files. [CWE-538; CWE-540]
- **Staged files are reviewed before a commit.** Look at the names and the changes with `git status` and `git diff --cached`, add files by name instead of all at once, and run a secret scanner as a pre-commit check. [CWE-538; Secrets Management Cheat Sheet]
- **Working data is kept away from repositories.** Dumps, exports and scan reports should be written to a private directory outside every working copy, document root, and shared or synchronized folder. [CWE-538; CWE-552]
- **As little real data as possible is copied.** Prefer invented or masked data for tests and support. If a real extract is needed, take only the necessary rows and columns, and note who has it and when it must be deleted. [ASVS 8.3.4; CWE-212]
- **Working files have narrow permissions.** Create them readable only by the person or process that needs them, before the data is written, and encrypt them if they are moved or stored for longer. [CWE-732; CWE-312; ASVS 8.1.2]
- **Temporary server files are removed.** Scripts, dumps and uploads placed on a server for maintenance must be deleted at the end of the work, including after a failure. Search document roots and temporary directories for old files. [CWE-459; CWE-530]
- **Reports are sensitive as well.** Security reports, traces and logs can contain addresses, tokens and personal data. Remove these before sharing, and give access only to those who act on them. [CWE-212; CWE-532]
- **Rewriting history does not undo exposure.** Rewriting a repository removes a file from the main copy only; clones, forks, caches, open merge requests and backups may keep it, and it breaks existing references. Rotate the secret or treat the data as disclosed first, then decide whether to rewrite. [Secrets Management Cheat Sheet]
- **Old copies expire.** Exports, backups and logs need a deletion date and something that enforces it. Deleting a record from the application does not delete it from them. [ASVS 8.3.8; CWE-459]

## 22. Data about people

This section applies if the application holds data about people: customers, members, employees or patients. Privacy law differs by country and kind of data. These rules support compliance and do not replace legal advice.

**Collecting and showing**

- **Only necessary data is collected.** Each field should have a stated purpose, and people must be told in clear language what is collected and why. Consent is needed where it is the legal basis; ASVS asks for opt-in consent. Look for fields that nothing uses. [ASVS 8.3.3; User Privacy Protection Cheat Sheet]
- **Personal data is shown only to those who need it.** Limit fields by role, not only records. Check what the API returns against what the page shows, since extra fields in a response are disclosed. [CWE-359; CWE-201; ASVS 8.3.4]
- **Sensitive data is protected in storage and its reading is recorded.** Regulated data must be encrypted at rest. Access to it should be logged without logging the data itself. [ASVS 6.1.1, 8.3.5; CWE-312]
- **Third parties receive only what is agreed.** List every service that receives personal data, including analytics, error tracking, mail, fonts and AI services. For each, send the minimum, know where it is processed and how it is deleted, and have an agreement. Compare the list with the outbound requests of the server and the browser. [ASVS 8.3.3, 10.2.1; CWE-359]

**Changing records**

- **Audit entries name the real person.** Record the authenticated user from the session, not a name sent by the form, together with time, action and target. If a job or administrator acts for someone, record both. Store a stable identifier, because names change. [Logging Cheat Sheet; CWE-778]
- **Missing and empty are different.** "Unknown", "none" and zero should be stored and shown as different values. An update that leaves out a field should not clear it, unless the interface is defined to replace the whole record, and an import should state what an empty column means. [CWE-230]
- **History keeps the values of its time.** A finished record should keep the name, rate, role or address that applied when it was made, not follow later changes to the source. Store the value or a dated version. A correction should add an entry, not silently replace the old one. [Good practice]
- **Status changes are conditional.** When two people act on one record, the second must not overwrite the first unseen. Put the expected status or version in the update and check the number of rows changed. [CWE-362; CWE-367; ASVS 11.1.6]

  ```sql
  UPDATE document
     SET status = 'published', row_version = row_version + 1
   WHERE id = :id AND status = 'draft' AND row_version = :seen_version;
  -- 0 rows changed: reload the record and tell the user; do not continue as if it had been published
  ```

- **Undo is checked like any other change.** If the application offers undo, the server should apply it only while the record is still in the state that the undo refers to, and must check the user's right again. [CWE-362; CWE-367; CWE-862]

**Dates**

- **Dates are validated on the server.** Parse one stated format strictly and refuse impossible dates. Some parsers turn 30 February into 2 March: in PHP, format the parsed value again and compare it with the input. Check that ranges are in order and within sensible limits. [ASVS 5.1.3, 5.1.4; CWE-1284]
- **Date comparison and recurrence are defined.** Compare dates as date values, not as text in a local format, and state which time zone decides the current day. For recurring dates, define what happens when a month is too short, in leap years and at daylight saving changes, and test those cases. [Good practice]

**Retaining and deleting**

- **Retention is defined and carried out.** Each kind of record should have a retention period with a reason, and old data must be deleted or made anonymous on a schedule. Look for the job and its last result, not only the policy. [ASVS 8.3.8]
- **People can have their data corrected, exported and deleted.** There must be a way to export or remove a person's data on request, and there should be one to correct it. Verify who is asking. Cover copies in search indexes, files, caches and third parties, and state when backups expire. Where the law requires a record to be kept, restrict it and record the reason. [ASVS 8.3.2; CWE-212]
- **Deletion does what it says.** If deletion only sets a flag, the record must disappear from every list, search, export and API, and the interface should not claim that the data is gone. Removing names alone may not make data anonymous. [CWE-212; CWE-359]
