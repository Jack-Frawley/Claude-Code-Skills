# Access control

Find every place where a caller can reach a record or an action that is not theirs. Work from a table of routes, not
from the files that look interesting. A missing check is visible only when every route is listed.

## Step 1: write the table before judging anything

The access-control reviewer writes one table for the whole application and saves it as
`<reviews>/routes/<batch>-<reviewer>-r<round>.md`, with `app` for the batch. A batch reviewer writes no table, and
starts at step 3 for the routes its files handle. If the table is ever split by batch, a route declared in one batch and
handled in another belongs to the reviewer who has the handler.

Give a row to every route that does any of these: takes an identifier, returns a list, changes anything, or is meant for
some roles only. Read and write are separate rows, even at the same address.

| Route | Method | Read or write | Identifier | Identity comes from | Ownership checked at | Verdict |
|---|---|---|---|---|---|---|
| `/orders/{id}` | GET | read | `id`, path | session, `auth.js:12` | `orders.js:31` | ok |
| `/orders/{id}` | POST | write | `id`, path | session, `auth.js:12` | none; searched `orders.js`, `auth.js` | finding `access-1` |
| `/orders` | GET | read | list | session, `auth.js:12` | `orders.js:18`, filters by customer | ok |
| `/cache/clear` | POST | write | none | session, `auth.js:12` | `admin.js:9`, requires the admin role | ok |
| `/export?team=` | GET | read | `team`, query | session, `auth.js:12` | `export.js:14` calls `canExport`, which is not in the source | gap, finding `access-7` |

- **Identifier:** its name and where it arrives: path, query, form field, hidden field, JSON body, header, cookie or
  file name. Write `list` for a list without one, and `none` when the route takes nothing.
- **Identity comes from:** the line that decides who the caller is.
- **Ownership checked at:** the `file:line` that ties this record to this caller, or that lets only an allowed role in.
  Never leave it blank. With no `file:line`, say what you searched, and the verdict is a finding or a gap.
- **Verdict:** one of these:
  - `ok`: you read the check, and it covers this route.
  - `finding`, with its id: a weakness is visible. If one step of it is not shown, the finding is `uncertain`.
  - `gap`, with the reason: nothing you saw suggests a weakness, but you could not read the check.
- **Every gap on a route that returns private data, changes anything, exports or is administrative is also reported as an
  `uncertain` finding**, so that a second reviewer sees it. Quote the line that calls the check, and rate it by `severity.md` rule 1. Give its id in the row.
- A route that is public on purpose is `ok` only with the line that says so, such as an anonymous-access marker or a query
  for published records only.

## Step 2: find the routes that a router file does not show

Look for each of these, and note in your reply any that the application does not have:

- Router files, route attributes and annotations, and routes built from class or file names.
- Files that the web server serves directly, where the file is the route.
- Form handlers, including one handler that switches on an `action` or `mode` field. Each action is its own row.
- AJAX, JSON and API endpoints, older API versions, GraphQL fields and mutations, and WebSocket messages.
- Downloads, exports, reports, print views, thumbnails and previews.
- Uploads that name the record they attach to.
- Webhooks and callbacks from other services.
- Scheduled jobs and command-line scripts that also answer over the web.
- Test, setup, debug and old copies of pages that are still served.

Then search from the other side. For every query or call that loads, changes or deletes a record by an identifier, find
the routes that lead to it. One that leads to no row means a missing row.

## Step 3: judge each row

1. **Who is the caller?** Identity must come from a session or token that the server verifies. A user id, role or
   customer id that arrives in the request is a claim: using it as identity is a finding.
2. **Is there a check for this record?** Being signed in is not enough, and neither is a hidden button, a hidden field, a
   check in the browser or an id that is hard to guess.
3. **Does the check cover this path?** Open the shared check and read what it does. Then go to each place that should
   call it. Confirm that the call comes before the action, that it is given the same identifier the action uses, and that
   failure stops the request.
4. **Is it on by default?** For a check in middleware or a base class, find the exceptions: routes registered before
   it, excluded paths, other methods, handlers that skip the parent.

### Follow writes separately from reads

A checked page does not mean a checked save. Start again at the handler that writes.

- Follow it down to the statement that changes the data, including stored procedures and triggers.
- List every writer to the same table and compare their checks. One without the check that the others have is a finding.
- Check both ends of a move or a link: the record being changed, and the parent, owner or folder it is given.
- Look at which fields the request may set. An owner, role, price or status field copied from it is a finding.
- In a bulk action, every id must be checked, not only the first.

### Lists and exports need the same filter as single records

- Compare the filter in the list query with the check on the single record. The list must not show more.
- Follow search, sort, paging, counts, totals and autocomplete. Each can use a query of its own.
- An export or report often has its own query. A filter given in the request narrows the result; it is not a check.
- Look at the fields returned as well as the rows. A page can hide a field that its JSON still sends.

### Roles

- For each administrative action, find the line that requires the role on the server, on that action and not only on the
  menu or page that leads to it.
- Look for ways to gain a role: editing one's own account, inviting users, granting a role above one's own.
- Where customers or teams share a database, every query needs the customer or team taken from the identity.

## Step 4: report

- Report each finding in the format of `reviewer-brief.md`, rated with `severity.md`. For a missing check, quote the
  lines that use the identifier as kind `code`. Use `absence` only when no single place is at fault.
- When one cause affects many routes, write one finding and name every route in it.
- Repeat every `gap` row in your reply, as something not checked.
