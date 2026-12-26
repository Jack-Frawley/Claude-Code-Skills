# Severity

Rate a finding by **who can do it** and **what they gain**, as you showed it. The name of the weakness decides
nothing: an SQL injection can be Critical or Medium, and a missing check can be any level.

- **Anyone** can reach the application without signing in. **An ordinary account** is one with no special role, even if
  an administrator has to create it.
- **Code execution** is on the server. Script that runs in a victim's browser and acts as them is **another identity**,
  with a precondition.
- **Bulk data** is the private content of many people or customers, such as orders, messages, documents or passwords.
  Reading one record at a time is bulk when the caller can go through them all, for example by counting up.
- **Limited data** is fields that do little harm alone, even for everyone, or one person's record.
- Changing or deleting data counts the same as reading it.
- **A real precondition** is something the attacker needs, cannot arrange alone, and can expect to happen: a victim who
  opens a link or a page, or a special role. Guessing a sequential number is not one.

## Levels

### Critical

Anyone, or any ordinary account, gains code execution, another identity or bulk data.

- An order page takes a sequential id and never checks the owner, so any account can read every order.
- The application takes the user's name from a cookie that the browser can set, so anyone can act as an administrator.
- Near miss: the order page checks nothing, but returns only whether an order has shipped. Limited data: Medium.

### High

The same gain with a real precondition, an exposed working secret, or anyone or an ordinary account stopping the
application for everyone.

- SQL injection in a report that only the manager role can open. It reads the whole database.
- A comment is shown without escaping, so its author's script acts as whoever opens the page.
- Near miss: a key in an example file that is plainly a placeholder, or one that the service issues for use in browsers.
  Nothing secret is exposed: no finding.

### Medium

Limited data or limited effect, or a missing second layer that protects passwords or accounts. Slowing the application,
or stopping one feature or one user, is a limited effect. The second layers that count are password hashing, a limit on
sign-in attempts, and a second sign-in factor that the application claims to have. A missing header or cookie flag is
Low, unless you show what it would have stopped.

- Any account can list every user's name and work email address, or the titles of their bookings but not the contents.
- Passwords are stored with a fast hash, or sign-in attempts have no limit. These are Medium as they stand: that an
  attacker must first get the hashes, or guess a password, is not an unproven step.
- Near miss: a forged request changes the victim's email address, and a password reset then goes to the attacker. That
  is another identity, with a precondition: High.

### Low

Hardening with no direct impact. An attacker gains nothing from it alone.

- A security header is missing, and nothing was found that it would have stopped.
- An error page names the framework and its version.
- Near miss: an error page prints the settings, with the database password. An exposed working secret: High, or Critical
  by rule 3 if the source shows that the database can be reached from outside.

### Info

A fact the owner should know that is not a weakness.

- A fast hash such as MD5 names cache files, and nothing depends on it for security.
- A handler that no route reaches. It becomes a risk only if someone connects it.
- Near miss: the same hash of an email address and the date makes a password reset link. Anyone can work it out and
  take over the account: Critical.

## Rules

1. **Tell an unproven step from a guard you have not seen.**
   - **A step the attack needs and that you could not show is rated as if it fails.** Examples are a value you could not
     trace back to a request, or a check that the code calls but whose own code you cannot read: the attack needs that
     check to fail. Registering middleware counts as calling it. Give the level that remains, or `Low` if nothing does. Mark the finding `uncertain`, name the step in
     `exploit`, and put the level it would reach if the step works in `if_proven`.
   - **A guard that might exist somewhere unseen never lowers the level.** Examples are a server in front or a setting
     you have not read. Rate what the source shows. Mark the finding `uncertain` only if something in the source points
     to that guard; `if_proven` is then the same level.
2. **"Internal network only" never lowers the level.** Put it in the text, as lower likelihood. The same goes for "hard to
   find", "few users" and "nobody would do that".
3. **A secret counts as working** unless it is plainly a placeholder or something shows that it was replaced. Trying it
   is forbidden, so this is not an unproven step. Deleting it from the source does not replace it, so one that is only
   in git history counts too. It is exposed when someone who should not hold it can read it, and that includes everyone
   with the repository. That is High. It is Critical when anyone, or any ordinary account of the application, can read
   it, and the source shows that they could use it from where they are for a Critical gain. If nothing shows that they
   can reach the service it opens, it stays High and is not `uncertain`.
4. **Rate each finding alone.** If two findings together reach a higher level, and you can show both, give that level to
   the one that completes the attack and name the other in its `exploit`.
5. **Between two levels, take the one whose words you can prove.** Do not raise a level to draw attention.

## Severity and certainty

They answer different questions. Severity is how bad it is, as far as shown. Certainty is whether it is true. The finder
may set `uncertain`, by rule 1, and otherwise says nothing. A second reviewer (`disprove.md`) then settles it:

- `confirmed`: true, at any level. A finding can be `confirmed` and Low.
- `uncertain`: a named step or guard is open. Read `severity` together with `if_proven`: Low with `if_proven` Critical
  needs an answer soon. When it is settled, rate the finding again.
- `rejected`: false, and not reported as a finding.

Never lower a level because you are unsure in general: name the step, then apply rule 1.
