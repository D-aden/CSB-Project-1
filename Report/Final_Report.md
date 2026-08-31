# Final Report: Vulnerable Django Polls (OWASP Top 10 2021)

**LINK:** `https://github.com/D-aden/CSB-Project-1.git`

## Installation

This project uses Poetry (2.x). Install Poetry first, for example `pipx install poetry`, then run:

```bash
poetry install
poetry run python manage.py migrate
poetry run python manage.py populate_db
poetry run python manage.py runserver
```

`poetry install` builds an isolated environment from `pyproject.toml` and the pinned `poetry.lock`. A `requirements.txt` is also included for anyone who prefers `python -m venv .venv` and `pip install -r requirements.txt`.

The create_sample data command creates two harmless test accounts:
- `brigitte` / `brigitte-pass-123` who owns note id 1, 
- and `emmanuel` / `emmanuel-pass-456` who owns note id 2.

All examples below use localhost and dummy data only.

## Summary

This application demonstrates five vulnerabilities, each in a different OWASP Top 10 2021 category. Every flaw is active in the code. The matching fix sits next to it as a commented FIX block. Every flaw was reproduced against the running server, then re-tested after switching to the fix to confirm the fix blocks the attack.

| Flaw | OWASP category | Location |
| --- | --- | --- |
| 1 | A03 Injection | `polls/views.py`, `search()` |
| 2 | A02 Cryptographic Failures | `polls/models.py`, `polls/views.py` |
| 3 | A01 Broken Access Control | `polls/views.py`, `note_detail()` |
| 4 | A08 Software and Data Integrity Failures | `polls/views.py`, `load_prefs()` |
| 5 | A10 Server-Side Request Forgery | `polls/views.py`, `fetch_url()` |

## FLAW 1

**OWASP category:** A03:2021 Injection

**Exact source link pinpointing flaw 1:** [https://github.com/D-aden/CSB-Project-1/blob/main/polls/views.py#L28-39](https://github.com/D-aden/CSB-Project-1/blob/main/polls/views.py#L28-39)`
**Fix:** `.../polls/views.py#L41-L50`

**Description:** The `search()` view reads the `q` parameter and builds a SQL string by direct concatenation. The user value becomes part of the query text, so it can change the query structure. To reproduce, start the server and send this request:

```bash
curl ".../polls/search/" --get \
  --data-urlencode "q=zzz' UNION SELECT username, password FROM polls_account -- "
```

The response lists every username and password in the `polls_account` table. The attacker reads data from a table the search feature was never meant to touch. This is a classic SQL injection and maps directly to A03, where untrusted input is interpreted as code by an interpreter, here the SQL engine.

**How to fix it:** Use a parameterized query. The driver sends the value separately from the SQL text, so the value can never change the query structure. The commented fix passes `["%" + term + "%"]` as a bound parameter. After the fix, the same payload is treated as a literal search string and returns no account rows. The Django ORM (`Question.objects.filter(question_text__icontains=term)`) is the preferred form and is safe by default.

**Evidence:** `flaw-1-before-1.png` shows the credential dump, `flaw-1-after-1.png` shows the empty result.

## FLAW 2

**OWASP category:** A02:2021 Cryptographic Failures

**Exact source link pinpointing flaw 2:** [https://github.com/D-aden/CSB-Project-1/blob/main/polls/models.pyy#L19-21](https://github.com/D-aden/CSB-Project-1/blob/main/polls/models.py#L19-21)`
Also `.../polls/views.py#L60-L66` (register) and `.../polls/views.py#L102` (login)
**Fix:** `.../polls/views.py#L80-L85` and `.../polls/views.py#L103`

**Description:** The `Account.password` column is a plain `CharField`. The `register()` view writes the submitted password to it with no hashing. To reproduce, register a user and read the row back from the database:

```bash
curl -X POST http://127.0.0.1/polls/register/ -d "username=libby&password=libby-pass-789"
sqlite3 db.sqlite3 "SELECT username, password FROM polls_account;"
```

The stored value is the exact clear-text password. Anyone who can read the database file, a backup, or a log that captures the row learns every password. This maps to A02, which covers failures to protect sensitive data, including storing passwords without strong hashing.

**How to fix it:** Never store raw passwords. The fix stores `make_password(password)`, which produces a salted PBKDF2 hash, and `login()` verifies with `check_password()`, a constant-time comparison against the hash. After the fix, the database holds a value like `pbkdf2_sha256$600000$...` and login still succeeds with the correct password.

**Evidence:** `flaw-2-before-1.png` shows clear-text rows, `flaw-2-after-1.png` shows the stored hash and a successful login.

## FLAW 3

**OWASP category:** A01:2021 Broken Access Control

**Exact source link pinpointing flaw 3:** `https://github.com/D-aden/CSB-Project-1/blob/main/polls/views.py#L133`
**Fix:** `.../polls/views.py#L140`

**Description:** The `note_detail()` view checks that the caller is logged in, but then fetches the note by primary key only. It never checks who owns the note. Log in as brigitte, then request another user's note by id:

```bash
curl -c cj.txt -X POST http://127.0.0.1/polls/login/ -d "username=brigitte&password=brigitte-pass-123"
curl -b cj.txt http://127.0.0.1/polls/notes/2/
```

Brigitte receives Emmanuel's private note, including its body. Changing the id in the URL reaches any object. This is an Insecure Direct Object Reference and maps to A01, where the server fails to enforce that users can act only on data they are authorized to access.

**How to fix it:** Scope the lookup to the current user. The fix uses `get_object_or_404(Note, id=note_id, owner_id=account_id)`, so a note owned by someone else is simply not found. After the fix, brigitte can still read her own note (id 1) but receives 404 for Emmanuel's note (id 2). Authorization is enforced on the server, so a forged id no longer helps.

**Evidence:** `flaw-3-before-1.png` shows the cross-user read, `flaw-3-after-1.png` shows the 404.

## FLAW 4

**OWASP category:** A08:2021 Software and Data Integrity Failures

**Exact source link pinpointing flaw 4:** `https://github.com/D-aden/CSB-Project-1/blob/main/polls/views.py#L165`
**Fix:** `.../polls/views.py#L172-L178`

**Description:** The `load_prefs()` view base64-decodes the `data` field and calls `pickle.loads()` on the bytes. Pickle can reconstruct arbitrary objects and runs code during unpickling through the `__reduce__` method. An attacker who controls the bytes achieves remote code execution. The demo sends a pickle whose `__reduce__` runs a shell command that writes a marker file to `/tmp`. After the request, that file exists on the server, which proves code ran. This maps to A08, which covers trusting data whose integrity was never verified, including insecure deserialization.

**How to fix it:** Never deserialize untrusted input with pickle. The fix parses the bytes as JSON, a data-only format that cannot instantiate objects or execute code, and rejects anything that is not a JSON object. After the fix, the same malicious payload returns HTTP 400 and no command runs, so no marker file is created.

**Evidence:** `flaw-4-before-1.png` shows the created file, `flaw-4-after-1.png` shows the rejection and the absent file.

## FLAW 5

**OWASP category:** A10:2021 Server-Side Request Forgery (SSRF)

**Exact source link pinpointing flaw 5:** `https://github.com/D-aden/CSB-Project-1/blob/main/polls/views.py#L191-L197`
**Fix:** `.../polls/views.py#L201-L216`

**Description:** The `fetch_url()` view opens whatever URL the user supplies with `urllib.request.urlopen()`. The scheme and destination are attacker-controlled. A request with `?url=file:///etc/passwd` makes the server read a local file and return it. The same weakness lets an attacker reach internal HTTP services such as `http://127.0.0.1/` or a cloud metadata endpoint at `169.254.169.254`, which are normally unreachable from outside. This maps to A10, where the server is tricked into making requests to a destination the attacker chooses.

**How to fix it:** Validate the request before making it. The fix allows only the `http` and `https` schemes, resolves the host name, and rejects private, loopback, link-local, reserved and multicast addresses. An explicit allowlist of hosts is stronger still. After the fix, `file://` returns 400 (scheme not allowed) and a loopback URL returns 400 (destination not allowed).

**Evidence:** `flaw-5-before-1.png` shows the file contents leaking, `flaw-5-after-1.png` shows both requests rejected.


## Testing notes

Each flaw was verified twice. First, the attack was run against the vulnerable code and the security impact was recorded. Second, the code was switched to the commented fix and the identical attack was run again with the same attacker input. The fixes were not weakened to make the attack fail. The before and after screenshots in `screenshots/` show both states for every flaw.