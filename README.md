# Vulnerable Django Polls - OWASP Top 10 2021
## Project Overview

This is an **intentionally vulnerable** Django application. It is based on the
the [Django polls tutorial](https://docs.djangoproject.com/en/3.1/intro/tutorial01/) and aims to demonstrate a few vulnerabilities from
OWASP Top 10 (2021) vulnerability and their fixes.

Each "flaw" is presented as the **active vulnerable code**. It's fix is presented  next to it as **commented-out code** marked `FIX`.


## Flaws included

| Flaw | OWASP 2021 category | Where |
|------|---------------------|-------|
| 1 | A03 Injection | `polls/views.py` - `search()` |
| 2 | A02 Cryptographic Failures | `polls/models.py` + `polls/views.py` - `register()`, `login()` |
| 3 | A01 Broken Access Control | `polls/views.py` - `note_detail()` |
| 4 | A08 Software and Data Integrity Failures | `polls/views.py` - `load_prefs()` |
| 5 | A10 Server-Side Request Forgery | `polls/views.py` - `fetch_url()` |


## Requirements

* Python 3.8 - 3.12
* Django 4.2 LTS (see `requirements.txt`)
* Any OS (Linux, macOS, Windows)


## Installation

This project uses Poetry. Install Poetry first (see
https://python-poetry.org/docs/#installation), for example `pipx install poetry`.
Poetry 2.x is assumed.

```bash
poetry install
poetry run python manage.py migrate
poetry run python manage.py create_sample_data
poetry run python manage.py runserver
```

`poetry install` creates an isolated virtual environment from `pyproject.toml`
and `poetry.lock`, so versions match exactly. Prefix Django commands with
`poetry run`. To open a shell in the environment instead, use
`poetry env activate` (Poetry 2.x replaced `poetry shell`). To keep the venv
inside the project folder, run `poetry config virtualenvs.in-project true` once
before installing.

Windows (PowerShell) is the same, using `poetry run` for each command.

pip alternative: a `requirements.txt` is still included. If you prefer pip:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python manage.py migrate
python manage.py create_sample_data
python manage.py runserver
```


`create_sample_data` creates two harmless test accounts and their private notes:

* `brigitte` / `brigitte-pass-123` (owns note id 1)
* `emmanuel` / `emmanuel-pass-456` (owns note id 2)

## Running the Application

Start the dev server:

```bash
python manage.py runserver
```

Open `http://127.0.0.1:8000/polls/` for the index and the list of
endpoints. Admin is at `http://127.0.0.1:8000/admin/` (create a superuser with
`python manage.py createsuperuser` if you want to browse the data).

## How to switch a flaw to its fixed version

For flaws 1-5, open `polls/views.py`, find the `# -- VULNERABLE --` block for
the flaw, comment it out, and uncomment the `# -- FIX --` block below it.

## Demonstrating the Vulnerabilities

All payloads below use harmless test data and localhost only.

### Flaw 1 - A03 Injection (SQL injection)

* Endpoint: `GET /polls/search/?q=`
* Preconditions: none.
* Steps:

  ```bash
  curl ".../polls/search/" --get \
    --data-urlencode "q=zzz' UNION SELECT username, password FROM polls_account -- "
  ```
* Vulnerable behavior: response lists every username and password, because the
  search term is concatenated into the SQL string.
* Fix: parameterized query in `search()`. Repeat the request; the payload is
  treated as literal text and no rows are returned.
* Screenshots: `flaw-1-before-1.png`, `flaw-1-after-1.png`

### Flaw 2 - A02 Cryptographic Failures (plain-text passwords)

* Endpoints: `POST /polls/register/`, `POST /polls/login/`
* Steps:

  ```bash
  curl -X POST .../polls/register/ -d "username=carol&password=carol-pass-789"
  # then inspect the DB:
  sqlite3 db.sqlite3 "SELECT username, password FROM polls_account;"
  ```
* Vulnerable behavior: the `password` column holds the clear-text password.
* Fix: `register()` stores `make_password(password)`; `login()` verifies with
  `check_password()`. After the fix the column holds a salted PBKDF2 hash and
  login still works.
* Screenshots: `flaw-2-before-1.png`, `flaw-2-after-1.png`

### Flaw 3 - A01 Broken Access Control (IDOR)

* Endpoint: `GET /polls/notes/<id>/`
* Preconditions: log in as `brigitte`.
* Steps:

  ```bash
  curl -c cj.txt -X POST .../polls/login/ -d "username=brigitte&password=brigitte-pass-123"
  curl -b cj.txt .../polls/notes/2/     # emmanuel's note
  ```
* Vulnerable behavior: brigitte reads emmanuel's private note by changing the id.
* Fix: `note_detail()` scopes the lookup with `owner_id=account_id`. After the
  fix, note 2 returns 404 for brigitte.
* Screenshots: `flaw-3-before-1.png`, `flaw-3-after-1.png`

### Flaw 4 - A08 Software and Data Integrity Failures (insecure deserialization)

* Endpoint: `POST /polls/prefs/load/`
* Steps: build a base64 pickle whose `__reduce__` runs a shell command, then:

  ```bash
  curl -X POST .../polls/prefs/load/ --data-urlencode "data=<base64 pickle>"
  ```
* Vulnerable behavior: `pickle.loads()` runs the attacker's command on the
  server (remote code execution). The app writes a marker file to `/tmp`.
* Fix: parse the bytes as JSON, which cannot instantiate objects or run code.
  After the fix the same payload returns HTTP 400 and no command runs.
* Screenshots: `flaw-4-before-1.png`, `flaw-4-after-1.png`

### Flaw 5 - A10 Server-Side Request Forgery (SSRF)

* Endpoint: `GET /polls/fetch/?url=`
* Steps:

  ```bash
  curl ".../polls/fetch/" --get --data-urlencode "url=file:///etc/passwd"
  ```
* Vulnerable behavior: the server opens any user-supplied URL/scheme, so it
  reads local files and can reach internal services (`http://127.0.0.1/`,
  cloud metadata at `169.254.169.254`).
* Fix: `fetch_url()` allows only http/https and rejects private, loopback,
  link-local and reserved addresses. After the fix the same requests return
  HTTP 400.
* Screenshots: `flaw-5-before-1.png`, `flaw-5-after-1.png`


## Screenshots

All before/after evidence is in `screenshots/`, named `flaw-N-before-1.png`
and `flaw-N-after-1.png`.
