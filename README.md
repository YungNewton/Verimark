# VeriMark — Examination Attendance Management

A complete, responsive academic demonstration web app for registration, examination management, role-based access, attendance recording, analytics, reporting and security auditing.

**Critical biometric disclosure:** This build does **not** integrate a fingerprint reader. It offers **explicitly simulated** enrolment, matching and non-matching outcomes to demonstrate the attendance workflow. No raw prints, biometric templates, or scanner verification results are collected. Never describe simulated attendance as a real fingerprint-authenticated result.

## Features

- Responsive staff dashboard, interactive student directory and examination management.
- Administrator and invigilator roles with backend-enforced permissions, staff access administration and session revocation.
- Clearly labelled simulated verification workflow (on demand, in demo mode only).
- Duplicate attendance prevented by a database-level UNIQUE constraint.
- Eligibility checks for active students by department and academic level; active examinations only.
- Individual attendance history, present/pending/absent examination rosters, CSV exports and basic per-exam analytics.
- Argon2id password hashing; expiring random, hashed-at-rest session tokens; HttpOnly SameSite cookies; CSRF protection; login attempt throttling; server-side validation; parameterised SQLite queries; audit logging.
- Automatic relational schema setup, realistic *fictional* seed data and API tests.
- No external image, CDN, node build or cloud dependency; everything is locally served by FastAPI.

## Quick start (development demo)

Requires Python 3.10+ and pip. From the project directory:

```bash
python -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate
pip install -r requirements.txt
bash start_demo.sh                  # On Windows, see commands below
```

Open **http://127.0.0.1:8000**.

**Fictional demo accounts only:**

| Role | Email | Password |
|---|---|---|
| Administrator | `admin@verimark.edu` | `DemoPass!2026` |
| Invigilator | `staff@verimark.edu` | `StaffPass!2026` |

Windows or manual start:

```bash
set APP_DEMO_MODE=1
set APP_DB_PATH=./data/verimark-demo.sqlite3
python -m app.seed_demo --allow-demo
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On macOS/Linux, replace `set` with `export`.

Seeding is idempotent: it does nothing if accounts already exist. To reset demo data, stop the server and delete **only** `data/verimark-demo.sqlite3` (and its SQLite `-wal` and `-shm` files), then run the script again. **Do not reset a database containing actual records.**

## Secure non-demo operation

The app defaults to `APP_DEMO_MODE=0`, with no users created by default. To create an initial privileged account for a non-demo database, use a trusted Python administration script or Python REPL on the server:

```python
from app.db import init_db, database, now_iso
from app.main import ph
from getpass import getpass
path = './data/verimark.sqlite3'
init_db(path)
with database(path) as con:
    con.execute('INSERT INTO users (full_name,email,password_hash,role,created_at) VALUES (?,?,?,?,?)',
                ('Administrator','admin@yourinstitution.edu',ph.hash(getpass('Strong admin password: ')),'admin',now_iso()))
```

Start the API with `APP_DB_PATH=./data/verimark.sqlite3 APP_DEMO_MODE=0 COOKIE_SECURE=1` **behind a TLS-enabled reverse proxy** and run:

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

For production use, add institutional security review, verified HTTPS and proxy configuration, database backups, monitoring, data-retention rules, staff offboarding, formal biometric/privacy assessments, and a real supported biometric device integration. Do **not** expose the development/demo server to the internet, use known demo accounts on production servers, or set `COOKIE_SECURE=1` on plain HTTP (login cookies would not be sent back). This application is an educational implementation rather than a production-certified student identity system.

## Docker demo (optional)

If Docker Compose is available, run:

```bash
docker compose -f compose.demo.yml up --build
```

The demo is available at **http://127.0.0.1:8000** with data persisted under `./data`. This Compose file is for **local development only**, with known demonstration credentials and no real biometric hardware.

## Tests

```bash
python -m pytest -q
```

See `TESTING.md` for the test case matrix and verification limitations.

## Architecture

- **Backend**: Python, FastAPI, SQLite, Pydantic, Argon2.
- **Frontend**: responsive HTML, CSS, vanilla JavaScript; served by FastAPI.
- **Data**: `users`, `students`, `exams`, `attendance`, `sessions`, `security_logs`.
- **API**: same-origin JSON endpoints under `/api/`. No public admin/API docs by default.

Data integrity: unique matric numbers and examination codes, foreign keys, a unique `(student_id, exam_id)` pair, status constraints, input validation and transaction-bound audit records.

### Real scanner integration (future)

The final biometric integration must be designed around a **specific supported fingerprint device and its SDK**. A browser cannot universally access fingerprint scanners or deliver a trustworthy match by itself. Common approaches involve a local authenticated desktop/agent bridge that communicates with a vendor SDK and returns a cryptographically authenticated verification result to the backend. The backend should independently validate the result, its freshness and binding to the intended student and examination; protect any stored templates; and preserve explicit separation from demo data. A real scanner is not implemented in this release.

## Academic documentation alignment

This implementation is **web-based**, unlike the original Chapter Four description (Python/Tkinter/SQLite desktop app). Revise Sections **4.2, 4.3 and 4.4** to reflect FastAPI, browser UI and actual storage/hosting architecture. State that the fingerprint workflow is **simulated** until compatible hardware and verifiable SDK results exist; do not use language saying real biometric tests were performed. Capture actual test results/screenshots when writing the final results section.
# Verimark
