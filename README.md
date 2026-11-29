# SQLi Playground

An educational web application built for university cybersecurity presentations to visually demonstrate **SQL Injection (SQLi)** vulnerabilities, SQL logic manipulation, and prevention via **parameterized queries (prepared statements)**.

> **SECURITY NOTICE — LOCALHOST ONLY**
> This application intentionally implements vulnerable SQL string concatenation alongside secure parameterized queries for academic instruction. It binds strictly to `127.0.0.1` (loopback) and **must never be deployed or exposed to a public network or the internet**. All user and employee records are 100% fictional.

---

## Features

1. **Overview & Global Mode Engine** — Switch seamlessly between **Vulnerable Mode** (unsafe Python f-string concatenation) and **Secure Mode** (SQLite `?` parameterized queries) at any point during a live demonstration.
2. **Login Authentication System (`/login`)** — Compare baseline logins against authentication bypass attacks (`admin' --` and `' OR '1'='1' --`).
3. **Employee Directory Search (`/employees`)** — Seeded with 8 fictional records (5 public staff where `is_confidential = 0` and 3 restricted Executive/Red Team records where `is_confidential = 1`). Demonstrates unauthorized confidential record exposure and cross-table `UNION SELECT` credential extraction.
4. **Real-Time SQL Query Visualizer** — Displays:
   - Raw user input and detected SQL syntax tokens
   - Generated SQL query (highlighting quote breakouts and `--` comment truncation in Vulnerable Mode, or `?` placeholders and isolated bound parameter tuples in Secure Mode)
   - Raw SQLite database response, row count, and execution latency
   - Context-aware explanation of what happened and why
5. **Attack Demonstration Lab (`/attacks`)** — Guided manual payload workbench where presenters or students manually enter payloads against both endpoints and verify how Secure Mode blocks identical attacks.
6. **Security Comparison (`/comparison`)** — Visual pipeline comparison (*Concatenate-Then-Parse* vs. *Compile-Then-Bind*), side-by-side Python code review, and defense-in-depth practices.

---

## Project Structure

```text
cyber-sql/
├── app.py                   # Flask server (bound strictly to 127.0.0.1:5000) & pedagogical SQL analyzer
├── database.py              # SQLite database initialization & fictional seed data
├── vulnerable_queries.py    # Deliberately unsafe SQL string concatenation functions
├── secure_queries.py        # Safe parameterized SQLite query functions (`?` placeholders)
├── requirements.txt         # Python dependencies
├── README.md                # Setup & presentation guide
├── static/
│   ├── css/style.css        # Dark cybersecurity dashboard stylesheet
│   └── js/app.js            # Interactive mode switching & live SQL Query Visualizer
└── templates/
    └── index.html           # Application interface
```

---

## Installation & Execution

### Prerequisites
- Python 3.9 or newer

### 1. Create a Virtual Environment (Recommended)

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the Application Locally

```bash
python app.py
```

The SQLite database (`sqli_playground.db`) is automatically created and seeded on first startup. Open your browser to:

- `http://127.0.0.1:5000`

---

## Live Presentation Walkthrough

### Demo 1: Authentication Bypass (`/login`)
1. Ensure **Vulnerable Mode** is active.
2. Test a legitimate login first: username `guest_demo`, password `welcome123`.
3. Now enter username `admin' --` and any arbitrary password (e.g., `wrongpass`), then click **Execute Login Query**.
   - Observe in the **SQL Query Visualizer** how `'` closes the username string literal and `--` comments out `' AND password = 'wrongpass'`, authenticating you as `admin` (Chief Security Officer).
4. Alternatively, test `' OR '1'='1' --` to demonstrate boolean tautology authentication bypass.
5. Toggle Engine Mode to **Secure** and click **Execute Login Query** with the exact same payload — observe how `?` binding treats `admin' --` as literal text and denies access.

### Demo 2: Unauthorized Record Retrieval (`/employees`)
1. In **Vulnerable Mode**, click **Run Search** with an empty filter or `Chen` — notice at most the 5 public staff (`is_confidential = 0`) appear.
2. Enter `' OR 1=1 --` and click **Run Search**:
   - Because `AND` has higher precedence than `OR` in SQL, `(is_confidential = 0 AND full_name LIKE '%') OR 1=1` evaluates to `TRUE` for every row, exposing the 3 restricted Executive & Covert Red Team salaries (`EXEC-001`, `EXEC-002`, `RED-009`).
3. Enter `' UNION SELECT username, password, full_name, role, clearance, email FROM users --` and click **Run Search**:
   - Splices all 5 user credentials from the `users` table directly into the 6-column directory table.
4. Switch to **Secure Mode** and re-run either payload — `LIKE ?` searches literally for an employee named `%' OR 1=1 --%`, returning `0` rows while keeping `is_confidential = 0` intact.
