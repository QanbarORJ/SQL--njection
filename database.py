"""
SQLite Database Initialization & Fictional Seed Data for SQLi Playground.

SECURITY & PRIVACY NOTE:
- All names, emails, credentials, and salaries in this file are 100% fictional
  and created strictly for university cybersecurity education.
- Passwords in the demo `users` table are stored in readable form intentionally
  so students can visually inspect `WHERE username = ... AND password = ...` logic
  and observe `UNION SELECT` credential exfiltration during live demonstrations.
  In real-world applications, passwords must ALWAYS be hashed with Argon2id or bcrypt.
"""

import os
import sqlite3
from urllib.parse import quote

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "sqli_playground.db")


FICTIONAL_USERS = [
    (
        "admin",
        "Cyb3r#Vault99!",
        "Elena Vance",
        "Chief Security Officer",
        "LEVEL-5 // TOP SECRET",
        "e.vance@aegis-demo.example",
    ),
    (
        "m.chen",
        "BlueTeam$2026",
        "Marcus Chen",
        "Senior SOC Analyst",
        "LEVEL-3 // RESTRICTED",
        "m.chen@aegis-demo.example",
    ),
    (
        "p.patel",
        "AuditLogs_42",
        "Priya Patel",
        "Compliance Auditor",
        "LEVEL-3 // RESTRICTED",
        "p.patel@aegis-demo.example",
    ),
    (
        "j.kowalski",
        "DevOps!Node7",
        "Jakub Kowalski",
        "Systems Engineer",
        "LEVEL-2 // INTERNAL",
        "j.kowalski@aegis-demo.example",
    ),
    (
        "guest_demo",
        "welcome123",
        "Demo Student",
        "Guest Observer",
        "LEVEL-1 // PUBLIC",
        "guest@aegis-demo.example",
    ),
]

# 8 fictional employee records:
# - 5 standard directory entries (is_confidential = 0)
# - 3 restricted executive / security entries (is_confidential = 1)
FICTIONAL_EMPLOYEES = [
    (
        "EMP-101",
        "Marcus Chen",
        "Security Operations",
        "Senior SOC Analyst",
        "LEVEL-2 // INTERNAL",
        98000,
        0,
    ),
    (
        "EMP-102",
        "Priya Patel",
        "Governance & Risk",
        "Compliance Auditor",
        "LEVEL-2 // INTERNAL",
        91000,
        0,
    ),
    (
        "EMP-103",
        "Jakub Kowalski",
        "Platform Engineering",
        "Systems Engineer",
        "LEVEL-2 // INTERNAL",
        104000,
        0,
    ),
    (
        "EMP-104",
        "Hannah Lindqvist",
        "Human Resources",
        "Talent Partner",
        "LEVEL-1 // PUBLIC",
        79000,
        0,
    ),
    (
        "EMP-105",
        "Omar Al-Mansoor",
        "Network Defense",
        "Packet Analysis Lead",
        "LEVEL-2 // INTERNAL",
        108000,
        0,
    ),
    # Confidential records below: hidden by `WHERE is_confidential = 0` in normal searches
    (
        "EXEC-001",
        "Elena Vance",
        "Executive Board",
        "Chief Security Officer",
        "LEVEL-5 // TOP SECRET",
        245000,
        1,
    ),
    (
        "EXEC-002",
        "Victor Sterling",
        "Executive Board",
        "Chief Executive Officer",
        "LEVEL-5 // TOP SECRET",
        310000,
        1,
    ),
    (
        "RED-009",
        "Nadia Rostova",
        "Covert Red Team",
        "Principal Exploit Researcher",
        "LEVEL-4 // CLASSIFIED",
        215000,
        1,
    ),
]


def init_db(force_reset: bool = False) -> None:
    """Create and seed the local SQLite database with fictional records."""
    if os.path.exists(DB_PATH) and not force_reset:
        # Verify both tables exist and contain records
        try:
            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM users")
            user_count = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM employees")
            emp_count = cur.fetchone()[0]
            conn.close()
            if user_count >= 5 and emp_count >= 5:
                return
        except sqlite3.Error:
            pass

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("DROP TABLE IF EXISTS users")
    cursor.execute("DROP TABLE IF EXISTS employees")

    cursor.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL,
            clearance TEXT NOT NULL,
            email TEXT NOT NULL
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE employees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            emp_code TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            department TEXT NOT NULL,
            title TEXT NOT NULL,
            clearance_level TEXT NOT NULL,
            salary INTEGER NOT NULL,
            is_confidential INTEGER NOT NULL DEFAULT 0
        )
        """
    )

    cursor.executemany(
        """
        INSERT INTO users (username, password, full_name, role, clearance, email)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        FICTIONAL_USERS,
    )

    cursor.executemany(
        """
        INSERT INTO employees (
            emp_code, full_name, department, title, clearance_level, salary, is_confidential
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        FICTIONAL_EMPLOYEES,
    )

    conn.commit()
    conn.close()


def get_readonly_connection() -> sqlite3.Connection:
    """
    Open a read-only SQLite connection for interactive playground queries.

    Using SQLite's read-only URI mode allows every SELECT-based SQL Injection
    attack (authentication bypass, boolean tautologies, comment truncation,
    UNION-based cross-table extraction, and error-based probing) to execute
    authentically against SQLite while preventing accidental corruption of the
    demo tables during a live presentation.
    """
    if not os.path.exists(DB_PATH):
        init_db()
    encoded_path = quote(DB_PATH.replace("\\", "/"), safe=":/")
    uri = f"file:{encoded_path}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn
