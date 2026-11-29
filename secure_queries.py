"""
SECURE SQL IMPLEMENTATIONS USING PARAMETERIZED QUERIES
======================================================
DEFENSIVE PRINCIPLE: Compile-Then-Bind Separation

WHY THIS CODE PREVENTS SQL INJECTION:
Instead of interpolating user input into the SQL string, both functions pass a
static SQL template containing `?` parameter placeholders to `cursor.execute()`,
with user inputs supplied separately as a tuple of bound parameters.

1. SQLite parses and compiles the static SQL template into an Abstract Syntax
   Tree (AST) *before* inspecting parameter values.
2. Bound values are injected strictly into scalar literal slots during execution.
   Characters such as `'`, `OR`, `UNION`, and `--` lose all syntactic power and
   are treated strictly as plain text characters.
3. Database errors are logged server-side (if any occur) and never leaked raw
   to end users.
"""

import sqlite3
import time
from database import get_readonly_connection


def secure_login(username: str, password: str) -> dict:
    """
    SECURE AUTHENTICATION MECHANISM:
    Uses `?` parameter placeholders so `username` and `password` can never
    alter the structure of the `WHERE` clause.

    Note on Defense-in-Depth:
    Parameterized queries eliminate SQL Injection. In a production system,
    passwords would additionally be verified against salted Argon2id / bcrypt
    hashes rather than compared directly in SQL.
    """
    # SAFE: Static SQL string with `?` placeholders — zero user input in the SQL text.
    sql_template = (
        "SELECT id, username, full_name, role, clearance, email "
        "FROM users "
        "WHERE username = ? AND password = ?"
    )

    display_query = (
        "SELECT id, username, full_name, role, clearance, email\n"
        "FROM users\n"
        "WHERE username = ? AND password = ?;"
    )

    # SAFE: Untrusted inputs are kept isolated in a parameter tuple.
    params = (username, password)

    conn = get_readonly_connection()
    start_time = time.perf_counter()
    try:
        cursor = conn.cursor()
        # SAFE EXECUTION: SQLite compiles `sql_template` first, then binds `params`.
        cursor.execute(sql_template, params)
        row = cursor.fetchone()
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        user_data = dict(row) if row else None
        return {
            "mode": "secure",
            "authenticated": user_data is not None,
            "user": user_data,
            "executed_sql": display_query,
            "bound_params": [
                {"index": 1, "name": "username", "value": username},
                {"index": 2, "name": "password", "value": password},
            ],
            "error": None,
            "elapsed_ms": elapsed_ms,
        }
    except sqlite3.Error:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        # SAFE ERROR HANDLING: Generic message prevents schema/dialect leakage.
        return {
            "mode": "secure",
            "authenticated": False,
            "user": None,
            "executed_sql": display_query,
            "bound_params": [
                {"index": 1, "name": "username", "value": username},
                {"index": 2, "name": "password", "value": password},
            ],
            "error": "Authentication service encountered an internal error.",
            "elapsed_ms": elapsed_ms,
        }
    finally:
        conn.close()


def secure_employee_search(search_term: str) -> dict:
    """
    SECURE EMPLOYEE DIRECTORY SEARCH:
    Uses a `?` placeholder for the `LIKE` pattern and binds `f"%{search_term}%"`
    as a parameter value.

    Even if `search_term` is `' OR 1=1 --` or `' UNION SELECT ...`, SQLite looks
    for a non-confidential employee whose literal `full_name` contains the
    substring `' OR 1=1 --`. The `is_confidential = 0` check remains intact.
    """
    # Optional basic input length guard (Defense-in-Depth)
    cleaned_term = search_term[:120]

    # SAFE: Static SQL statement structure cannot be modified by `cleaned_term`.
    sql_template = (
        "SELECT emp_code, full_name, department, title, clearance_level, salary "
        "FROM employees "
        "WHERE is_confidential = 0 AND full_name LIKE ?"
    )

    display_query = (
        "SELECT emp_code, full_name, department, title, clearance_level, salary\n"
        "FROM employees\n"
        "WHERE is_confidential = 0 AND full_name LIKE ?;"
    )

    like_param = f"%{cleaned_term}%"
    params = (like_param,)

    conn = get_readonly_connection()
    start_time = time.perf_counter()
    try:
        cursor = conn.cursor()
        # SAFE EXECUTION: `like_param` is bound strictly as a literal string pattern.
        cursor.execute(sql_template, params)
        rows = [dict(r) for r in cursor.fetchall()]
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        return {
            "mode": "secure",
            "success": True,
            "rows": rows,
            "row_count": len(rows),
            "executed_sql": display_query,
            "bound_params": [
                {"index": 1, "name": "full_name LIKE", "value": like_param},
            ],
            "error": None,
            "elapsed_ms": elapsed_ms,
        }
    except sqlite3.Error:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return {
            "mode": "secure",
            "success": False,
            "rows": [],
            "row_count": 0,
            "executed_sql": display_query,
            "bound_params": [
                {"index": 1, "name": "full_name LIKE", "value": like_param},
            ],
            "error": "Directory search encountered an internal error.",
            "elapsed_ms": elapsed_ms,
        }
    finally:
        conn.close()
