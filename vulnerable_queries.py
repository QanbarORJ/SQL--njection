"""
DELIBERATELY VULNERABLE SQL IMPLEMENTATIONS (FOR EDUCATIONAL USE ONLY)
======================================================================
WARNING: Never copy these patterns into production software!

WHY THIS CODE IS VULNERABLE:
Both functions below construct SQL statements by directly concatenating
untrusted user input into raw SQL command strings using Python f-strings.
Because string concatenation happens *before* SQLite parses the SQL statement,
any SQL syntax characters in the user's input (such as `'`, `OR`, `UNION`, or `--`)
are interpreted by the database engine as executable SQL syntax rather than data.
"""

import sqlite3
import time
from database import get_readonly_connection


def vulnerable_login(username: str, password: str) -> dict:
    """
    VULNERABLE AUTHENTICATION MECHANISM:
    Directly interpolates `username` and `password` into a SQL string.

    Example Attack 1 (Comment Truncation):
        username = admin' --
        password = anything
        Generated SQL:
        SELECT id, username, full_name, role, clearance, email
        FROM users
        WHERE username = 'admin' --' AND password = 'anything'
        -> Everything after `--` becomes a comment; the password check disappears!

    Example Attack 2 (Boolean Tautology):
        username = ' OR '1'='1' --
        password = anything
        Generated SQL:
        SELECT id, username, full_name, role, clearance, email
        FROM users
        WHERE username = '' OR '1'='1' --' AND password = 'anything'
        -> `'1'='1'` is always TRUE, returning the first row in `users` (`admin`).
    """
    # UNSAFE: Direct string concatenation mixes SQL code structure with user data.
    raw_query = (
        "SELECT id, username, full_name, role, clearance, email "
        "FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )

    display_query = (
        "SELECT id, username, full_name, role, clearance, email\n"
        "FROM users\n"
        f"WHERE username = '{username}' AND password = '{password}';"
    )

    conn = get_readonly_connection()
    start_time = time.perf_counter()
    try:
        cursor = conn.cursor()
        # UNSAFE EXECUTION: SQLite parses user input as part of the SQL AST.
        cursor.execute(raw_query)
        row = cursor.fetchone()
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        user_data = dict(row) if row else None
        return {
            "mode": "vulnerable",
            "authenticated": user_data is not None,
            "user": user_data,
            "executed_sql": display_query,
            "bound_params": None,
            "error": None,
            "elapsed_ms": elapsed_ms,
        }
    except sqlite3.Error as exc:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        # UNSAFE ERROR HANDLING: Exposing raw database exceptions reveals
        # SQL dialect details and query structure to an attacker.
        return {
            "mode": "vulnerable",
            "authenticated": False,
            "user": None,
            "executed_sql": display_query,
            "bound_params": None,
            "error": f"sqlite3.{type(exc).__name__}: {exc}",
            "elapsed_ms": elapsed_ms,
        }
    finally:
        conn.close()


def vulnerable_employee_search(search_term: str) -> dict:
    """
    VULNERABLE EMPLOYEE DIRECTORY SEARCH:
    Intended behavior: Return only non-confidential directory records
    (`is_confidential = 0`) whose `full_name` matches `search_term`.

    WHY IT FAILS UNDER SQL INJECTION:
    1. Access-Control Filter Bypass (`' OR 1=1 --`):
       SQL evaluates `AND` before `OR`. The WHERE clause becomes:
       `(is_confidential = 0 AND full_name LIKE '%') OR 1=1`
       Because `1=1` is always true, `is_confidential = 0` is bypassed and
       all restricted executive / red-team salaries and clearances are leaked.

    2. Cross-Table Credential Extraction (`UNION SELECT`):
       `%' UNION SELECT username, password, full_name, role, clearance, email FROM users --`
       Closes the LIKE string and splices the `users` table (6 columns) directly
       into the employee search response.
    """
    # UNSAFE: User input is concatenated directly inside the SQL LIKE literal.
    raw_query = (
        "SELECT emp_code, full_name, department, title, clearance_level, salary "
        "FROM employees "
        f"WHERE is_confidential = 0 AND full_name LIKE '%{search_term}%'"
    )

    display_query = (
        "SELECT emp_code, full_name, department, title, clearance_level, salary\n"
        "FROM employees\n"
        f"WHERE is_confidential = 0 AND full_name LIKE '%{search_term}%';"
    )

    conn = get_readonly_connection()
    start_time = time.perf_counter()
    try:
        cursor = conn.cursor()
        # UNSAFE EXECUTION: Concatenated string is compiled directly as SQL code.
        cursor.execute(raw_query)
        rows = [dict(r) for r in cursor.fetchall()]
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        return {
            "mode": "vulnerable",
            "success": True,
            "rows": rows,
            "row_count": len(rows),
            "executed_sql": display_query,
            "bound_params": None,
            "error": None,
            "elapsed_ms": elapsed_ms,
        }
    except sqlite3.Error as exc:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return {
            "mode": "vulnerable",
            "success": False,
            "rows": [],
            "row_count": 0,
            "executed_sql": display_query,
            "bound_params": None,
            "error": f"sqlite3.{type(exc).__name__}: {exc}",
            "elapsed_ms": elapsed_ms,
        }
    finally:
        conn.close()
