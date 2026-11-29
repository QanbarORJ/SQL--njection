"""
SQLi Playground — Educational Web Application for Demonstrating SQL Injection
=============================================================================
SAFETY NOTICE:
This application contains deliberately vulnerable SQL query implementations for
university cybersecurity demonstrations. It MUST ONLY be bound to localhost
(127.0.0.1) and MUST NEVER be exposed to a public network or the internet.
"""

import re
from flask import Flask, jsonify, render_template, request
from database import init_db
from vulnerable_queries import vulnerable_employee_search, vulnerable_login
from secure_queries import secure_employee_search, secure_login

app = Flask(__name__)

# Strictly enforce localhost binding constants
HOST = "127.0.0.1"
PORT = 5000

SQLI_PATTERN = re.compile(
    r"('|--|/\*|\*/|;|\bOR\b|\bUNION\b|\bSELECT\b|\bAND\b\s+\d+\s*=\s*\d+)",
    re.IGNORECASE,
)

CONFIDENTIAL_CODES = {"EXEC-001", "EXEC-002", "RED-009"}
KNOWN_EMP_CODES = {
    "EMP-101",
    "EMP-102",
    "EMP-103",
    "EMP-104",
    "EMP-105",
    "EXEC-001",
    "EXEC-002",
    "RED-009",
}


def contains_sqli_syntax(text: str) -> bool:
    return bool(SQLI_PATTERN.search(text or ""))


def analyze_login(username: str, password: str, mode: str, result: dict) -> dict:
    """Produce a clear, accurate pedagogical explanation of the login execution."""
    combined_input = f"{username} {password}"
    sqli_detected = contains_sqli_syntax(combined_input)

    if mode == "vulnerable":
        if result["error"]:
            return {
                "verdict": "SQL Syntax Error (Injection Vector Confirmed)",
                "severity": "warning",
                "headline": "Unescaped input broke the SQL string delimiter and caused a parser error.",
                "details": [
                    "Your input contained an unclosed single quote (`'`) or malformed SQL syntax that prematurely terminated the string literal in the `WHERE` clause.",
                    "Because input was concatenated directly into the SQL command, SQLite attempted to parse the remaining characters as SQL keywords and failed.",
                    "Security Impact: Exposing raw `sqlite3.OperationalError` messages confirms to an attacker that the input parameter is vulnerable to SQL Injection.",
                ],
                "comparison_note": (
                    "In Secure Mode, `'` is bound as a literal character inside `?` — "
                    "no parser error ever occurs."
                ),
            }

        # Check whether legitimate credentials would also succeed in Secure Mode
        legitimate_auth = secure_login(username, password)["authenticated"]

        if result["authenticated"] and not legitimate_auth:
            used_comment = "--" in combined_input or "/*" in combined_input
            used_or = bool(re.search(r"\bOR\b", combined_input, re.IGNORECASE))
            user_logged_in = result["user"]["username"]

            mechanics = []
            if "'" in combined_input:
                mechanics.append(
                    "The single quote (`'`) escaped out of the SQL string literal, switching context from passive data to active SQL syntax."
                )
            if used_or:
                mechanics.append(
                    "Injecting an `OR` boolean tautology (such as `OR '1'='1'` or `OR 1=1`) forced the `WHERE` condition to evaluate to `TRUE` regardless of the password."
                )
            if used_comment:
                mechanics.append(
                    "The SQL comment sequence (`--`) truncated the rest of the query, completely commenting out `AND password = '...'`."
                )
            mechanics.append(
                f"SQLite returned a matching row without a valid password, logging you in as `{user_logged_in}` ({result['user']['role']})."
            )

            return {
                "verdict": "CRITICAL: Authentication Bypassed via SQL Injection",
                "severity": "danger",
                "headline": f"SQL logic manipulation granted unauthorized access to `{user_logged_in}`.",
                "details": mechanics,
                "comparison_note": (
                    "In Secure Mode, `cursor.execute(sql, (username, password))` treats this "
                    "exact payload as a literal username string and rejects the login."
                ),
            }

        if result["authenticated"] and legitimate_auth:
            return {
                "verdict": "Valid Credentials Accepted (Query Still Unsafe)",
                "severity": "info",
                "headline": "Authentication succeeded with valid demo credentials, though concatenation remains unsafe.",
                "details": [
                    f"SQLite matched username `{result['user']['username']}` and its corresponding password normally.",
                    "However, because the query was built using f-string concatenation, any user input containing `'` or `--` can rewrite the `WHERE` clause.",
                ],
                "comparison_note": (
                    "Switch to Secure Mode or enter a payload like `admin' --` in Vulnerable Mode "
                    "to observe how concatenation fails under adversarial input."
                ),
            }

        return {
            "verdict": "Authentication Rejected",
            "severity": "neutral",
            "headline": "No database record satisfied the resulting `WHERE` predicate.",
            "details": [
                "SQLite executed the concatenated SQL statement above, and zero rows matched both conditions.",
                (
                    "Although SQL metacharacters were present, the resulting boolean expression did not evaluate to `TRUE` for any row."
                    if sqli_detected
                    else "Standard text input stayed inside the single-quoted literals on this attempt, but the underlying string concatenation remains vulnerable."
                ),
            ],
            "comparison_note": (
                "Compare the concatenated SQL string above with Secure Mode's `?` placeholders."
            ),
        }

    # SECURE MODE ANALYSIS
    vuln_probe = vulnerable_login(username, password)
    would_bypass = vuln_probe["authenticated"] and not result["authenticated"]
    would_error = vuln_probe["error"] is not None

    if would_bypass or would_error or (sqli_detected and not result["authenticated"]):
        impact_msg = (
            f"In Vulnerable Mode, this exact input would have bypassed authentication as `{vuln_probe['user']['username']}`!"
            if would_bypass
            else (
                "In Vulnerable Mode, this exact input would have broken the SQL string and triggered a `sqlite3` parser error!"
                if would_error
                else "Input contained SQL metacharacters/keywords that were neutralized via parameter binding."
            )
        )
        return {
            "verdict": "PROTECTED: SQL Injection Attempt Neutralized",
            "severity": "success",
            "headline": "Parameterized query treated the injected SQL syntax strictly as literal text.",
            "details": [
                "Step 1 (Compile): SQLite parsed `WHERE username = ? AND password = ?` into a fixed execution plan before seeing your input.",
                f"Step 2 (Bind): SQLite searched for a user whose literal username equals `{username}` — quotes, `OR`, and `--` had zero effect on SQL structure.",
                impact_msg,
            ],
            "comparison_note": (
                "Switch to Vulnerable Mode and submit the same input to see how string concatenation "
                "parses these characters as executable SQL commands."
            ),
        }

    if result["authenticated"]:
        return {
            "verdict": "SECURE: Valid Credentials Verified Safely",
            "severity": "success",
            "headline": f"Authenticated `{result['user']['username']}` using parameterized SQL bindings.",
            "details": [
                "The SQL structure remained immutable with `?` placeholders while credentials were bound safely as scalar values.",
                "Production Note: Real deployments combine parameterized SQL with password hashing (Argon2id or bcrypt) so plaintext passwords are never stored.",
            ],
            "comparison_note": "Both normal logins and malicious payloads execute safely without risking AST manipulation.",
        }

    return {
        "verdict": "SECURE: Invalid Credentials Safely Rejected",
        "severity": "neutral",
        "headline": "No user matched the bound parameter values.",
        "details": [
            "SQLite compiled the static `SELECT` statement first and safely compared `username` and `password` as bound values.",
            "Zero rows matched; authentication failed cleanly without exposing internal query details.",
        ],
        "comparison_note": "Try entering an injection payload such as `admin' --` here in Secure Mode to verify defense.",
    }


def analyze_search(search_term: str, mode: str, result: dict) -> dict:
    """Produce a clear, accurate pedagogical explanation of employee search execution."""
    sqli_detected = contains_sqli_syntax(search_term)

    if mode == "vulnerable":
        if result["error"]:
            return {
                "verdict": "SQL Syntax Error (Injection Vector Confirmed)",
                "severity": "warning",
                "headline": "Input broke out of the `LIKE '%...%'` literal and caused a SQL parser failure.",
                "details": [
                    "An unescaped quote or incomplete `UNION SELECT` clause invalidated the SQL statement grammar (for example, mismatched quote delimiters or wrong column count in a `UNION`).",
                    "Note: The `employees` query projects 6 columns (`emp_code, full_name, department, title, clearance_level, salary`). Any `UNION SELECT` must also project 6 columns.",
                    "Returning raw `sqlite3` error strings leaks query structure directly to an attacker.",
                ],
                "comparison_note": (
                    "In Secure Mode, `LIKE ?` binds `%{search_term}%` safely as data — "
                    "never causing a SQL syntax error."
                ),
            }

        rows = result["rows"]
        leaked_confidential = [
            r for r in rows if str(r.get("emp_code", "")) in CONFIDENTIAL_CODES
        ]
        leaked_cross_table = [
            r for r in rows if str(r.get("emp_code", "")) not in KNOWN_EMP_CODES
        ]

        if leaked_cross_table:
            return {
                "verdict": "CRITICAL: Cross-Table Exfiltration (`UNION SELECT`)",
                "severity": "danger",
                "headline": f"Injected `UNION SELECT` extracted {len(leaked_cross_table)} unauthorized row(s) from outside the employee directory!",
                "details": [
                    "Your input closed the `LIKE '%...'` string literal early and appended a second `SELECT` query using the `UNION` operator.",
                    "Because the injected `SELECT` matched the 6-column structure of the original query, SQLite merged records from another table (such as `users`) directly into the HTTP response.",
                    "Trailing characters (`%'`) were neutralized using `--`, preventing a syntax error.",
                ],
                "comparison_note": (
                    "In Secure Mode, `UNION SELECT` cannot execute because `?` can only supply a scalar string pattern to `LIKE`, never append a new query clause."
                ),
            }

        if leaked_confidential:
            return {
                "verdict": "CRITICAL: Access-Control Filter Bypassed",
                "severity": "danger",
                "headline": f"Boolean injection bypassed `is_confidential = 0` and exposed {len(leaked_confidential)} restricted record(s)!",
                "details": [
                    "The original query restricts results to public staff via `WHERE is_confidential = 0 AND full_name LIKE '%...%'`.",
                    "In SQL, `AND` has higher operator precedence than `OR`. Injecting `' OR 1=1 --` transformed the predicate into `(is_confidential = 0 AND full_name LIKE '%') OR 1=1`.",
                    "Because `1=1` evaluates to `TRUE` for every row in `employees`, Executive Board and Covert Red Team records (`is_confidential = 1`) were returned alongside internal salaries.",
                ],
                "comparison_note": (
                    "In Secure Mode, `WHERE is_confidential = 0 AND full_name LIKE ?` locks the AST so `is_confidential = 0` can never be overridden."
                ),
            }

        return {
            "verdict": "Standard Directory Results (Unsafe Concatenation)",
            "severity": "info" if not sqli_detected else "neutral",
            "headline": f"Returned {result['row_count']} public directory record(s) (`is_confidential = 0`).",
            "details": [
                "Confidential executive and red-team records (`is_confidential = 1`) remained hidden on this query.",
                "However, because `search_term` was concatenated directly inside `LIKE '%...%'`, an attacker can break out with `'` to override `is_confidential = 0` or `UNION` another table.",
            ],
            "comparison_note": "Try `' OR 1=1 --` in Vulnerable Mode, then repeat it in Secure Mode.",
        }

    # SECURE MODE ANALYSIS
    vuln_probe = vulnerable_employee_search(search_term)
    vuln_rows = vuln_probe["rows"]
    vuln_leaked = len(vuln_rows) > result["row_count"] or any(
        str(r.get("emp_code", "")) not in KNOWN_EMP_CODES
        or str(r.get("emp_code", "")) in CONFIDENTIAL_CODES
        for r in vuln_rows
    )

    if vuln_leaked or vuln_probe["error"] or sqli_detected:
        if vuln_probe["error"]:
            contrast = "In Vulnerable Mode, this exact input would have broken the SQL string and triggered a database error."
        elif vuln_leaked:
            contrast = f"In Vulnerable Mode, this exact payload would have leaked {len(vuln_rows)} records (including restricted/cross-table data)!"
        else:
            contrast = "SQL keywords and quotes were bound strictly as literal search characters."

        return {
            "verdict": "PROTECTED: Malicious Search Payload Neutralized",
            "severity": "success",
            "headline": "Parameterized `LIKE ?` bound your input as plain text; `is_confidential = 0` stayed enforced.",
            "details": [
                "SQLite compiled `WHERE is_confidential = 0 AND full_name LIKE ?` into an immutable syntax tree prior to binding.",
                f"The bound value `%{search_term[:120]}%` was matched literally against employee names — returning {result['row_count']} rows.",
                contrast,
            ],
            "comparison_note": "Switch to Vulnerable Mode and run the exact same search to witness the difference.",
        }

    return {
        "verdict": "SECURE: Parameterized Directory Search",
        "severity": "success",
        "headline": f"Safely retrieved {result['row_count']} authorized employee record(s).",
        "details": [
            "The search term was wrapped in `%...%` in Python and passed via a `?` placeholder tuple `(like_param,)`.",
            "Both the `is_confidential = 0` access control filter and the table scope (`employees`) are structurally locked.",
        ],
        "comparison_note": "Parameterized queries preserve exact intended behavior for normal searches while eliminating SQL Injection.",
    }


@app.route("/")
@app.route("/login")
@app.route("/employees")
@app.route("/attacks")
@app.route("/comparison")
def index():
    path_to_view = {
        "/": "overview",
        "/login": "login",
        "/employees": "employees",
        "/attacks": "attacks",
        "/comparison": "comparison",
    }
    initial_view = path_to_view.get(request.path, "overview")
    return render_template("index.html", initial_view=initial_view)


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "vulnerable").lower()
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))

    if mode == "secure":
        result = secure_login(username, password)
        counterpart_sql = (
            "SELECT id, username, full_name, role, clearance, email\n"
            "FROM users\n"
            f"WHERE username = '{username}' AND password = '{password}';"
        )
    else:
        mode = "vulnerable"
        result = vulnerable_login(username, password)
        counterpart_sql = (
            "SELECT id, username, full_name, role, clearance, email\n"
            "FROM users\n"
            "WHERE username = ? AND password = ?;\n"
            f"-- Bound Params: ({username!r}, {password!r})"
        )

    analysis = analyze_login(username, password, mode, result)

    return jsonify(
        {
            "endpoint": "login",
            "inputs": {"username": username, "password": password},
            "result": result,
            "analysis": analysis,
            "counterpart_sql": counterpart_sql,
        }
    )


@app.route("/api/employees/search", methods=["POST"])
def api_employee_search():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "vulnerable").lower()
    search_term = str(data.get("query", ""))

    if mode == "secure":
        result = secure_employee_search(search_term)
        counterpart_sql = (
            "SELECT emp_code, full_name, department, title, clearance_level, salary\n"
            "FROM employees\n"
            f"WHERE is_confidential = 0 AND full_name LIKE '%{search_term}%';"
        )
    else:
        mode = "vulnerable"
        result = vulnerable_employee_search(search_term)
        counterpart_sql = (
            "SELECT emp_code, full_name, department, title, clearance_level, salary\n"
            "FROM employees\n"
            "WHERE is_confidential = 0 AND full_name LIKE ?;\n"
            f"-- Bound Params: ({f'%{search_term[:120]}%'!r},)"
        )

    # Tag each returned row with classification metadata for clear visual presentation
    annotated_rows = []
    for row in result["rows"]:
        code = str(row.get("emp_code", ""))
        if code not in KNOWN_EMP_CODES:
            classification = "exfiltrated"
        elif code in CONFIDENTIAL_CODES:
            classification = "confidential"
        else:
            classification = "public"
        enriched = dict(row)
        enriched["_classification"] = classification
        annotated_rows.append(enriched)

    result["rows"] = annotated_rows
    analysis = analyze_search(search_term, mode, result)

    return jsonify(
        {
            "endpoint": "employee_search",
            "inputs": {"query": search_term},
            "result": result,
            "analysis": analysis,
            "counterpart_sql": counterpart_sql,
        }
    )


@app.route("/api/reset-db", methods=["POST"])
def api_reset_db():
    init_db(force_reset=True)
    return jsonify(
        {
            "status": "ok",
            "message": "SQLite database reset to initial fictional seed state (5 users, 8 employees).",
        }
    )


if __name__ == "__main__":
    init_db()
    if HOST not in ("127.0.0.1", "localhost"):
        raise RuntimeError(
            "SECURITY BLOCK: SQLi Playground contains deliberate vulnerabilities "
            "and must NEVER be bound outside localhost (127.0.0.1)."
        )
    print("=" * 68)
    print("  SQLi Playground — University Cybersecurity Demonstration Lab")
    print(f"  Local URL : http://{HOST}:{PORT}")
    print("  Safety    : Bound strictly to loopback (127.0.0.1) — local only")
    print("=" * 68)
    app.run(host=HOST, port=PORT, debug=False)
