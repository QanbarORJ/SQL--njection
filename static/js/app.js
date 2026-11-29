/**
 * SQLi Playground — Frontend Controller & Real-Time SQL Query Visualizer
 * Pure Vanilla JavaScript (Zero external dependencies; XSS-safe DOM rendering)
 */

(function () {
    "use strict";

    const VIEW_PATHS = {
        overview: "/",
        login: "/login",
        employees: "/employees",
        attacks: "/attacks",
        comparison: "/comparison",
    };

    const SQLI_TOKEN_REGEX = /('|--|\/\*|\*\/|;|\bOR\b|\bUNION\b|\bSELECT\b|\bAND\b\s+\d+\s*=\s*\d+)/i;

    const state = {
        mode: "vulnerable", // "vulnerable" | "secure"
        currentView: document.body.dataset.initialView || "overview",
        labTarget: "login", // "login" | "search"
        employeesLoadedOnce: false,
    };

    /* ======================================================================
       Utility Helpers (HTML Escaping & SQL Token Highlighting)
       ====================================================================== */
    function escapeHtml(str) {
        return String(str ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function formatInlineCode(text) {
        // Safely escape text first, then render backtick-wrapped code spans
        const escaped = escapeHtml(text);
        return escaped.replace(/`([^`]+)`/g, "<code>$1</code>");
    }

    function hasSqliTokens(text) {
        return SQLI_TOKEN_REGEX.test(String(text || ""));
    }

    /**
     * Checks if user input inside a single-quoted SQL literal breaks out of the
     * quote context and starts a `--` SQL line comment. Returns index of `--`
     * within `rawInput` if active comment truncation occurs, else -1.
     */
    function findActiveCommentIndex(rawInput) {
        const str = String(rawInput || "");
        let inString = true; // Starts inside '...'
        for (let i = 0; i < str.length; i++) {
            if (str[i] === "'") {
                // SQLite escapes single quotes by doubling them: ''
                if (inString && str[i + 1] === "'") {
                    i++;
                    continue;
                }
                inString = !inString;
            } else if (!inString && str[i] === "-" && str[i + 1] === "-") {
                return i;
            }
        }
        return -1;
    }

    function formatCurrencyOrText(val) {
        if (typeof val === "number") {
            return "$" + val.toLocaleString("en-US");
        }
        const num = Number(val);
        if (!Number.isNaN(num) && String(val).trim() !== "" && /^\d+$/.test(String(val))) {
            return "$" + num.toLocaleString("en-US");
        }
        return escapeHtml(val);
    }

    let toastTimer = null;
    function showToast(message) {
        const toast = document.getElementById("toast");
        if (!toast) return;
        toast.textContent = message;
        toast.classList.remove("hidden");
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => {
            toast.classList.add("hidden");
        }, 2800);
    }

    /* ======================================================================
       SQL Statement Visual Formatter (Vulnerable vs Secure)
       ====================================================================== */
    function buildLoginSqlHtml(username, password, mode) {
        if (mode === "secure") {
            return (
                `<span class="sql-kw">SELECT</span> id, username, full_name, role, clearance, email\n` +
                `<span class="sql-kw">FROM</span> users\n` +
                `<span class="sql-kw">WHERE</span> username = <span class="sql-placeholder">?</span> ` +
                `<span class="sql-kw">AND</span> password = <span class="sql-placeholder">?</span>;`
            );
        }

        const userHasSqli = hasSqliTokens(username);
        const passHasSqli = hasSqliTokens(password);
        const userClass = userHasSqli ? "sql-injected" : "sql-injected-safe";
        const passClass = passHasSqli ? "sql-injected" : "sql-injected-safe";

        const userCommentIdx = findActiveCommentIndex(username);
        if (userCommentIdx !== -1) {
            const activePart = username.slice(0, userCommentIdx);
            const commentPart = username.slice(userCommentIdx);
            return (
                `<span class="sql-kw">SELECT</span> id, username, full_name, role, clearance, email\n` +
                `<span class="sql-kw">FROM</span> users\n` +
                `<span class="sql-kw">WHERE</span> username = '<span class="${userClass}">${escapeHtml(activePart)}</span>` +
                `<span class="sql-commented">${escapeHtml(commentPart)}' AND password = '${escapeHtml(password)}';</span>`
            );
        }

        const passCommentIdx = findActiveCommentIndex(password);
        if (passCommentIdx !== -1) {
            const activePass = password.slice(0, passCommentIdx);
            const commentPass = password.slice(passCommentIdx);
            return (
                `<span class="sql-kw">SELECT</span> id, username, full_name, role, clearance, email\n` +
                `<span class="sql-kw">FROM</span> users\n` +
                `<span class="sql-kw">WHERE</span> username = '<span class="${userClass}">${escapeHtml(username)}</span>' ` +
                `<span class="sql-kw">AND</span> password = '<span class="${passClass}">${escapeHtml(activePass)}</span>` +
                `<span class="sql-commented">${escapeHtml(commentPass)}';</span>`
            );
        }

        return (
            `<span class="sql-kw">SELECT</span> id, username, full_name, role, clearance, email\n` +
            `<span class="sql-kw">FROM</span> users\n` +
            `<span class="sql-kw">WHERE</span> username = '<span class="${userClass}">${escapeHtml(username)}</span>' ` +
            `<span class="sql-kw">AND</span> password = '<span class="${passClass}">${escapeHtml(password)}</span>';`
        );
    }

    function buildSearchSqlHtml(query, mode) {
        if (mode === "secure") {
            return (
                `<span class="sql-kw">SELECT</span> emp_code, full_name, department, title, clearance_level, salary\n` +
                `<span class="sql-kw">FROM</span> employees\n` +
                `<span class="sql-kw">WHERE</span> is_confidential = 0 <span class="sql-kw">AND</span> full_name <span class="sql-kw">LIKE</span> <span class="sql-placeholder">?</span>;`
            );
        }

        const qHasSqli = hasSqliTokens(query);
        const qClass = qHasSqli ? "sql-injected" : "sql-injected-safe";
        const commentIdx = findActiveCommentIndex(query);

        if (commentIdx !== -1) {
            const activePart = query.slice(0, commentIdx);
            const commentPart = query.slice(commentIdx);
            return (
                `<span class="sql-kw">SELECT</span> emp_code, full_name, department, title, clearance_level, salary\n` +
                `<span class="sql-kw">FROM</span> employees\n` +
                `<span class="sql-kw">WHERE</span> is_confidential = 0 <span class="sql-kw">AND</span> full_name <span class="sql-kw">LIKE</span> '%<span class="${qClass}">${escapeHtml(activePart)}</span>` +
                `<span class="sql-commented">${escapeHtml(commentPart)}%';</span>`
            );
        }

        return (
            `<span class="sql-kw">SELECT</span> emp_code, full_name, department, title, clearance_level, salary\n` +
            `<span class="sql-kw">FROM</span> employees\n` +
            `<span class="sql-kw">WHERE</span> is_confidential = 0 <span class="sql-kw">AND</span> full_name <span class="sql-kw">LIKE</span> '%<span class="${qClass}">${escapeHtml(query)}</span>%';`
        );
    }

    function buildCounterpartLoginText(username, password, activeMode) {
        if (activeMode === "vulnerable") {
            return (
                `SELECT id, username, full_name, role, clearance, email\n` +
                `FROM users\n` +
                `WHERE username = ? AND password = ?;\n` +
                `-- Bound Tuple: (${JSON.stringify(username)}, ${JSON.stringify(password)})`
            );
        }
        return (
            `SELECT id, username, full_name, role, clearance, email\n` +
            `FROM users\n` +
            `WHERE username = '${username}' AND password = '${password}';`
        );
    }

    function buildCounterpartSearchText(query, activeMode) {
        if (activeMode === "vulnerable") {
            return (
                `SELECT emp_code, full_name, department, title, clearance_level, salary\n` +
                `FROM employees\n` +
                `WHERE is_confidential = 0 AND full_name LIKE ?;\n` +
                `-- Bound Tuple: (${JSON.stringify("%" + query.slice(0, 120) + "%")},)`
            );
        }
        return (
            `SELECT emp_code, full_name, department, title, clearance_level, salary\n` +
            `FROM employees\n` +
            `WHERE is_confidential = 0 AND full_name LIKE '%${query}%';`
        );
    }

    function renderBoundParamsHtml(paramsList) {
        if (!paramsList || !paramsList.length) return "";
        const rows = paramsList
            .map(
                (p) =>
                    `<div class="bound-param-row">param[${p.index}] (${escapeHtml(p.name)}) = <strong>${escapeHtml(JSON.stringify(p.value))}</strong></div>`
            )
            .join("");
        return `<div class="bound-params-title">Bound Parameter Values (Isolated from SQL Parser)</div>${rows}`;
    }

    function renderExplanationHtml(analysis) {
        const bullets = (analysis.details || [])
            .map((item) => `<li>${formatInlineCode(item)}</li>`)
            .join("");
        const compare = analysis.comparison_note
            ? `<p class="exp-compare">${formatInlineCode(analysis.comparison_note)}</p>`
            : "";

        return (
            `<div class="exp-verdict">${escapeHtml(analysis.verdict)}</div>` +
            `<p class="exp-headline">${formatInlineCode(analysis.headline)}</p>` +
            (bullets ? `<ul class="exp-list">${bullets}</ul>` : "") +
            compare
        );
    }

    /* ======================================================================
       Navigation & Mode State Synchronization
       ====================================================================== */
    function navigateTo(viewName, pushHistory = true) {
        if (!VIEW_PATHS[viewName]) viewName = "overview";
        state.currentView = viewName;

        document.querySelectorAll(".view-section").forEach((sec) => {
            sec.classList.toggle("active", sec.id === `view-${viewName}`);
        });

        document.querySelectorAll(".nav-link").forEach((btn) => {
            btn.classList.toggle("active", btn.dataset.nav === viewName);
        });

        if (pushHistory && window.location.pathname !== VIEW_PATHS[viewName]) {
            window.history.pushState({ view: viewName }, "", VIEW_PATHS[viewName]);
        }

        // Auto-load public employee list once when user visits Employee Search
        if (viewName === "employees" && !state.employeesLoadedOnce) {
            state.employeesLoadedOnce = true;
            executeEmployeeSearch("");
        }

        window.scrollTo({ top: 0, behavior: "instant" });
    }

    function setMode(newMode) {
        state.mode = newMode === "secure" ? "secure" : "vulnerable";
        const isSecure = state.mode === "secure";
        document.body.dataset.mode = state.mode;

        // Update all mode toggle buttons
        document.querySelectorAll("[data-set-mode]").forEach((el) => {
            if (el.classList.contains("mode-select-card")) return;
            const target = el.dataset.setMode;
            el.classList.remove("active-vulnerable", "active-secure");
            if (target === state.mode) {
                el.classList.add(isSecure ? "active-secure" : "active-vulnerable");
            }
        });

        // Update Overview mode cards
        const cardVuln = document.getElementById("card-mode-vulnerable");
        const cardSec = document.getElementById("card-mode-secure");
        const indVuln = document.getElementById("ind-vulnerable");
        const indSec = document.getElementById("ind-secure");
        if (cardVuln && cardSec) {
            cardVuln.classList.toggle("selected-vulnerable", !isSecure);
            cardSec.classList.toggle("selected-secure", isSecure);
            indVuln.textContent = !isSecure ? "Currently Selected" : "Click to Activate";
            indSec.textContent = isSecure ? "Currently Selected" : "Click to Activate";
        }

        // Update Global Banner
        const banner = document.getElementById("global-mode-banner");
        const bannerName = document.getElementById("banner-mode-name");
        const bannerDesc = document.getElementById("banner-mode-desc");
        const bannerBtn = document.getElementById("banner-toggle-btn");
        banner.className = isSecure ? "mode-banner banner-secure" : "mode-banner banner-vulnerable";
        bannerName.textContent = isSecure ? "SECURE MODE ACTIVE" : "VULNERABLE MODE ACTIVE";
        bannerDesc.textContent = isSecure
            ? "Queries use parameterized `?` placeholders (`cursor.execute(sql, params)`). SQL structure is locked prior to binding."
            : "Queries use raw Python f-string concatenation (`WHERE username = '...'`). Untrusted input can alter SQL logic.";
        bannerBtn.innerHTML = isSecure
            ? "Switch to Vulnerable Mode &rarr;"
            : "Switch to Secure Mode &rarr;";

        // Update inline mode badges across cards
        document.querySelectorAll("[data-mode-tag]").forEach((tag) => {
            tag.textContent = isSecure ? "SECURE (PARAMETERIZED)" : "VULNERABLE (CONCATENATED)";
            tag.className = isSecure ? "mode-tag mode-tag-secure" : "mode-tag mode-tag-vulnerable";
        });

        // Update Counterpart drawer labels
        document.querySelectorAll("[data-counterpart-label]").forEach((lbl) => {
            lbl.textContent = isSecure
                ? "Vulnerable Concatenated SQL"
                : "Secure Parameterized SQL";
        });

        // Refresh all live SQL previews immediately
        refreshLoginPreview();
        refreshEmployeePreview();
        refreshLabPreview();
    }

    /* ======================================================================
       Live Previews (Update Visualizer as User Types)
       ====================================================================== */
    function updateMethodBadge(el, mode) {
        if (mode === "secure") {
            el.textContent = "Parameterized Query (? Binding)";
            el.className = "pill pill-green";
        } else {
            el.textContent = "Unsafe String Concatenation";
            el.className = "pill pill-danger";
        }
    }

    function updateInputTokenFlag(el, combinedInput) {
        if (hasSqliTokens(combinedInput)) {
            el.textContent = "SQL Syntax Tokens Detected";
            el.className = "pill pill-warning";
        } else {
            el.textContent = "Plain Text Input";
            el.className = "pill pill-neutral";
        }
    }

    function refreshLoginPreview() {
        const username = document.getElementById("login-username").value;
        const password = document.getElementById("login-password").value;

        document.getElementById("login-vis-user-val").textContent = JSON.stringify(username);
        document.getElementById("login-vis-pass-val").textContent = JSON.stringify(password);
        updateInputTokenFlag(document.getElementById("login-input-flag"), `${username} ${password}`);
        updateMethodBadge(document.getElementById("login-sql-method"), state.mode);

        document.getElementById("login-vis-sql").innerHTML = buildLoginSqlHtml(
            username,
            password,
            state.mode
        );

        const paramsBox = document.getElementById("login-vis-params");
        if (state.mode === "secure") {
            paramsBox.classList.remove("hidden");
            paramsBox.innerHTML = renderBoundParamsHtml([
                { index: 1, name: "username", value: username },
                { index: 2, name: "password", value: password },
            ]);
        } else {
            paramsBox.classList.add("hidden");
        }

        document.getElementById("login-vis-counterpart").textContent = buildCounterpartLoginText(
            username,
            password,
            state.mode
        );
        document.getElementById("login-vis-time").textContent = "Live Preview";
    }

    function refreshEmployeePreview() {
        const query = document.getElementById("employee-query").value;

        document.getElementById("emp-vis-query-val").textContent = JSON.stringify(query);
        updateInputTokenFlag(document.getElementById("emp-input-flag"), query);
        updateMethodBadge(document.getElementById("emp-sql-method"), state.mode);

        document.getElementById("emp-vis-sql").innerHTML = buildSearchSqlHtml(query, state.mode);

        const paramsBox = document.getElementById("emp-vis-params");
        if (state.mode === "secure") {
            paramsBox.classList.remove("hidden");
            paramsBox.innerHTML = renderBoundParamsHtml([
                { index: 1, name: "full_name LIKE", value: `%${query.slice(0, 120)}%` },
            ]);
        } else {
            paramsBox.classList.add("hidden");
        }

        document.getElementById("emp-vis-counterpart").textContent = buildCounterpartSearchText(
            query,
            state.mode
        );
        document.getElementById("emp-vis-time").textContent = "Live Preview";
    }

    function refreshLabPreview() {
        const inputsBox = document.getElementById("lab-vis-inputs");
        const paramsBox = document.getElementById("lab-vis-params");
        updateMethodBadge(document.getElementById("lab-sql-method"), state.mode);

        if (state.labTarget === "login") {
            const u = document.getElementById("lab-username").value;
            const p = document.getElementById("lab-password").value;
            inputsBox.innerHTML =
                `<div class="vis-kv"><span class="kv-key">username:</span> <code>${escapeHtml(JSON.stringify(u))}</code></div>` +
                `<div class="vis-kv"><span class="kv-key">password:</span> <code>${escapeHtml(JSON.stringify(p))}</code></div>`;
            updateInputTokenFlag(document.getElementById("lab-input-flag"), `${u} ${p}`);
            document.getElementById("lab-vis-sql").innerHTML = buildLoginSqlHtml(u, p, state.mode);

            if (state.mode === "secure") {
                paramsBox.classList.remove("hidden");
                paramsBox.innerHTML = renderBoundParamsHtml([
                    { index: 1, name: "username", value: u },
                    { index: 2, name: "password", value: p },
                ]);
            } else {
                paramsBox.classList.add("hidden");
            }
            document.getElementById("lab-vis-counterpart").textContent = buildCounterpartLoginText(
                u,
                p,
                state.mode
            );
        } else {
            const q = document.getElementById("lab-query").value;
            inputsBox.innerHTML = `<div class="vis-kv"><span class="kv-key">search_term:</span> <code>${escapeHtml(JSON.stringify(q))}</code></div>`;
            updateInputTokenFlag(document.getElementById("lab-input-flag"), q);
            document.getElementById("lab-vis-sql").innerHTML = buildSearchSqlHtml(q, state.mode);

            if (state.mode === "secure") {
                paramsBox.classList.remove("hidden");
                paramsBox.innerHTML = renderBoundParamsHtml([
                    { index: 1, name: "full_name LIKE", value: `%${q.slice(0, 120)}%` },
                ]);
            } else {
                paramsBox.classList.add("hidden");
            }
            document.getElementById("lab-vis-counterpart").textContent = buildCounterpartSearchText(
                q,
                state.mode
            );
        }
        document.getElementById("lab-vis-time").textContent = "Live Preview";
    }

    /* ======================================================================
       Backend Execution & Result Rendering
       ====================================================================== */
    function renderLoginSessionOutcome(containerEl, badgeEl, result, analysis) {
        if (result.error) {
            badgeEl.textContent = "SQL PARSER ERROR";
            badgeEl.className = "badge badge-warning";
            containerEl.className = "";
            containerEl.innerHTML =
                `<div class="session-profile bypassed">` +
                `<strong>Database Execution Exception</strong>` +
                `<p class="muted" style="margin-top:0.35rem;margin-bottom:0;"><code>${escapeHtml(result.error)}</code></p>` +
                `</div>`;
            return;
        }

        if (result.authenticated && result.user) {
            const isBypass = analysis.severity === "danger";
            badgeEl.textContent = isBypass ? "BYPASS AUTHENTICATED" : "AUTHENTICATED";
            badgeEl.className = isBypass ? "badge badge-danger" : "badge badge-success";
            const u = result.user;
            containerEl.className = "";
            containerEl.innerHTML =
                `<div class="session-profile ${isBypass ? "bypassed" : "legit"}">` +
                `<div><strong>Session Established: ${escapeHtml(u.full_name)}</strong> ` +
                `${isBypass ? '<span class="row-flag flag-exfiltrated">SQLi BYPASS</span>' : ""}</div>` +
                `<div class="profile-grid">` +
                `<div class="profile-item"><span>Username</span><strong>${escapeHtml(u.username)}</strong></div>` +
                `<div class="profile-item"><span>Role</span><strong>${escapeHtml(u.role)}</strong></div>` +
                `<div class="profile-item"><span>Clearance</span><strong>${escapeHtml(u.clearance)}</strong></div>` +
                `<div class="profile-item"><span>Email</span><strong>${escapeHtml(u.email)}</strong></div>` +
                `</div></div>`;
            return;
        }

        badgeEl.textContent = "ACCESS DENIED";
        badgeEl.className = analysis.severity === "success" ? "badge badge-success" : "badge badge-neutral";
        containerEl.className = "outcome-empty";
        containerEl.textContent =
            state.mode === "secure" && analysis.severity === "success"
                ? "Access Denied: Parameterized query rejected the payload; zero matching user records returned."
                : "Access Denied: Invalid username or password (0 rows returned).";
    }

    function buildEmployeeRowsHtml(rows) {
        if (!rows || rows.length === 0) {
            return `<tr><td colspan="6" class="empty-cell">No matching records returned (0 rows).</td></tr>`;
        }
        return rows
            .map((r) => {
                const cls = r._classification;
                let rowClass = "";
                let flagBadge = "";
                if (cls === "exfiltrated") {
                    rowClass = "row-exfiltrated";
                    flagBadge = `<span class="row-flag flag-exfiltrated">EXFILTRATED</span>`;
                } else if (cls === "confidential") {
                    rowClass = "row-confidential";
                    flagBadge = `<span class="row-flag flag-confidential">CONFIDENTIAL</span>`;
                }
                return (
                    `<tr class="${rowClass}">` +
                    `<td><code>${escapeHtml(r.emp_code)}</code>${flagBadge}</td>` +
                    `<td>${escapeHtml(r.full_name)}</td>` +
                    `<td>${escapeHtml(r.department)}</td>` +
                    `<td>${escapeHtml(r.title)}</td>` +
                    `<td><code>${escapeHtml(r.clearance_level)}</code></td>` +
                    `<td><code>${formatCurrencyOrText(r.salary)}</code></td>` +
                    `</tr>`
                );
            })
            .join("");
    }

    async function executeLogin(username, password, targetUi = "main") {
        const res = await fetch("/api/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mode: state.mode, username, password }),
        });
        const data = await res.json();
        const { result, analysis, counterpart_sql } = data;

        const cleanUser = result.user ? result.user : null;
        const dbPayloadText = result.error
            ? result.error
            : cleanUser
            ? JSON.stringify(cleanUser, null, 2)
            : "0 rows returned (fetchone() -> None)";

        if (targetUi === "main") {
            renderLoginSessionOutcome(
                document.getElementById("login-outcome-body"),
                document.getElementById("login-status-badge"),
                result,
                analysis
            );
            document.getElementById("login-vis-time").textContent = `Executed in ${result.elapsed_ms} ms`;
            document.getElementById("login-db-meta").textContent = result.error
                ? "Exception raised"
                : result.authenticated
                ? "1 row matched"
                : "0 rows matched";

            const dbBox = document.getElementById("login-vis-db");
            dbBox.textContent = dbPayloadText;
            dbBox.classList.toggle("db-error", Boolean(result.error));

            const expBox = document.getElementById("login-vis-explanation");
            expBox.className = `explanation-box severity-${analysis.severity}`;
            expBox.innerHTML = renderExplanationHtml(analysis);

            document.getElementById("login-vis-counterpart").textContent = counterpart_sql;
        } else {
            renderLoginSessionOutcome(
                document.getElementById("lab-output-container"),
                document.getElementById("lab-result-badge"),
                result,
                analysis
            );
            document.getElementById("lab-vis-time").textContent = `Executed in ${result.elapsed_ms} ms`;
            document.getElementById("lab-db-meta").textContent = result.error
                ? "Exception raised"
                : result.authenticated
                ? "1 row matched"
                : "0 rows matched";

            const dbBox = document.getElementById("lab-vis-db");
            dbBox.textContent = dbPayloadText;
            dbBox.classList.toggle("db-error", Boolean(result.error));

            const expBox = document.getElementById("lab-vis-explanation");
            expBox.className = `explanation-box severity-${analysis.severity}`;
            expBox.innerHTML = renderExplanationHtml(analysis);

            document.getElementById("lab-vis-counterpart").textContent = counterpart_sql;
        }
    }

    async function executeEmployeeSearch(query, targetUi = "main") {
        const res = await fetch("/api/employees/search", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mode: state.mode, query }),
        });
        const data = await res.json();
        const { result, analysis, counterpart_sql } = data;

        const cleanRows = (result.rows || []).map((r) => {
            const copy = Object.assign({}, r);
            delete copy._classification;
            return copy;
        });

        const dbPayloadText = result.error
            ? result.error
            : cleanRows.length
            ? JSON.stringify(cleanRows, null, 2)
            : "[] (0 rows returned)";

        const leakedCount = (result.rows || []).filter(
            (r) => r._classification === "confidential" || r._classification === "exfiltrated"
        ).length;

        if (targetUi === "main") {
            const countBadge = document.getElementById("employee-count-badge");
            countBadge.textContent = result.error ? "SQL ERROR" : `${result.row_count} ROWS`;
            countBadge.className = result.error
                ? "badge badge-warning"
                : leakedCount > 0
                ? "badge badge-danger"
                : "badge badge-success";

            const leakBanner = document.getElementById("employee-leak-alert");
            if (leakedCount > 0) {
                leakBanner.classList.remove("hidden");
                leakBanner.textContent = `UNAUTHORIZED DATA EXPOSURE: ${leakedCount} restricted or cross-table record(s) leaked via SQL Injection!`;
            } else {
                leakBanner.classList.add("hidden");
            }

            const tbody = document.getElementById("employee-results-tbody");
            tbody.innerHTML = result.error
                ? `<tr><td colspan="6" class="empty-cell"><code>${escapeHtml(result.error)}</code></td></tr>`
                : buildEmployeeRowsHtml(result.rows);

            document.getElementById("emp-vis-time").textContent = `Executed in ${result.elapsed_ms} ms`;
            document.getElementById("emp-db-meta").textContent = result.error
                ? "Exception raised"
                : `${result.row_count} row(s) returned`;

            const dbBox = document.getElementById("emp-vis-db");
            dbBox.textContent = dbPayloadText;
            dbBox.classList.toggle("db-error", Boolean(result.error));

            const expBox = document.getElementById("emp-vis-explanation");
            expBox.className = `explanation-box severity-${analysis.severity}`;
            expBox.innerHTML = renderExplanationHtml(analysis);

            document.getElementById("emp-vis-counterpart").textContent = counterpart_sql;
        } else {
            const labBadge = document.getElementById("lab-result-badge");
            labBadge.textContent = result.error
                ? "SQL ERROR"
                : leakedCount > 0
                ? `${leakedCount} UNAUTHORIZED LEAKED`
                : `${result.row_count} AUTHORIZED ROWS`;
            labBadge.className = result.error
                ? "badge badge-warning"
                : leakedCount > 0
                ? "badge badge-danger"
                : "badge badge-success";

            const outContainer = document.getElementById("lab-output-container");
            outContainer.className = "";
            if (result.error) {
                outContainer.innerHTML =
                    `<div class="session-profile bypassed"><strong>Database Execution Exception</strong>` +
                    `<p class="muted" style="margin-top:0.35rem;margin-bottom:0;"><code>${escapeHtml(result.error)}</code></p></div>`;
            } else {
                outContainer.innerHTML =
                    `<div class="table-responsive"><table class="data-table">` +
                    `<thead><tr><th>Col 1</th><th>Col 2</th><th>Col 3</th><th>Col 4</th><th>Col 5</th><th>Col 6</th></tr></thead>` +
                    `<tbody>${buildEmployeeRowsHtml(result.rows)}</tbody></table></div>`;
            }

            document.getElementById("lab-vis-time").textContent = `Executed in ${result.elapsed_ms} ms`;
            document.getElementById("lab-db-meta").textContent = result.error
                ? "Exception raised"
                : `${result.row_count} row(s) returned`;

            const dbBox = document.getElementById("lab-vis-db");
            dbBox.textContent = dbPayloadText;
            dbBox.classList.toggle("db-error", Boolean(result.error));

            const expBox = document.getElementById("lab-vis-explanation");
            expBox.className = `explanation-box severity-${analysis.severity}`;
            expBox.innerHTML = renderExplanationHtml(analysis);

            document.getElementById("lab-vis-counterpart").textContent = counterpart_sql;
        }
    }

    /* ======================================================================
       Event Wiring & Initialization
       ====================================================================== */
    function initEvents() {
        // Navigation clicks
        document.querySelectorAll("[data-nav]").forEach((el) => {
            el.addEventListener("click", () => navigateTo(el.dataset.nav));
            el.addEventListener("keydown", (e) => {
                if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    navigateTo(el.dataset.nav);
                }
            });
        });

        window.addEventListener("popstate", () => {
            const path = window.location.pathname;
            const matched = Object.keys(VIEW_PATHS).find((k) => VIEW_PATHS[k] === path) || "overview";
            navigateTo(matched, false);
        });

        // Mode switcher clicks
        document.querySelectorAll("[data-set-mode]").forEach((el) => {
            el.addEventListener("click", () => {
                setMode(el.dataset.setMode);
                showToast(
                    state.mode === "secure"
                        ? "Switched to Secure Mode (Parameterized SQL)"
                        : "Switched to Vulnerable Mode (String Concatenation)"
                );
            });
            if (el.classList.contains("mode-select-card")) {
                el.addEventListener("keydown", (e) => {
                    if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setMode(el.dataset.setMode);
                    }
                });
            }
        });

        document.getElementById("banner-toggle-btn").addEventListener("click", () => {
            setMode(state.mode === "vulnerable" ? "secure" : "vulnerable");
        });

        // Reset DB button
        document.getElementById("reset-db-btn").addEventListener("click", async () => {
            const res = await fetch("/api/reset-db", { method: "POST" });
            const data = await res.json();
            showToast(data.message || "Database reset complete.");
            if (state.currentView === "employees") {
                executeEmployeeSearch(document.getElementById("employee-query").value);
            }
        });

        // Login form & live typing
        const loginForm = document.getElementById("login-form");
        const loginUser = document.getElementById("login-username");
        const loginPass = document.getElementById("login-password");

        loginUser.addEventListener("input", refreshLoginPreview);
        loginPass.addEventListener("input", refreshLoginPreview);

        loginForm.addEventListener("submit", (e) => {
            e.preventDefault();
            executeLogin(loginUser.value, loginPass.value, "main");
        });

        document.getElementById("login-clear-btn").addEventListener("click", () => {
            loginUser.value = "";
            loginPass.value = "";
            refreshLoginPreview();
        });

        // Employee Search form & live typing
        const empForm = document.getElementById("employee-search-form");
        const empQuery = document.getElementById("employee-query");

        empQuery.addEventListener("input", refreshEmployeePreview);

        empForm.addEventListener("submit", (e) => {
            e.preventDefault();
            executeEmployeeSearch(empQuery.value, "main");
        });

        document.getElementById("employee-clear-btn").addEventListener("click", () => {
            empQuery.value = "";
            refreshEmployeePreview();
            executeEmployeeSearch("", "main");
        });

        // Attack Demonstration Lab Target Tabs
        document.querySelectorAll("[data-lab-target]").forEach((tab) => {
            tab.addEventListener("click", () => {
                state.labTarget = tab.dataset.labTarget;
                document.querySelectorAll("[data-lab-target]").forEach((t) => {
                    t.classList.toggle("active", t.dataset.labTarget === state.labTarget);
                });
                document
                    .getElementById("lab-login-form")
                    .classList.toggle("hidden", state.labTarget !== "login");
                document
                    .getElementById("lab-search-form")
                    .classList.toggle("hidden", state.labTarget !== "search");
                refreshLabPreview();
            });
        });

        // Lab manual forms (strictly manual submission — never auto-executed)
        const labUser = document.getElementById("lab-username");
        const labPass = document.getElementById("lab-password");
        const labQuery = document.getElementById("lab-query");

        labUser.addEventListener("input", refreshLabPreview);
        labPass.addEventListener("input", refreshLabPreview);
        labQuery.addEventListener("input", refreshLabPreview);

        document.getElementById("lab-login-form").addEventListener("submit", (e) => {
            e.preventDefault();
            executeLogin(labUser.value, labPass.value, "lab");
        });

        document.getElementById("lab-search-form").addEventListener("submit", (e) => {
            e.preventDefault();
            executeEmployeeSearch(labQuery.value, "lab");
        });

        document.getElementById("lab-login-clear").addEventListener("click", () => {
            labUser.value = "";
            labPass.value = "";
            refreshLabPreview();
        });

        document.getElementById("lab-search-clear").addEventListener("click", () => {
            labQuery.value = "";
            refreshLabPreview();
        });

        // Copy-only reference snippet buttons (copies text to clipboard; user pastes/edits manually)
        document.querySelectorAll(".copy-btn").forEach((btn) => {
            btn.addEventListener("click", async () => {
                const payload = btn.dataset.copy || "";
                try {
                    await navigator.clipboard.writeText(payload);
                    showToast("Payload copied to clipboard — paste into the input field to test manually.");
                } catch {
                    showToast("Select and copy the payload text above to test manually.");
                }
            });
        });
    }

    // Boot
    initEvents();
    setMode("vulnerable");
    navigateTo(state.currentView, false);
})();
