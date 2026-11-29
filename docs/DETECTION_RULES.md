# Security Detection Rules & Taxonomy

LogsTracker employs **deterministic, explainable heuristic rules** to identify suspicious patterns in parsed log streams. Every detection rule produces an evidentiary trail linking directly to raw log lines.

> [!IMPORTANT]
> **CONSERVATIVE THREAT TAXONOMY**
> In compliance with professional cybersecurity reporting standards, LogsTracker labels findings as **"Suspicious Patterns"** or **"Pattern Anomalies"**. It never claims an active compromise or confirmed breach without conclusive operational corroboration.

---

## Detection Catalog

### 1. `RULE_AUTH_BRUTE_FORCE_PATTERN`
- **Category**: Identity & Access Control
- **Severity**: `HIGH`
- **Logic**: Detects $\ge 5$ failed authentication attempts (`Failed password`, `authentication failure`) originating from the same source IP within a rolling 300-second window.
- **Evidence Attached**: Source IP address, targeted username(s), total failure count, and exact line numbers.

---

### 2. `RULE_WEB_PATH_TRAVERSAL`
- **Category**: Web Application Security
- **Severity**: `HIGH`
- **Logic**: Detects HTTP requests containing directory traversal sequences (`../`, `..\\`, `%2e%2e%2f`) or sensitive system file probes (`/etc/passwd`, `/etc/shadow`, `win.ini`, `.env`, `.git/config`).
- **Evidence Attached**: Client IP, HTTP method, target URI, HTTP status code, and line numbers.

---

### 3. `RULE_SUSPICIOUS_SCANNER`
- **Category**: Automated Reconnaissance
- **Severity**: `MEDIUM`
- **Logic**: Detects requests originating from known security scanning tools identified via User-Agent strings (e.g., `nikto`, `sqlmap`, `masscan`, `acunetix`, `nmap`) or $\ge 15$ HTTP 404 responses from a single IP.
- **Evidence Attached**: Source IP, User-Agent header, sample requested paths, and line numbers.

---

### 4. `RULE_RAPID_ERROR_BURST`
- **Category**: Operational Reliability & Availability
- **Severity**: `MEDIUM`
- **Logic**: Detects a sudden surge of $\ge 20$ `ERROR` or `CRITICAL` log events within a 60-second window.
- **Evidence Attached**: Impacted services/loggers, start/end timestamps, error rate per second, and line numbers.
