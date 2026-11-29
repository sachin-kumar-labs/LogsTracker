# Synthetic Sample Log Fixtures

All log files contained within this directory are **100% synthetic test fixtures** created exclusively for local testing, automated integration tests, and portfolio demonstration of LogsTracker.

> [!NOTE]
> **SYNTHETIC DATA DISCLAIMER**
> - None of the records below originate from real organizations, production environments, or actual individuals.
> - All external IP addresses belong to RFC 5737 reserved documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 1918 private subnets (`192.168.0.0/16`, `10.0.0.0/8`).
> - Timestamps, usernames, process identifiers, and URLs are simulated patterns designed to exercise the parsing and security detection heuristics.

---

## Fixture Catalog

| Fixture File | Log Format | Primary Scenario Tested | Expected Detection |
| :--- | :--- | :--- | :--- |
| `auth_bruteforce_sample.log` | Linux Auth (`sshd`, `sudo`, `pam`) | Repeated SSH authentication failures against multiple accounts. | `RULE_AUTH_BRUTE_FORCE_PATTERN` |
| `nginx_web_scan_sample.log` | Nginx / Apache Combined Access | Automated vulnerability scanning (`nikto`, `sqlmap`, directory traversal `/etc/passwd`). | `RULE_WEB_PATH_TRAVERSAL`, `RULE_SUSPICIOUS_SCANNER` |
| `syslog_standard_sample.log` | Syslog (RFC 3164) | Mixed system daemon operations with warnings, kernel notices, and errors. | Severity distribution, timeline bucketing |
| `app_runtime_sample.log` | Standard Application Log | Application service execution with sudden error burst (22 severe errors within a 22-second window). | `RULE_RAPID_ERROR_BURST` |
| `malformed_test_sample.log` | Mixed / Corrupted | Edge-case validation: unparseable lines, binary noise, overlength lines. | Line fidelity, unparsed line accounting |
