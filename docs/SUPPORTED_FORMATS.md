# Supported Log Formats

LogsTracker V1 features modular regex-based parsers designed to recognize four primary log types:

---

## 1. Linux Authentication Logs (`auth.log`, `secure`)
- **Default Sources**: OpenSSH (`sshd`), PAM (`pam_unix`), sudo daemon.
- **Standard Regex Pattern**:
  ```regex
  ^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+([^\s]+)\s+([^\[:]+)(?:\[(\d+)\])?:\s+(.*)$
  ```
- **Extracted Fields**:
  - `timestamp`: BSD syslog timestamp (e.g., `Nov 27 08:13:10`)
  - `hostname`: Source server identifier
  - `source`: Process daemon (e.g., `sshd`, `sudo`)
  - `ip_address`: Extracted client IPv4/IPv6 where present in message body
  - `message`: Authentication action (e.g., `Failed password for root from 192.0.2.45...`)

---

## 2. Standard Web Server Access Logs (Nginx / Apache Combined)
- **Standard Combined Log Format (CLF)**:
  ```regex
  ^([^\s]+)\s+-\s+([^\s]+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s]+)\s+([^"]+)"\s+(\d{3})\s+(\d+|-)\s+"([^"]*)"\s+"([^"]*)"$
  ```
- **Extracted Fields**:
  - `ip_address`: Client IP address
  - `timestamp`: Common Log Format timestamp (e.g., `27/Nov/2026:08:12:00 +0000`)
  - `method` & `path`: HTTP action and requested URI
  - `severity`: Derived from HTTP status code (2xx/3xx = INFO, 4xx = WARNING, 5xx = ERROR)
  - `user_agent`: Client User-Agent string

---

## 3. Standard Syslog (RFC 3164 / RFC 5424)
- **Supported Layouts**: Standard BSD Syslog and ISO-8601 timestamped daemon logs.
- **Extracted Fields**:
  - `timestamp`: Date and time of entry
  - `source`: Reporting facility / service daemon
  - `severity`: Deduced from syslog PRI or message keywords (`error`, `warning`, `critical`, `failed`)
  - `message`: Informational body text

---

## 4. Standard Application Logs
- **Standard Layout**: `YYYY-MM-DD HH:MM:SS[.mmm] [LEVEL] [logger.name] Message`
- **Extracted Fields**:
  - `timestamp`: ISO or standard spaced datetime
  - `severity`: Explicit `INFO`, `WARNING`, `ERROR`, `CRITICAL` tokens
  - `source`: Logger hierarchy or module name
  - `message`: Application log text

---

## 5. Unparsed & Malformed Handling
Any line that fails regular expression evaluation is assigned:
- `is_parsed`: `False`
- `severity`: `"UNKNOWN"`
- `message`: Original raw line (sanitized and length-capped)
- `error_reason`: Specific diagnostic tag (e.g., `UNRECOGNIZED_FORMAT`)
