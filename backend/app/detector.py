"""
Deterministic heuristic security event detection engine for LogsTracker.

Implements explainable, transparent detection rules:
1. RULE_AUTH_BRUTE_FORCE_PATTERN: >= 5 failed logins from same IP in a 300s window.
2. RULE_RAPID_ERROR_BURST: >= 20 ERROR/CRITICAL entries within 60s.
3. RULE_WEB_PATH_TRAVERSAL: Directory traversal patterns and sensitive file probes.
4. RULE_SUSPICIOUS_SCANNER: Known scanner User-Agents or >= 15 HTTP 404 responses from one IP.

Important Cybersecurity Transparency Note:
All detected events are categorized conservatively as 'Suspicious Patterns'
or 'Pattern Anomalies' rather than definitive proof of system compromise.
"""

from collections import defaultdict
from datetime import datetime
import re
from typing import Any, Dict, List, Optional, Tuple

from app.models import FindingSeverity, LogSeverity, ParsedLogEntry, SecurityFinding

# Suspicious path traversal tokens and sensitive file probes
TRAVERSAL_INDICATORS = [
    "../",
    r"..\\",
    "%2e%2e%2f",
    "%2e%2e/",
    "%2e%2e%5c",
    "/etc/passwd",
    "/etc/shadow",
    "win.ini",
    "boot.ini",
    "/.env",
    "/.git/config",
]

# Known security scanner User-Agent signatures
SCANNER_USER_AGENTS = [
    "nikto",
    "sqlmap",
    "masscan",
    "acunetix",
    "nmap",
    "dirbuster",
    "gobuster",
    "wpscan",
    "openvas",
    "nessus",
]

# Regex for extracting targeted username from auth failure logs
AUTH_USER_REGEX = re.compile(
    r'(?i)(?:user\s+([a-zA-Z0-9_\-]+)|for\s+([a-zA-Z0-9_\-]+)\s+from)'
)


class SecurityDetector:
    """Heuristic rule execution engine evaluating parsed log entries."""

    @staticmethod
    def _parse_ts(ts_str: Any) -> Optional[datetime]:
        """Convert ISO or standard timestamp string or datetime to datetime object."""
        if not ts_str:
            return None
        if isinstance(ts_str, datetime):
            return ts_str
        ts_val = str(ts_str)
        for fmt in (
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%d/%b/%Y:%H:%M:%S %z",
        ):
            try:
                return datetime.strptime(ts_val, fmt)
            except ValueError:
                continue
        return None

    @classmethod
    def detect_auth_bruteforce(cls, entries: List[ParsedLogEntry]) -> List[SecurityFinding]:
        """
        RULE_AUTH_BRUTE_FORCE_PATTERN:
        Identifies >= 5 failed login attempts from the same source IP
        within a rolling 300-second (5 minute) window.
        """
        findings: List[SecurityFinding] = []
        ip_failures: Dict[str, List[Tuple[Optional[datetime], ParsedLogEntry]]] = defaultdict(list)

        for entry in entries:
            msg_lower = entry.message.lower()
            if "failed password" in msg_lower or "authentication failure" in msg_lower:
                if entry.ip_address:
                    dt = cls._parse_ts(entry.timestamp)
                    ip_failures[entry.ip_address].append((dt, entry))

        for ip, fail_list in ip_failures.items():
            if len(fail_list) < 5:
                continue

            # Sliding window check
            detected_clusters: List[List[ParsedLogEntry]] = []
            
            # If timestamps are present on all items, use 300s window
            has_timestamps = all(item[0] is not None for item in fail_list)

            if has_timestamps:
                # Sort by timestamp
                sorted_items = sorted(fail_list, key=lambda x: x[0])  # type: ignore
                i = 0
                while i < len(sorted_items):
                    cluster = [sorted_items[i][1]]
                    start_time = sorted_items[i][0]
                    j = i + 1
                    while j < len(sorted_items):
                        elapsed = (sorted_items[j][0] - start_time).total_seconds()  # type: ignore
                        if 0 <= elapsed <= 300:
                            cluster.append(sorted_items[j][1])
                            j += 1
                        else:
                            break
                    if len(cluster) >= 5:
                        detected_clusters.append(cluster)
                        i = j
                    else:
                        i += 1
            else:
                # If timestamps absent, evaluate sequential log clusters
                detected_clusters.append([item[1] for item in fail_list])

            for cluster in detected_clusters:
                evidence_lines = [e.line_number for e in cluster]
                evidence_ts = [e.timestamp for e in cluster if e.timestamp]
                
                # Extract usernames targeted
                users: List[str] = []
                for e in cluster:
                    match = AUTH_USER_REGEX.search(e.message)
                    if match:
                        user = match.group(1) or match.group(2)
                        if user and user not in users:
                            users.append(user)

                findings.append(
                    SecurityFinding(
                        rule_id="RULE_AUTH_BRUTE_FORCE_PATTERN",
                        rule_name="Authentication Brute Force Pattern",
                        severity=FindingSeverity.HIGH,
                        description=f"Identified {len(cluster)} authentication failure events originating from source IP {ip}.",
                        explanation=(
                            f"Detected a burst of {len(cluster)} failed authentication attempts "
                            f"from source IP {ip} within a 300-second window. "
                            f"Targeted usernames: {', '.join(users) if users else 'undetermined'}."
                        ),
                        count=len(cluster),
                        evidence_line_numbers=evidence_lines,
                        timestamps=evidence_ts,
                        involved_ips=[ip],
                        involved_users=users,
                    )
                )

        return findings

    @classmethod
    def detect_rapid_error_burst(cls, entries: List[ParsedLogEntry]) -> List[SecurityFinding]:
        """
        RULE_RAPID_ERROR_BURST:
        Identifies >= 20 ERROR or CRITICAL events occurring within a 60-second window.
        """
        findings: List[SecurityFinding] = []
        error_entries = [
            e for e in entries
            if e.severity in (LogSeverity.ERROR, LogSeverity.CRITICAL)
        ]

        if len(error_entries) < 20:
            return findings

        # Check with timestamps if available
        dated_errors = [(cls._parse_ts(e.timestamp), e) for e in error_entries]
        has_dates = all(d[0] is not None for d in dated_errors)

        if has_dates:
            sorted_errors = sorted(dated_errors, key=lambda x: x[0])  # type: ignore
            i = 0
            while i < len(sorted_errors):
                cluster = [sorted_errors[i][1]]
                start_time = sorted_errors[i][0]
                j = i + 1
                while j < len(sorted_errors):
                    elapsed = (sorted_errors[j][0] - start_time).total_seconds()  # type: ignore
                    if 0 <= elapsed <= 60:
                        cluster.append(sorted_errors[j][1])
                        j += 1
                    else:
                        break

                if len(cluster) >= 20:
                    evidence_lines = [e.line_number for e in cluster]
                    evidence_ts = [e.timestamp for e in cluster if e.timestamp]
                    sources = list({e.source for e in cluster if e.source})

                    findings.append(
                        SecurityFinding(
                            rule_id="RULE_RAPID_ERROR_BURST",
                            rule_name="Rapid Error Burst Anomaly",
                            severity=FindingSeverity.MEDIUM,
                            description=f"Surge of {len(cluster)} severe error events detected in 60 seconds.",
                            explanation=(
                                f"Observed {len(cluster)} operational ERROR/CRITICAL entries within a "
                                f"60-second window. Affected components: {', '.join(sources) if sources else 'multiple services'}."
                            ),
                            count=len(cluster),
                            evidence_line_numbers=evidence_lines,
                            timestamps=evidence_ts,
                            involved_ips=list({e.ip_address for e in cluster if e.ip_address}),
                            involved_users=[],
                        )
                    )
                    i = j
                else:
                    i += 1
        else:
            # Without timestamps, evaluate sequential error bursts >= 20
            if len(error_entries) >= 20:
                evidence_lines = [e.line_number for e in error_entries]
                findings.append(
                    SecurityFinding(
                        rule_id="RULE_RAPID_ERROR_BURST",
                        rule_name="Rapid Error Burst Anomaly",
                        severity=FindingSeverity.MEDIUM,
                        description=f"Accumulation of {len(error_entries)} severe error events detected.",
                        explanation=f"Observed {len(error_entries)} severe ERROR/CRITICAL entries in log stream.",
                        count=len(error_entries),
                        evidence_line_numbers=evidence_lines,
                        timestamps=[e.timestamp for e in error_entries if e.timestamp],
                        involved_ips=list({e.ip_address for e in error_entries if e.ip_address}),
                        involved_users=[],
                    )
                )

        return findings

    @classmethod
    def detect_web_path_traversal(cls, entries: List[ParsedLogEntry]) -> List[SecurityFinding]:
        """
        RULE_WEB_PATH_TRAVERSAL:
        Detects directory traversal sequences and sensitive file probes.
        """
        findings: List[SecurityFinding] = []
        traversal_matches: List[ParsedLogEntry] = []

        for entry in entries:
            text = (entry.raw or entry.message).lower()
            if any(indicator in text for indicator in TRAVERSAL_INDICATORS):
                traversal_matches.append(entry)

        if traversal_matches:
            evidence_lines = [e.line_number for e in traversal_matches]
            evidence_ts = [e.timestamp for e in traversal_matches if e.timestamp]
            ips = list({e.ip_address for e in traversal_matches if e.ip_address})

            findings.append(
                SecurityFinding(
                    rule_id="RULE_WEB_PATH_TRAVERSAL",
                    rule_name="Web Path Traversal Probing Pattern",
                    severity=FindingSeverity.HIGH,
                    description=f"Identified {len(traversal_matches)} requests containing path traversal sequences or sensitive file targets.",
                    explanation=(
                        f"Detected {len(traversal_matches)} HTTP requests containing directory "
                        f"traversal patterns (e.g., '../', sensitive file targets like /etc/passwd or .env). "
                        f"Involved client IP(s): {', '.join(ips) if ips else 'unknown'}."
                    ),
                    count=len(traversal_matches),
                    evidence_line_numbers=evidence_lines,
                    timestamps=evidence_ts,
                    involved_ips=ips,
                    involved_users=[],
                )
            )

        return findings

    @classmethod
    def detect_suspicious_scanner(cls, entries: List[ParsedLogEntry]) -> List[SecurityFinding]:
        """
        RULE_SUSPICIOUS_SCANNER:
        Detects known automated security scanner User-Agents OR >= 15 HTTP 404 responses from one IP.
        """
        findings: List[SecurityFinding] = []
        scanner_entries: List[ParsedLogEntry] = []
        ip_404s: Dict[str, List[ParsedLogEntry]] = defaultdict(list)

        for entry in entries:
            text = (entry.raw or entry.message).lower()
            # 1. Scanner User-Agent check
            for scanner in SCANNER_USER_AGENTS:
                if scanner in text:
                    scanner_entries.append(entry)
                    break

            # 2. 404 frequency check
            if " 404 " in text or "-> 404" in entry.message:
                if entry.ip_address:
                    ip_404s[entry.ip_address].append(entry)

        # Emit finding for scanner User-Agents
        if scanner_entries:
            evidence_lines = [e.line_number for e in scanner_entries]
            evidence_ts = [e.timestamp for e in scanner_entries if e.timestamp]
            ips = list({e.ip_address for e in scanner_entries if e.ip_address})

            findings.append(
                SecurityFinding(
                    rule_id="RULE_SUSPICIOUS_SCANNER",
                    rule_name="Automated Security Scanner Activity",
                    severity=FindingSeverity.MEDIUM,
                    description=f"Detected {len(scanner_entries)} requests matching automated scanning tool signatures.",
                    explanation=(
                        f"Identified {len(scanner_entries)} requests originating from automated vulnerability "
                        f"scanners (e.g. Nikto, sqlmap, nmap). Source IP(s): {', '.join(ips) if ips else 'unknown'}."
                    ),
                    count=len(scanner_entries),
                    evidence_line_numbers=evidence_lines,
                    timestamps=evidence_ts,
                    involved_ips=ips,
                    involved_users=[],
                )
            )

        # Emit finding for >= 15 404 responses from a single IP
        for ip, list_404 in ip_404s.items():
            if len(list_404) >= 15:
                findings.append(
                    SecurityFinding(
                        rule_id="RULE_SUSPICIOUS_SCANNER",
                        rule_name="High-Volume 404 Reconnaissance Scan",
                        severity=FindingSeverity.MEDIUM,
                        description=f"Observed {len(list_404)} HTTP 404 responses from client IP {ip}.",
                        explanation=(
                            f"Source IP {ip} triggered {len(list_404)} HTTP 404 Not Found responses, "
                            f"characteristic of web endpoint enumeration or brute-force content discovery."
                        ),
                        count=len(list_404),
                        evidence_line_numbers=[e.line_number for e in list_404],
                        timestamps=[e.timestamp for e in list_404 if e.timestamp],
                        involved_ips=[ip],
                        involved_users=[],
                    )
                )

        return findings

    @classmethod
    def evaluate_all(cls, entries: List[ParsedLogEntry]) -> List[SecurityFinding]:
        """
        Execute all deterministic heuristic rules against the parsed log dataset.
        Returns aggregated list of SecurityFinding objects.
        """
        findings: List[SecurityFinding] = []
        findings.extend(cls.detect_auth_bruteforce(entries))
        findings.extend(cls.detect_rapid_error_burst(entries))
        findings.extend(cls.detect_web_path_traversal(entries))
        findings.extend(cls.detect_suspicious_scanner(entries))
        return findings
