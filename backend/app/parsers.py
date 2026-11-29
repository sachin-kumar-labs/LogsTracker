"""
Modular log parser registry and format detection for LogsTracker.

Supported log formats:
1. Linux Authentication Logs (OpenSSH, sudo, PAM)
2. BSD Syslog (RFC 3164)
3. IETF Syslog (RFC 5424)
4. Nginx / Apache Combined Access Logs
5. Structured Application Logs (YYYY-MM-DD HH:MM:SS [LEVEL] [logger])
6. Generic Fallback Parser

Guarantees:
- Every line is preserved with 1-based sequential line ordering.
- Unparsed/malformed lines are flagged with is_parsed=False, severity=UNKNOWN, and parse_error.
- RFC 3164 timestamp year and timezone assumptions are explicitly documented.
- No lines are ever silently dropped.
"""

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import re
from typing import List, Optional, Pattern, Tuple

from app.models import LogSeverity, ParsedLogEntry

# IPv4 regex helper
IPV4_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

# Regex matching either BSD timestamp (e.g. 'Nov 27 08:12:05') or ISO-8601/RFC-3339 timestamp
# (e.g. '2026-11-28T10:00:00Z', '2026-11-28 10:00:00', '2026-11-28T10:00:00.123+00:00')
TIMESTAMP_PATTERN = r'(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)'


def _extract_ip(text: str) -> Optional[str]:
    """Helper to extract first valid IPv4 address from text."""
    match = IPV4_REGEX.search(text)
    if match:
        return match.group(0)
    return None


def _normalize_timestamp(raw_ts: Optional[str]) -> Optional[str]:
    """
    Normalize timestamp to ISO-8601 string.
    - If ISO/RFC 3339 formatted: parse directly, ensuring UTC timezone.
    - If BSD syslog formatted (Mmm dd HH:MM:SS): assume current UTC calendar year and UTC timezone offset (+00:00).
    """
    if not raw_ts:
        return None
    raw_ts = raw_ts.strip()
    if not raw_ts:
        return None
    if raw_ts[0].isdigit():
        try:
            clean = raw_ts.replace(" ", "T")
            if clean.endswith("Z"):
                dt = datetime.fromisoformat(clean[:-1] + "+00:00")
            elif "+" in clean[10:] or "-" in clean[10:]:
                dt = datetime.fromisoformat(clean)
            else:
                dt = datetime.fromisoformat(clean).replace(tzinfo=timezone.utc)
            return dt.isoformat()
        except Exception:
            return raw_ts
    else:
        try:
            curr_year = datetime.now(timezone.utc).year
            dt = datetime.strptime(f"{curr_year} {raw_ts}", "%Y %b %d %H:%M:%S")
            return dt.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            return None


class BaseLogParser(ABC):
    """Abstract base class for format-specific log line parsers."""
    
    name: str = "BaseParser"
    format_id: str = "UNKNOWN"

    @abstractmethod
    def can_parse(self, line: str) -> bool:
        """Heuristic check whether line matches this format specification."""
        pass

    @abstractmethod
    def parse_line(self, line_number: int, line_id: int, raw_line: str) -> Optional[ParsedLogEntry]:
        """
        Parse raw line into a ParsedLogEntry.
        Returns ParsedLogEntry if successful, None if line does not match.
        """
        pass


# Known authentication and account management daemon signatures
AUTH_DAEMONS = {
    "sshd",
    "sudo",
    "su",
    "pam",
    "pam_unix",
    "cron",
    "crond",
    "systemd-logind",
    "login",
    "passwd",
    "polkitd",
    "useradd",
    "usermod",
    "groupadd",
    "chsh",
    "chfn",
    "chage",
    "shadow",
    "gshadow",
    "gdm",
    "lightdm",
    "sssd",
    "doas",
}


def _is_auth_daemon(daemon: str) -> bool:
    """Check if reporting daemon is an authentication or privilege service."""
    d = daemon.strip().lower()
    return d in AUTH_DAEMONS or d.startswith("pam")


class LinuxAuthParser(BaseLogParser):
    """
    Parser for Linux Authentication logs (sshd, sudo, pam_unix, CRON, systemd-logind).
    
    RFC 3164 Timestamp Assumption Note:
    Standard Linux auth logs emit timestamps without year or timezone information
    (e.g., 'Nov 27 08:13:10'). This parser assumes the current UTC calendar year
    and UTC timezone offset (+00:00). Also supports ISO-8601/RFC 3339 timestamps.
    """
    name = "Linux Authentication Log Parser"
    format_id = "LINUX_AUTH"

    # Pattern: [TIMESTAMP] hostname daemon[pid]: Message
    PATTERN: Pattern = re.compile(
        r'^(' + TIMESTAMP_PATTERN + r')\s+([^\s]+)\s+([^\[:]+)(?:\[(\d+)\])?:\s+(.*)$'
    )

    def can_parse(self, line: str) -> bool:
        match = self.PATTERN.match(line.strip())
        if not match:
            return False
        daemon = match.group(3)
        return _is_auth_daemon(daemon)

    def parse_line(self, line_number: int, line_id: int, raw_line: str) -> Optional[ParsedLogEntry]:
        match = self.PATTERN.match(raw_line.strip())
        if not match:
            return None

        raw_ts, hostname, daemon, pid, message = match.groups()
        if not _is_auth_daemon(daemon):
            return None

        norm_ts = _normalize_timestamp(raw_ts)

        # Determine severity
        msg_lower = message.lower()
        if (
            "failed password" in msg_lower
            or "authentication failure" in msg_lower
            or "invalid user" in msg_lower
            or "error" in msg_lower
            or "failure" in msg_lower
        ):
            severity = LogSeverity.WARNING
        elif "fatal" in msg_lower or "critical" in msg_lower:
            severity = LogSeverity.CRITICAL
        else:
            severity = LogSeverity.INFO

        source = f"{daemon}[{pid}]" if pid else daemon
        ip_addr = _extract_ip(message)

        return ParsedLogEntry(
            id=line_id,
            line_number=line_number,
            timestamp=norm_ts,
            raw_timestamp=raw_ts,
            severity=severity,
            source=source,
            ip_address=ip_addr,
            message=message,
            raw=raw_line.rstrip("\r\n"),
            is_parsed=True,
            parse_error=None,
        )


class SyslogRFC3164Parser(BaseLogParser):
    """
    Parser for BSD Syslog (RFC 3164).
    
    RFC 3164 Timestamp Assumption Note:
    Standard BSD syslog headers specify timestamps lacking year and timezone offsets
    (e.g., 'Nov 27 07:15:10'). Normalized to current UTC calendar year and UTC offset.
    Also accepts ISO-8601/RFC 3339 timestamps (systemd / journal logs).
    """
    name = "BSD Syslog (RFC 3164) Parser"
    format_id = "SYSLOG_RFC3164"

    # Optional <PRI>, TIMESTAMP, Hostname, Tag/Process[PID]: Message
    PATTERN: Pattern = re.compile(
        r'^(?:<(\d{1,3})>)?(' + TIMESTAMP_PATTERN + r')\s+([^\s]+)\s+([^\[:]+)(?:\[(\d+)\])?:\s+(.*)$'
    )

    def can_parse(self, line: str) -> bool:
        return bool(self.PATTERN.match(line.strip()))

    def parse_line(self, line_number: int, line_id: int, raw_line: str) -> Optional[ParsedLogEntry]:
        match = self.PATTERN.match(raw_line.strip())
        if not match:
            return None

        pri_str, raw_ts, hostname, daemon, pid, message = match.groups()

        # Parse PRI if present
        severity = LogSeverity.INFO
        if pri_str:
            try:
                pri = int(pri_str)
                sev_code = pri % 8
                if sev_code in (0, 1, 2):
                    severity = LogSeverity.CRITICAL
                elif sev_code == 3:
                    severity = LogSeverity.ERROR
                elif sev_code == 4:
                    severity = LogSeverity.WARNING
                else:
                    severity = LogSeverity.INFO
            except ValueError:
                pass
        else:
            # Keyword heuristic
            msg_lower = message.lower()
            if "emerg" in msg_lower or "alert" in msg_lower or "crit" in msg_lower:
                severity = LogSeverity.CRITICAL
            elif "err" in msg_lower or "error" in msg_lower or "fail" in msg_lower:
                severity = LogSeverity.ERROR
            elif "warn" in msg_lower or "warning" in msg_lower:
                severity = LogSeverity.WARNING
            else:
                severity = LogSeverity.INFO

        norm_ts = _normalize_timestamp(raw_ts)

        source = f"{daemon}[{pid}]" if pid else daemon
        ip_addr = _extract_ip(message)

        return ParsedLogEntry(
            id=line_id,
            line_number=line_number,
            timestamp=norm_ts,
            raw_timestamp=raw_ts,
            severity=severity,
            source=source,
            ip_address=ip_addr,
            message=message,
            raw=raw_line.rstrip("\r\n"),
            is_parsed=True,
            parse_error=None,
        )


class SyslogRFC5424Parser(BaseLogParser):
    """
    Parser for IETF Syslog (RFC 5424).
    Layout: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG
    """
    name = "IETF Syslog (RFC 5424) Parser"
    format_id = "SYSLOG_RFC5424"

    PATTERN: Pattern = re.compile(
        r'^<(\d{1,3})>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:\[.*?\]|-)?\s*(.*)$'
    )

    def can_parse(self, line: str) -> bool:
        return bool(self.PATTERN.match(line.strip()))

    def parse_line(self, line_number: int, line_id: int, raw_line: str) -> Optional[ParsedLogEntry]:
        match = self.PATTERN.match(raw_line.strip())
        if not match:
            return None

        pri_str, raw_ts, hostname, app_name, proc_id, msg_id, message = match.groups()

        severity = LogSeverity.INFO
        try:
            pri = int(pri_str)
            sev_code = pri % 8
            if sev_code in (0, 1, 2):
                severity = LogSeverity.CRITICAL
            elif sev_code == 3:
                severity = LogSeverity.ERROR
            elif sev_code == 4:
                severity = LogSeverity.WARNING
            else:
                severity = LogSeverity.INFO
        except ValueError:
            pass

        norm_ts = raw_ts if raw_ts != "-" else None
        source = app_name if app_name != "-" else "syslog"
        if proc_id != "-":
            source = f"{source}[{proc_id}]"

        return ParsedLogEntry(
            id=line_id,
            line_number=line_number,
            timestamp=norm_ts,
            raw_timestamp=raw_ts,
            severity=severity,
            source=source,
            ip_address=_extract_ip(message),
            message=message or "(empty payload)",
            raw=raw_line.rstrip("\r\n"),
            is_parsed=True,
            parse_error=None,
        )


class WebCombinedAccessParser(BaseLogParser):
    """
    Parser for Nginx / Apache Combined Access Log Format.
    Pattern: [Optional Syslog Prefix] IP - - [date/time] "METHOD URI PROTOCOL" STATUS BYTES "REFERER" "USER_AGENT"
    """
    name = "Web Combined Access Log Parser"
    format_id = "WEB_COMBINED"

    # Supports standalone CLF access logs and syslog/journald forwarded access logs:
    # e.g.: 2026-11-28T10:04:12Z web-01 nginx: 203.0.113.77 - - [28/Nov/2026:10:04:12 +0000] "GET / HTTP/1.1" 200 162 "-" "Mozilla/5.0"
    PATTERN: Pattern = re.compile(
        r'^(?:(' + TIMESTAMP_PATTERN + r')\s+([^\s]+)\s+([^\[:\s]+)(?:\[(\d+)\])?:\s+)?'
        r'([^\s]+)\s+-\s+([^\s]+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s]+)\s+([^"]+)"\s+(\d{3})\s+(\d+|-)\s+"([^"]*)"\s+"([^"]*)"$'
    )

    def can_parse(self, line: str) -> bool:
        return bool(self.PATTERN.match(line.strip()))

    def parse_line(self, line_number: int, line_id: int, raw_line: str) -> Optional[ParsedLogEntry]:
        match = self.PATTERN.match(raw_line.strip())
        if not match:
            return None

        (
            syslog_ts,
            syslog_host,
            syslog_daemon,
            syslog_pid,
            ip_addr,
            ident_user,
            raw_ts,
            method,
            uri,
            proto,
            status_str,
            bytes_sent,
            referer,
            user_agent,
        ) = match.groups()

        # Derive severity from HTTP status
        status = int(status_str)
        if 200 <= status < 400:
            severity = LogSeverity.INFO
        elif 400 <= status < 500:
            severity = LogSeverity.WARNING
        elif status >= 500:
            severity = LogSeverity.ERROR
        else:
            severity = LogSeverity.INFO

        # Normalize timestamp: prefer syslog prefix timestamp if present, otherwise parse CLF timestamp
        norm_ts = None
        if syslog_ts:
            norm_ts = _normalize_timestamp(syslog_ts)
        if not norm_ts:
            try:
                dt = datetime.strptime(raw_ts, "%d/%b/%Y:%H:%M:%S %z")
                norm_ts = dt.isoformat()
            except ValueError:
                norm_ts = None

        source = (
            f"{syslog_daemon}[{syslog_pid}]" if syslog_pid else syslog_daemon
        ) if syslog_daemon else "web_server"

        formatted_msg = f'{method} {uri} {proto} -> {status} ({bytes_sent} bytes) UA: "{user_agent}"'

        return ParsedLogEntry(
            id=line_id,
            line_number=line_number,
            timestamp=norm_ts,
            raw_timestamp=syslog_ts or raw_ts,
            severity=severity,
            source=source,
            ip_address=ip_addr,
            message=formatted_msg,
            raw=raw_line.rstrip("\r\n"),
            is_parsed=True,
            parse_error=None,
        )


class StructuredAppLogParser(BaseLogParser):
    """
    Parser for standard application logs.
    Supports:
    - YYYY-MM-DD HH:MM:SS[.mmm] [LEVEL] [logger.name] Message
    - ISO/RFC3339 TIMESTAMP [host] [process[pid]:] [LEVEL] Message
    - Unbracketed levels: INFO, WARNING, ERROR, DEBUG, etc.
    """
    name = "Structured Application Log Parser"
    format_id = "APP_STRUCTURED"

    PATTERN: Pattern = re.compile(
        r'^(' + TIMESTAMP_PATTERN + r')\s+'
        r'(?:([^\s]+)\s+([^\[:\s]+)(?:\[(\d+)\])?:\s+)?'
        r'(?:\[([A-Za-z]+)\]|\b(DEBUG|INFO|NOTICE|WARN|WARNING|ERR|ERROR|CRIT|CRITICAL|FATAL|TRACE)\b)\s+'
        r'(?:\[([^\]]+)\]\s+)?(.*)$'
    )

    SEVERITY_MAP = {
        "DEBUG": LogSeverity.INFO,
        "INFO": LogSeverity.INFO,
        "NOTICE": LogSeverity.INFO,
        "WARN": LogSeverity.WARNING,
        "WARNING": LogSeverity.WARNING,
        "ERR": LogSeverity.ERROR,
        "ERROR": LogSeverity.ERROR,
        "CRIT": LogSeverity.CRITICAL,
        "CRITICAL": LogSeverity.CRITICAL,
        "FATAL": LogSeverity.CRITICAL,
        "TRACE": LogSeverity.INFO,
    }

    def can_parse(self, line: str) -> bool:
        return bool(self.PATTERN.match(line.strip()))

    def parse_line(self, line_number: int, line_id: int, raw_line: str) -> Optional[ParsedLogEntry]:
        match = self.PATTERN.match(raw_line.strip())
        if not match:
            return None

        (
            raw_ts,
            hostname,
            process,
            pid,
            level_bracket,
            level_bare,
            logger_name,
            message,
        ) = match.groups()

        level_str = level_bracket or level_bare
        severity = self.SEVERITY_MAP.get(level_str.upper(), LogSeverity.UNKNOWN)

        norm_ts = _normalize_timestamp(raw_ts)

        if process:
            source = f"{process}[{pid}]" if pid else process
        elif logger_name:
            source = logger_name
        else:
            source = "application"

        return ParsedLogEntry(
            id=line_id,
            line_number=line_number,
            timestamp=norm_ts,
            raw_timestamp=raw_ts,
            severity=severity,
            source=source,
            ip_address=_extract_ip(message),
            message=message,
            raw=raw_line.rstrip("\r\n"),
            is_parsed=True,
            parse_error=None,
        )


class GenericFallbackParser(BaseLogParser):
    """
    Fallback parser for unstructured or unparseable log lines.
    Preserves all data without silent dropping.
    """
    name = "Generic Fallback Parser"
    format_id = "GENERIC_FALLBACK"

    def can_parse(self, line: str) -> bool:
        return True

    def parse_line(self, line_number: int, line_id: int, raw_line: str) -> ParsedLogEntry:
        clean = raw_line.rstrip("\r\n")
        
        # Check if line is completely empty or blank
        if not clean.strip():
            return ParsedLogEntry(
                id=line_id,
                line_number=line_number,
                timestamp=None,
                raw_timestamp=None,
                severity=LogSeverity.UNKNOWN,
                source=None,
                ip_address=None,
                message="(empty line)",
                raw=clean,
                is_parsed=False,
                parse_error="EMPTY_LINE",
            )

        ip_addr = _extract_ip(clean)
        
        return ParsedLogEntry(
            id=line_id,
            line_number=line_number,
            timestamp=None,
            raw_timestamp=None,
            severity=LogSeverity.UNKNOWN,
            source=None,
            ip_address=ip_addr,
            message=clean,
            raw=clean,
            is_parsed=False,
            parse_error="UNRECOGNIZED_FORMAT",
        )


class ParserRegistry:
    """Central registry and dispatch manager for all modular parsers."""

    def __init__(self) -> None:
        self.parsers: List[BaseLogParser] = [
            LinuxAuthParser(),
            WebCombinedAccessParser(),
            StructuredAppLogParser(),
            SyslogRFC3164Parser(),
            SyslogRFC5424Parser(),
        ]
        self.fallback = GenericFallbackParser()

    def detect_format(self, lines: List[str], sample_size: int = 50) -> Tuple[str, Optional[BaseLogParser]]:
        """
        Evaluate a sample of lines to determine the predominant log format.
        
        Returns:
            Tuple[str, Optional[BaseLogParser]]: (detected_format_id, matching_parser)
        """
        non_empty = [l for l in lines[:sample_size] if l.strip()]
        if not non_empty:
            return "UNKNOWN", None

        scores = {p.format_id: 0 for p in self.parsers}
        parser_map = {p.format_id: p for p in self.parsers}

        for line in non_empty:
            for p in self.parsers:
                if p.can_parse(line):
                    scores[p.format_id] += 1
                    break

        total_matched = sum(scores.values())
        if total_matched == 0:
            return "UNKNOWN", None

        best_format, best_count = max(scores.items(), key=lambda item: item[1])
        match_rate = best_count / len(non_empty)

        # Minimum threshold of 50% matching lines to declare predominant format
        if match_rate >= 0.50 and best_count > 0:
            return best_format, parser_map[best_format]

        return "MIXED", None

    def parse_lines(self, lines: List[str]) -> Tuple[List[ParsedLogEntry], str]:
        """
        Parse an entire sequence of raw lines.
        
        Attempts the detected predominant parser first for performance, falling
        back to other registered parsers and finally GenericFallbackParser.
        Guarantees that every line is preserved in 1-based sequential order.
        
        Returns:
            Tuple[List[ParsedLogEntry], str]: (parsed_entries, detected_format)
        """
        detected_format, preferred_parser = self.detect_format(lines)
        parsed_entries: List[ParsedLogEntry] = []

        ordered_parsers = self.parsers[:]
        if preferred_parser and preferred_parser.format_id != "SYSLOG_RFC3164":
            ordered_parsers.remove(preferred_parser)
            ordered_parsers.insert(0, preferred_parser)

        for idx, raw_line in enumerate(lines, start=1):
            entry: Optional[ParsedLogEntry] = None

            for parser in ordered_parsers:
                entry = parser.parse_line(line_number=idx, line_id=idx, raw_line=raw_line)
                if entry is not None:
                    break

            if entry is None:
                entry = self.fallback.parse_line(line_number=idx, line_id=idx, raw_line=raw_line)

            parsed_entries.append(entry)

        parsed_count = sum(1 for e in parsed_entries if e.is_parsed)
        if parsed_count == 0:
            detected_format = "UNKNOWN"
        elif detected_format == "UNKNOWN":
            detected_format = "MIXED"

        return parsed_entries, detected_format


# Global singleton instance
parser_registry = ParserRegistry()
