import re
from typing import List

from app.models import ParsedLogEntry, SecurityFinding

# Pre-compiled high-performance redaction regular expressions

# 1. Private Key Blocks (RSA, EC, OPENSSH, DSA, or generic private keys)
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY-----",
    re.IGNORECASE,
)

# 2. Bearer and Authorization Tokens
# Matches 'Bearer <token>' or 'Authorization: Bearer <token>'
BEARER_TOKEN_PATTERN = re.compile(
    r"(?i)\b(bearer\s+)([a-zA-Z0-9\-._~+/]+=*)",
)

# 3. Key-Value Credentials & Passwords
# Preserves separator and spacing, replaces secret value with [REDACTED]
PASSWORD_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|passphrase)\b(\s*[:=]\s*)([\"']?)([^\s,\"';]+)(\3)",
)

# 4. API Keys & Access Tokens
API_KEY_PATTERN = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key)\b(\s*[:=]\s*)([\"']?)([^\s,\"';]+)(\3)",
)

# 5. Generic Secrets / Sensitive Query Parameters
SECRET_PATTERN = re.compile(
    r"(?i)(^|[?&\s])(secret|client_secret)\s*([:=])\s*([\"']?)([^\s,\"';&]+)(\4)",
)


def redact_text(text: str) -> str:
    """
    Sanitize sensitive credentials, tokens, and private keys from log text.
    Preserves log structural context while replacing the secret payload.
    """
    if not text:
        return text

    # Redact full private key blocks first
    redacted = PRIVATE_KEY_PATTERN.sub("[REDACTED PRIVATE KEY]", text)

    # Redact Bearer tokens
    redacted = BEARER_TOKEN_PATTERN.sub(r"\1[REDACTED]", redacted)

    # Redact Passwords
    redacted = PASSWORD_PATTERN.sub(r"\1\2\3[REDACTED]\5", redacted)

    # Redact API Keys / Access Tokens
    redacted = API_KEY_PATTERN.sub(r"\1\2\3[REDACTED]\5", redacted)

    # Redact generic secrets in query parameters or key-value pairs
    redacted = SECRET_PATTERN.sub(r"\1\2\3\4[REDACTED]\4", redacted)

    return redacted


def redact_entry(entry: ParsedLogEntry) -> ParsedLogEntry:
    """
    Produce a sanitized clone of a ParsedLogEntry for external egress
    (API responses, report exports). The original instance remains unchanged.
    """
    redacted_message = redact_text(entry.message)
    redacted_raw = redact_text(entry.raw)

    return entry.model_copy(
        update={
            "message": redacted_message,
            "raw": redacted_raw,
        }
    )


def redact_entries(entries: List[ParsedLogEntry]) -> List[ParsedLogEntry]:
    """Batch redact a list of ParsedLogEntry objects."""
    return [redact_entry(entry) for entry in entries]


def redact_finding(finding: SecurityFinding) -> SecurityFinding:
    """Produce a sanitized clone of a SecurityFinding for external egress."""
    redacted_desc = redact_text(finding.description)
    redacted_expl = redact_text(finding.explanation)
    evidence = finding.evidence
    if evidence:
        redacted_samples = [redact_text(s) for s in evidence.sample_lines]
        evidence = evidence.model_copy(update={"sample_lines": redacted_samples})

    return finding.model_copy(
        update={
            "description": redacted_desc,
            "explanation": redacted_expl,
            "evidence": evidence,
        }
    )


def redact_findings(findings: List[SecurityFinding]) -> List[SecurityFinding]:
    """Batch redact a list of SecurityFinding objects."""
    return [redact_finding(f) for f in findings]
