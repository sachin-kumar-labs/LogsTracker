from app.models import LogSeverity, ParsedLogEntry
from app.redactor import redact_entries, redact_entry, redact_text


def test_redact_passwords():
    raw = 'User login failed: password="superSecretPassword123" for user admin'
    redacted = redact_text(raw)
    assert "superSecretPassword123" not in redacted
    assert 'password="[REDACTED]"' in redacted

    raw2 = "sshd: Failed password for invalid user root from 192.0.2.1"
    # Should not redact 'Failed password for' because there is no key=value or key: value
    redacted2 = redact_text(raw2)
    assert "Failed password for" in redacted2

    raw3 = "auth: pwd: mySecretPassword, user: sachin"
    redacted3 = redact_text(raw3)
    assert "mySecretPassword" not in redacted3
    assert "pwd: [REDACTED]" in redacted3


def test_redact_bearer_tokens():
    raw = "GET /api/v1/profile HTTP/1.1 Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-IDc"
    redacted = redact_text(raw)
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-IDc" not in redacted
    assert "Bearer [REDACTED]" in redacted


def test_redact_api_keys_and_secrets():
    raw = "Incoming request: api_key=sk_live_992182049182390123 client_secret='topsecret123'"
    redacted = redact_text(raw)
    assert "sk_live_992182049182390123" not in redacted
    assert "topsecret123" not in redacted
    assert "api_key=[REDACTED]" in redacted
    assert "client_secret='[REDACTED]'" in redacted


def test_redact_private_keys():
    raw = (
        "Server startup debug:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Y1+syntheticprivatekeydata123456789==\n"
        "-----END RSA PRIVATE KEY-----\n"
        "Loaded key successfully."
    )
    redacted = redact_text(raw)
    assert "syntheticprivatekeydata" not in redacted
    assert "[REDACTED PRIVATE KEY]" in redacted
    assert "Loaded key successfully." in redacted


def test_avoid_false_positives():
    # Common log tokens that contain 'token' or 'pass' but are NOT secrets
    normal_log = "password_reset_notification_sent=true status=200 action=bypass_token_verification"
    redacted = redact_text(normal_log)
    # The normal status and action tokens should remain intact
    assert "status=200" in redacted
    assert "action=bypass_token_verification" in redacted


def test_redact_parsed_log_entry():
    entry = ParsedLogEntry(
        id=1,
        line_number=5,
        severity=LogSeverity.INFO,
        message='Authenticated with access_token="secret_token_12345"',
        raw='2026-11-27 10:00:00 [INFO] Authenticated with access_token="secret_token_12345"',
        is_parsed=True,
    )

    sanitized = redact_entry(entry)
    # Original entry must NOT be modified
    assert "secret_token_12345" in entry.message
    assert "secret_token_12345" in entry.raw

    # Sanitized entry must have secrets removed
    assert "secret_token_12345" not in sanitized.message
    assert "secret_token_12345" not in sanitized.raw
    assert 'access_token="[REDACTED]"' in sanitized.message


def test_redact_entries_list():
    entries = [
        ParsedLogEntry(
            id=1,
            line_number=1,
            message="password=sec1",
            raw="password=sec1",
        ),
        ParsedLogEntry(
            id=2,
            line_number=2,
            message="api_key=sec2",
            raw="api_key=sec2",
        ),
    ]

    sanitized_list = redact_entries(entries)
    assert len(sanitized_list) == 2
    assert "sec1" not in sanitized_list[0].message
    assert "sec2" not in sanitized_list[1].message
