import pytest
from app.safeguards import (
    InvalidFilenameError,
    LineCountExceededError,
    MAX_LINE_COUNT,
    MAX_LINE_LENGTH,
    sanitize_filename,
    sanitize_line,
    validate_line_count,
)


def test_sanitize_filename_valid():
    assert sanitize_filename("auth.log") == "auth.log"
    assert sanitize_filename("system_events.txt") == "system_events.txt"
    assert sanitize_filename("nginx-access-2026.log") == "nginx-access-2026.log"


def test_sanitize_filename_path_traversal():
    # Should strip directory traversal components
    assert sanitize_filename("../../etc/passwd.log") == "passwd.log"
    assert sanitize_filename("..\\..\\windows\\system32\\cmd.txt") == "cmd.txt"
    assert sanitize_filename("/var/log/syslog.log") == "syslog.log"


def test_sanitize_filename_unsupported_extensions():
    with pytest.raises(InvalidFilenameError):
        sanitize_filename("malicious.exe")

    with pytest.raises(InvalidFilenameError):
        sanitize_filename("script.sh")

    with pytest.raises(InvalidFilenameError):
        sanitize_filename("payload.py")


def test_sanitize_filename_empty_or_control_chars():
    with pytest.raises(InvalidFilenameError):
        sanitize_filename("")

    with pytest.raises(InvalidFilenameError):
        sanitize_filename("   ")

    with pytest.raises(InvalidFilenameError):
        sanitize_filename("\x00\x01\x02.log")


def test_sanitize_line_under_limit():
    normal_line = "Nov 27 10:00:00 server sshd[123]: Accepted publickey for deploy"
    sanitized, was_truncated = sanitize_line(normal_line, max_length=MAX_LINE_LENGTH)
    assert sanitized == normal_line
    assert was_truncated is False


def test_sanitize_line_over_limit():
    huge_line = "A" * 15000
    sanitized, was_truncated = sanitize_line(huge_line, max_length=10000)
    assert len(sanitized) > 10000  # 10000 chars + truncation marker
    assert was_truncated is True
    assert "[TRUNCATED: Line exceeded 10000 characters]" in sanitized
    assert sanitized.startswith("A" * 10000)


def test_validate_line_count_within_bounds():
    validate_line_count(100, max_count=MAX_LINE_COUNT)
    validate_line_count(250000, max_count=250000)


def test_validate_line_count_exceeded():
    with pytest.raises(LineCountExceededError):
        validate_line_count(250001, max_count=250000)
