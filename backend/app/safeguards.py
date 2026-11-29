import os
from pathlib import Path
import re
from typing import Optional, Tuple
from fastapi.responses import JSONResponse

from app.config import settings

# Limits
MAX_UPLOAD_SIZE_BYTES = settings.max_upload_size_bytes  # 25 MB
# Allow 1 MB buffer for multipart form boundaries, headers, and encoding
MAX_REQUEST_BODY_SIZE_BYTES = MAX_UPLOAD_SIZE_BYTES + (1024 * 1024)  # 26 MB
MAX_LINE_LENGTH = settings.MAX_LINE_LENGTH  # 10,000 chars
MAX_LINE_COUNT = settings.MAX_LINE_COUNT  # 250,000 lines
ALLOWED_EXTENSIONS = {".log", ".txt"}


class SafeguardError(Exception):
    """Base exception for input validation and security safeguard violations."""

    def __init__(self, message: str, code: str = "VALIDATION_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


class PayloadTooLargeError(SafeguardError):
    """Raised when an uploaded file or stream exceeds size bounds."""

    def __init__(self, message: str):
        super().__init__(message, code="PAYLOAD_TOO_LARGE")


class LineTooLongError(SafeguardError):
    """Raised when an individual line exceeds maximum safe character length."""

    def __init__(self, message: str):
        super().__init__(message, code="LINE_TOO_LONG")


class LineCountExceededError(SafeguardError):
    """Raised when total line count exceeds processing capacity."""

    def __init__(self, message: str):
        super().__init__(message, code="LINE_COUNT_EXCEEDED")


class InvalidFilenameError(SafeguardError):
    """Raised when a filename contains path traversal or unsafe characters."""

    def __init__(self, message: str):
        super().__init__(message, code="INVALID_FILENAME")


def sanitize_filename(filename: Optional[str]) -> str:
    """
    Defensively sanitize uploaded filenames:
    - Strips directory paths (prevents path traversal ../).
    - Removes null bytes and control characters.
    - Validates file extension against allowed set (.log, .txt).
    """
    if not filename or not filename.strip():
        raise InvalidFilenameError("Filename cannot be empty.")

    # Strip directory components (both POSIX and Windows styles)
    base_name = os.path.basename(filename.strip())
    base_name = base_name.replace("/", "").replace("\\", "")

    # Remove null bytes and non-printable control characters
    base_name = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", base_name)

    if not base_name:
        raise InvalidFilenameError("Filename contains only invalid or control characters.")

    ext = Path(base_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise InvalidFilenameError(
            f"Unsupported file extension '{ext}'. Only .log and .txt files are allowed."
        )

    # Restrict maximum filename length to 255 chars
    if len(base_name) > 255:
        base_name = base_name[:250] + ext

    return base_name


def sanitize_line(line: str, max_length: int = MAX_LINE_LENGTH) -> Tuple[str, bool]:
    """
    Safeguard against ReDoS and memory bloat on malicious/corrupted single lines.
    Truncates lines exceeding max_length and appends a clear audit tag.
    Returns: (sanitized_string, was_truncated)
    """
    if len(line) <= max_length:
        return line, False

    truncated = (
        line[:max_length]
        + f" [TRUNCATED: Line exceeded {max_length} characters]"
    )
    return truncated, True


def validate_line_count(count: int, max_count: int = MAX_LINE_COUNT) -> None:
    """
    Enforce total line count ceiling to prevent CPU/memory exhaustion.
    Raises LineCountExceededError if count exceeds threshold.
    """
    if count > max_count:
        raise LineCountExceededError(
            f"File exceeds maximum allowed line count of {max_count:,} lines."
        )


class RequestBodyLimitMiddleware:
    """
    Pure ASGI middleware enforcing strict request-body size limits BEFORE
    Starlette's multipart form parser reads or spools payload data to disk.

    Protection layers:
    1. Early rejection: Checks Content-Length header against max_body_size.
    2. Stream rejection: Intercepts streaming receive chunks for chunked transfers,
       terminating immediately if cumulative byte count exceeds limit.
    """

    def __init__(
        self,
        app,
        max_body_size: Optional[int] = None,
        max_body_bytes: Optional[int] = None,
    ):
        self.app = app
        if max_body_bytes is not None:
            self.max_body_size = max_body_bytes
        elif max_body_size is not None:
            self.max_body_size = max_body_size
        else:
            self.max_body_size = MAX_REQUEST_BODY_SIZE_BYTES

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Layer 1: Check Content-Length header upfront
        headers = dict(scope.get("headers", []))
        content_length_raw = headers.get(b"content-length")
        if content_length_raw:
            try:
                content_length = int(content_length_raw.decode("latin1"))
                if content_length > self.max_body_size:
                    response = JSONResponse(
                        status_code=413,
                        content={
                            "detail": f"Request body exceeds maximum allowed size of {self.max_body_size} bytes.",
                            "code": "PAYLOAD_TOO_LARGE",
                        },
                    )
                    await response(scope, receive, send)
                    return
            except (ValueError, UnicodeDecodeError):
                pass

        # Layer 2: Wrap ASGI receive to guard chunked/streamed uploads
        bytes_received = 0

        async def custom_receive():
            nonlocal bytes_received
            message = await receive()

            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_received += len(chunk)
                if bytes_received > self.max_body_size:
                    raise PayloadTooLargeError(
                        f"Streamed request body exceeds maximum allowed size of {self.max_body_size} bytes."
                    )

            return message

        try:
            await self.app(scope, custom_receive, send)
        except PayloadTooLargeError as exc:
            response = JSONResponse(
                status_code=413,
                content={
                    "detail": exc.message,
                    "code": exc.code,
                },
            )
            await response(scope, receive, send)


# Backward-compatible alias
RequestSizeLimitMiddleware = RequestBodyLimitMiddleware
