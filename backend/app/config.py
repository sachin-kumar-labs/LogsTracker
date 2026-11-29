import os
from typing import List
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    PROJECT_NAME: str = "LogsTracker"
    VERSION: str = "1.0.0"
    API_V1_PREFIX: str = "/api/v1"

    # Server configuration (Port 8001 avoids conflict with local Splunk on port 8000)
    HOST: str = os.getenv("LOGSTRACKER_HOST", "127.0.0.1")
    PORT: int = int(os.getenv("LOGSTRACKER_PORT", "8001"))
    DEBUG: bool = os.getenv("LOGSTRACKER_DEBUG", "false").lower() == "true"

    # CORS
    ALLOWED_ORIGINS: List[str] = [
        origin.strip()
        for origin in os.getenv(
            "LOGSTRACKER_ALLOWED_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000",
        ).split(",")
        if origin.strip()
    ]

    # Upload & Processing Limits
    MAX_UPLOAD_SIZE_MB: int = int(os.getenv("LOGSTRACKER_MAX_UPLOAD_SIZE_MB", "25"))
    MAX_LINE_LENGTH: int = int(os.getenv("LOGSTRACKER_MAX_LINE_LENGTH", "10000"))
    MAX_LINE_COUNT: int = int(os.getenv("LOGSTRACKER_MAX_LINE_COUNT", "250000"))

    # In-Memory Cache Limits (Safe default of 3 sessions based on empirical memory profiling)
    MAX_ACTIVE_SESSIONS: int = int(os.getenv("LOGSTRACKER_MAX_ACTIVE_SESSIONS", "3"))
    SESSION_TTL_MINUTES: int = int(os.getenv("LOGSTRACKER_SESSION_TTL_MINUTES", "60"))

    @property
    def max_upload_size_bytes(self) -> int:
        return self.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    @property
    def max_request_body_size_bytes(self) -> int:
        # Include 1 MB overhead for multipart boundaries and metadata
        return self.max_upload_size_bytes + (1024 * 1024)

    @property
    def max_request_body_bytes(self) -> int:
        return self.max_request_body_size_bytes


settings = Settings()
