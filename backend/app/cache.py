from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import threading
from typing import Dict, List, Optional
import uuid

from app.config import settings
from app.models import AnalysisSummary, FindingAssessment, ParsedLogEntry, SecurityFinding


class SessionCacheError(Exception):
    """Base exception for session cache operations."""
    pass


class InvalidSessionIdError(SessionCacheError):
    """Raised when a session ID is not a valid UUIDv4 string."""
    pass


class SessionNotFoundError(SessionCacheError):
    """Raised when a requested session does not exist in cache."""
    pass


class SessionExpiredError(SessionCacheError):
    """Raised when a session has expired based on TTL."""
    pass


class CachedSession:
    """Container for in-memory session data."""

    def __init__(
        self,
        session_id: str,
        summary: AnalysisSummary,
        entries: List[ParsedLogEntry],
        findings: List[SecurityFinding],
        created_at: Optional[datetime] = None,
        analytics: Optional[dict] = None,
    ):
        self.session_id = session_id
        self.summary = summary
        self.entries = entries
        self.findings = findings
        self.analytics = analytics
        self.assessments: Dict[str, FindingAssessment] = {}
        now = datetime.now(timezone.utc)
        self.created_at = created_at or now
        self.last_accessed_at = now

    def set_assessment(self, rule_id: str, assessment: FindingAssessment) -> None:
        """Store or update analyst assessment for a finding in session."""
        self.assessments[rule_id] = assessment
        self.touch()

    def get_assessment(self, rule_id: str) -> Optional[FindingAssessment]:
        """Retrieve analyst assessment for a finding if present."""
        self.touch()
        return self.assessments.get(rule_id)

    def touch(self) -> None:
        """Update last accessed timestamp for LRU tracking."""
        self.last_accessed_at = datetime.now(timezone.utc)

    def is_expired(self, ttl_minutes: int) -> bool:
        """Check if session exceeded time-to-live."""
        age = datetime.now(timezone.utc) - self.created_at
        return age > timedelta(minutes=ttl_minutes)


class BoundedSessionCache:
    """
    Thread-safe, bounded In-Memory Session Cache implementing:
    1. Time-to-Live (TTL) expiration.
    2. Least Recently Used (LRU) eviction when capacity is reached.
    """

    def __init__(
        self,
        max_sessions: Optional[int] = None,
        ttl_minutes: Optional[int] = None,
    ):
        self.max_sessions = (
            max_sessions
            if max_sessions is not None
            else settings.MAX_ACTIVE_SESSIONS
        )
        self.ttl_minutes = (
            ttl_minutes
            if ttl_minutes is not None
            else settings.SESSION_TTL_MINUTES
        )
        self._cache: OrderedDict[str, CachedSession] = OrderedDict()
        self._lock = threading.RLock()

    @staticmethod
    def validate_session_id(session_id: str) -> str:
        """Validate that session_id is a valid UUIDv4 string."""
        if not isinstance(session_id, str) or not session_id.strip():
            raise InvalidSessionIdError("Session ID must be a non-empty string.")
        try:
            parsed = uuid.UUID(session_id.strip(), version=4)
            return str(parsed)
        except (ValueError, AttributeError):
            raise InvalidSessionIdError(
                f"Session ID '{session_id}' is not a valid UUIDv4 identifier."
            )

    def _cleanup_expired_unlocked(self) -> int:
        """Purge all expired sessions without acquiring lock (internal use)."""
        expired_keys = [
            sid
            for sid, session in self._cache.items()
            if session.is_expired(self.ttl_minutes)
        ]
        for sid in expired_keys:
            del self._cache[sid]
        return len(expired_keys)

    def cleanup_expired(self) -> int:
        """Public method to manually or periodically purge expired sessions."""
        with self._lock:
            return self._cleanup_expired_unlocked()

    def create_session(
        self,
        summary: AnalysisSummary,
        entries: List[ParsedLogEntry],
        findings: List[SecurityFinding],
        session_id: Optional[str] = None,
        analytics: Optional[dict] = None,
    ) -> str:
        """
        Store a new analysis session in cache.
        Enforces TTL expiration cleanup and LRU capacity eviction.
        """
        if session_id is None:
            sid = str(uuid.uuid4())
        else:
            sid = self.validate_session_id(session_id)

        session = CachedSession(
            session_id=sid,
            summary=summary,
            entries=entries,
            findings=findings,
            analytics=analytics,
        )

        with self._lock:
            # Step 1: Evict stale/expired sessions first
            self._cleanup_expired_unlocked()

            # Step 2: If existing session with same ID, update and move to end
            if sid in self._cache:
                self._cache[sid] = session
                self._cache.move_to_end(sid)
                return sid

            # Step 3: If still at or over capacity, evict least recently used (first item)
            while len(self._cache) >= self.max_sessions:
                evicted_sid, _ = self._cache.popitem(last=False)

            self._cache[sid] = session
            self._cache.move_to_end(sid)
            return sid

    def get_session(self, session_id: str) -> CachedSession:
        """
        Retrieve a cached session by UUIDv4 session_id.
        Updates LRU order upon access.
        Raises InvalidSessionIdError, SessionNotFoundError, or SessionExpiredError.
        """
        sid = self.validate_session_id(session_id)

        with self._lock:
            if sid not in self._cache:
                raise SessionNotFoundError(
                    f"Session expired or analysis ID not found: '{sid}'."
                )

            session = self._cache[sid]

            # Check TTL
            if session.is_expired(self.ttl_minutes):
                del self._cache[sid]
                raise SessionExpiredError(
                    f"Session expired or analysis ID not found: '{sid}' (TTL {self.ttl_minutes}m exceeded)."
                )

            # Move to end (most recently used) and update touch timestamp
            session.touch()
            self._cache.move_to_end(sid)
            return session

    def update_session(
        self,
        session_id: str,
        summary: Optional[AnalysisSummary] = None,
        entries: Optional[List[ParsedLogEntry]] = None,
        findings: Optional[List[SecurityFinding]] = None,
    ) -> bool:
        """Update an existing cached session without changing its creation time."""
        sid = self.validate_session_id(session_id)

        with self._lock:
            session = self.get_session(sid)
            if summary is not None:
                session.summary = summary
            if entries is not None:
                session.entries = entries
            if findings is not None:
                session.findings = findings
            session.touch()
            self._cache.move_to_end(sid)
            return True

    def delete_session(self, session_id: str) -> bool:
        """Remove a session from cache."""
        sid = self.validate_session_id(session_id)
        with self._lock:
            if sid in self._cache:
                del self._cache[sid]
                return True
            return False

    def get_active_session_count(self) -> int:
        """Return count of non-expired sessions."""
        with self._lock:
            self._cleanup_expired_unlocked()
            return len(self._cache)

    def clear(self) -> None:
        """Clear all sessions from cache."""
        with self._lock:
            self._cache.clear()


# Default singleton instance
session_cache = BoundedSessionCache()
