from datetime import datetime, timedelta, timezone
import threading
import uuid
import pytest

from app.cache import (
    BoundedSessionCache,
    InvalidSessionIdError,
    SessionExpiredError,
    SessionNotFoundError,
)
from app.models import AnalysisSummary, LogSeverity, ParsedLogEntry


def create_sample_summary(analysis_id: str) -> AnalysisSummary:
    return AnalysisSummary(
        analysis_id=analysis_id,
        filename="test.log",
        file_size_bytes=100,
        total_lines=10,
        parsed_lines=10,
        unparsed_lines=0,
        parsing_success_rate=100.0,
        detected_format="Generic",
        severity_distribution={"INFO": 10},
    )


def test_session_creation_and_retrieval():
    cache = BoundedSessionCache(max_sessions=5, ttl_minutes=60)
    sid = str(uuid.uuid4())
    summary = create_sample_summary(sid)
    entries = [
        ParsedLogEntry(
            id=1,
            line_number=1,
            severity=LogSeverity.INFO,
            message="Test message",
            raw="Test raw",
            is_parsed=True,
        )
    ]

    returned_id = cache.create_session(summary, entries, [], session_id=sid)
    assert returned_id == sid

    session = cache.get_session(sid)
    assert session.session_id == sid
    assert session.summary.filename == "test.log"
    assert len(session.entries) == 1
    assert session.entries[0].message == "Test message"


def test_invalid_session_id_rejection():
    cache = BoundedSessionCache(max_sessions=5, ttl_minutes=60)
    with pytest.raises(InvalidSessionIdError):
        cache.get_session("not-a-uuid")

    with pytest.raises(InvalidSessionIdError):
        cache.get_session("../path/traversal")

    with pytest.raises(InvalidSessionIdError):
        cache.get_session("")


def test_session_not_found():
    cache = BoundedSessionCache(max_sessions=5, ttl_minutes=60)
    random_uuid = str(uuid.uuid4())
    with pytest.raises(SessionNotFoundError):
        cache.get_session(random_uuid)


def test_session_ttl_expiration():
    # Cache with 1-minute TTL
    cache = BoundedSessionCache(max_sessions=5, ttl_minutes=1)
    sid = str(uuid.uuid4())
    summary = create_sample_summary(sid)

    cache.create_session(summary, [], [], session_id=sid)

    # Artificially age the session past TTL (e.g., 2 minutes ago)
    session = cache._cache[sid]
    session.created_at = datetime.now(timezone.utc) - timedelta(minutes=2)

    with pytest.raises(SessionExpiredError):
        cache.get_session(sid)

    # Session should now be purged
    with pytest.raises(SessionNotFoundError):
        cache.get_session(sid)


def test_lru_eviction_at_capacity():
    # Cache capacity = 3
    cache = BoundedSessionCache(max_sessions=3, ttl_minutes=60)
    ids = [str(uuid.uuid4()) for _ in range(3)]

    for sid in ids:
        cache.create_session(create_sample_summary(sid), [], [], session_id=sid)

    assert cache.get_active_session_count() == 3

    # Access session 0 so it becomes recently used
    cache.get_session(ids[0])

    # Now LRU order is: ids[1] (oldest), ids[2], ids[0] (most recently used)
    # Add a 4th session -> ids[1] should be evicted
    id4 = str(uuid.uuid4())
    cache.create_session(create_sample_summary(id4), [], [], session_id=id4)

    assert cache.get_active_session_count() == 3

    # ids[1] must be evicted
    with pytest.raises(SessionNotFoundError):
        cache.get_session(ids[1])

    # ids[0], ids[2], and id4 must still be present
    assert cache.get_session(ids[0]).session_id == ids[0]
    assert cache.get_session(ids[2]).session_id == ids[2]
    assert cache.get_session(id4).session_id == id4


def test_concurrent_access_thread_safety():
    cache = BoundedSessionCache(max_sessions=10, ttl_minutes=60)
    errors = []

    def worker(worker_id: int):
        try:
            for i in range(10):
                sid = str(uuid.uuid4())
                cache.create_session(create_sample_summary(sid), [], [], session_id=sid)
                s = cache.get_session(sid)
                assert s.session_id == sid
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 0
    assert cache.get_active_session_count() <= 10
