# LogsTracker — System Architecture & Technical Specification

LogsTracker is an unauthenticated, lightweight, high-performance log analysis and security event detection system. It employs a decoupled client-server architecture with an asynchronous FastAPI backend and a React + TypeScript frontend.

---

## 1. Core Architectural Model

```mermaid
flowchart TD
    subgraph Client["Frontend (React + Vite + Tailwind CSS)"]
        UI[App Shell & Nav]
        Dropzone[Upload Dropzone & Pre-Validation]
        EmptyState["Clean Empty State (No Mock Data)"]
        Dashboard[KPI Cards, Charts & Evidence Drawer]
        Explorer[Log Explorer Table & Filter Bar]
        LogContext[LogContext: Session State Manager]
    end

    subgraph Server["Backend (FastAPI Asynchronous Engine)"]
        UploadRouter["POST /api/v1/logs/upload"]
        SafeReader["Streaming Byte Guard (25 MB) & Safety Filter"]
        ParserRegistry["Modular Parsers (Auth, Syslog, Web, Generic)"]
        DetectionEngine["Explainable Security Detectors"]
        Redactor["Sensitive Token / Credential Redactor"]
        SessionCache["Bounded In-Memory Cache (LRU + TTL)"]
        QueryRouter["GET /api/v1/logs/{id}/events & /export"]
    end

    Dropzone -->|POST /upload (Multipart Stream)| UploadRouter
    UploadRouter --> SafeReader
    SafeReader --> ParserRegistry
    ParserRegistry --> DetectionEngine
    ParserRegistry --> SessionCache
    DetectionEngine --> SessionCache
    SessionCache --> Redactor
    Redactor -->|Sanitized Analysis Payload| LogContext
    LogContext --> Dashboard
    LogContext --> Explorer
    EmptyState -.->|Replaced on Upload| Dashboard
    Explorer -->|Query Params| QueryRouter
    QueryRouter --> Redactor
```

---

## 2. In-Memory Session & Cache Model

To maintain zero database operational cost on free/low-cost cloud tiers (e.g., Render free tier with 512 MB RAM), session state is maintained in-memory:

- **Bounded Session Capacity (`LOGSTRACKER_MAX_ACTIVE_SESSIONS`)**: Default: 5 active sessions.
- **Session Lifespan (`LOGSTRACKER_SESSION_TTL_MINUTES`)**: Default: 60 minutes.
- **Two-Tier Eviction**:
  1. *Expired Eviction*: Sessions older than the TTL are purged upon any new request.
  2. *LRU Eviction*: When capacity is reached, the least recently accessed session is evicted.
- **Ephemeral Notice**: Sessions do not survive container restarts or redeployments. If an expired analysis ID is accessed, the API returns `404 Not Found`, and the client prompts for a new upload.

---

## 3. Streaming Upload & Safeguard Rules

1. **Max File Size**: 25 MB ceiling enforced via `Content-Length` header check and running chunk byte-counter (HTTP 413).
2. **Max Line Length**: 10,000 characters per line. Overlength lines are truncated and tagged `[TRUNCATED]` to prevent ReDoS and memory bloat.
3. **Max Line Count**: 250,000 lines per file (HTTP 422 if exceeded).
4. **Data Fidelity**: Every line receives a 1-based sequential line index. Unparsed lines are tagged with `is_parsed: false` and kept in the dataset.

---

## 4. Privacy & Credential Redaction

- Log inspection and pattern detection execute against the raw text to ensure accurate heuristic matching.
- **Before log lines are transmitted to the frontend or exported**, all entries pass through `redactor.py`, which strips credentials, passwords, Bearer tokens, and API keys.
