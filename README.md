# LogsTracker

> **Track Logs. Detect Patterns. Identify Threats.**

LogsTracker is an enterprise-grade, lightweight, full-stack log analysis and security event detection platform designed for practical SOC Analyst L1/L2 training, triage analysis, incident escalation reporting, and portfolio demonstration.

It provides deterministic multi-format log parsing, explainable heuristic security event detection, privacy-first credential redaction, interactive analyst assessment workflows (TP/FP/TN/FN), ground-truth evaluation metrics, and publication-quality multi-page PDF escalation reporting without requiring any external database.

---

## 1. Project Purpose & Capabilities

LogsTracker is built to address the day-to-day challenges of log triage and security event investigation:
- **Ingest Real Logs**: Upload `.log` and `.txt` files up to 25 MB with instantaneous grammar and format detection.
- **Deterministic Multi-Format Parsing**: Modular regex parsers for Linux Auth/SSH, BSD/IETF Syslog, Nginx/Apache Combined Access, and Application runtime logs.
- **Preserve Data Fidelity**: 100% line accounting. Unparsed or malformed lines are preserved with 1-based sequential line ordering; no lines are ever silently dropped.
- **Explainable Security Rules**: Deterministic heuristic rules detect brute-force attempts, path traversal, scanner reconnaissance, and rapid error bursts.
- **SOC Analyst Investigation Drawer**: Detailed drill-down into detected anomalies, evidentiary lines, IP intelligence, user targets, and timestamps.
- **Analyst Assessment & Ground-Truth Evaluation**: Record analyst assessment verdicts (`True Positive`, `False Positive`, `True Negative`, `False Negative`), document investigation notes, and compute precision, recall, and F1-score against synthetic ground truth.
- **Ready-to-Escalate PDF Reporting**: Generate publication-grade, multi-page PDF escalation reports with executive summaries, visual timelines, full evidentiary logs, MITRE ATT&CK mapping, and analyst sign-offs.
- **Privacy & Redaction**: Automatic redaction of passwords, Bearer tokens, JWTs, AWS credentials, API keys, and private keys prior to UI transmission or export.
- **Zero Fabricated Metrics**: Every metric, visualization, and finding is computed directly from actual uploaded log entries.
- **Clean Enterprise Light Theme**: Designed under the principle *"Professional in Appearance, Simple in Experience, Powerful in Functionality"* using a modern Microsoft/Azure-inspired enterprise palette.

---

## 2. Technology Stack

### Backend
- **Language**: Python 3.12+
- **Web Framework**: FastAPI (asynchronous ASGI framework)
- **ASGI Server**: Uvicorn
- **Data Validation & Typing**: Pydantic v2 & Pydantic-Settings
- **Multipart Form Parsing**: python-multipart
- **Encoding Normalizer**: charset-normalizer
- **PDF Report Engine**: ReportLab 5 & PyMuPDF
- **Testing**: Pytest & HTTPX TestClient (64 passing automated tests)

### Frontend
- **Framework**: React 19 (TypeScript)
- **Build Tool**: Vite 8
- **Styling**: Tailwind CSS
- **HTTP Client**: Axios
- **Data Visualization**: Recharts
- **Iconography**: Lucide React
- **Routing**: React Router

---

## 3. Prerequisites

Ensure you have the following installed on your machine before running LogsTracker:

- **Python**: Version 3.12 or newer (`python --version` or `python3 --version`)
- **pip**: Python package manager (`pip --version`)
- **Node.js**: Version 18.0.0 or newer — LTS 20+ recommended (`node --version`)
- **npm**: Version 9.0.0 or newer (`npm --version`)
- **Git**: For version control and cloning (`git --version`)
- **Operating System**: Cross-platform (Windows 10/11, macOS 12+, or modern Linux)

---

## 4. Project Directory Structure

```text
LogsTracker/
├── backend/
│   ├── app/
│   │   ├── __init__.py               # Package initializer
│   │   ├── main.py                   # FastAPI application, exception handlers, REST routes
│   │   ├── config.py                 # Centralized environment settings (Port 8001)
│   │   ├── models.py                 # Pydantic schemas (ParsedLogEntry, SecurityFinding, etc.)
│   │   ├── cache.py                  # In-memory thread-safe LRU + TTL session store
│   │   ├── redactor.py               # Credential & token redaction engine
│   │   ├── safeguards.py             # ASGI body limiter, line truncation, size boundaries
│   │   ├── parsers.py                # Modular parser registry and format normalization
│   │   ├── analyzer.py               # Severity aggregation, IP frequencies, timeline metrics
│   │   ├── detector.py               # Heuristic security event detection rules
│   │   ├── evaluation.py             # Ground-truth evaluation & confusion matrix metrics
│   │   ├── exporters.py              # Sanitized CSV and JSON report generators
│   │   ├── pdf_generator.py          # Multi-page ReportLab escalation PDF generator
│   │   └── routers/
│   │       ├── __init__.py           # Router package initializer
│   │       └── logs.py               # REST API endpoints for logs, findings, and reports
│   │
│   ├── requirements.txt              # Pinned backend dependencies
│   ├── .env.example                  # Backend environment variable template
│   └── Dockerfile                    # Container deployment specification
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── Header.tsx                    # Enterprise navigation bar with engine status
│   │   │   ├── Sidebar.tsx                   # Enterprise navigation sidebar
│   │   │   ├── UploadDropzone.tsx            # Drag-and-drop file ingestion zone
│   │   │   ├── EmptyState.tsx                # Genuine pre-upload empty state (no mock data)
│   │   │   ├── SummaryCards.tsx              # KPI cards (total, parsed, unparsed, success rate)
│   │   │   ├── SeverityDistribution.tsx      # Severity distribution chart
│   │   │   ├── LogActivityChart.tsx          # Interactive timeline event volume chart
│   │   │   ├── SecurityFindingsList.tsx      # Detected threat cards with inspect triggers
│   │   │   ├── EvidenceModal.tsx             # Modal displaying cited line numbers & details
│   │   │   ├── FindingInvestigationDrawer.tsx# Full SOC incident triage drawer (notes, TP/FP)
│   │   │   ├── ReportConfigModal.tsx         # Escalation PDF configuration dialog
│   │   │   ├── EvaluationDashboard.tsx       # Confusion matrix & benchmark accuracy metrics
│   │   │   └── LogExplorer.tsx               # Interactive log table with filters & pagination
│   │   ├── services/
│   │   │   └── api.ts                        # Axios API client functions
│   │   ├── types/
│   │   │   └── index.ts                      # Shared TypeScript interfaces and enums
│   │   ├── App.tsx                           # Main dashboard coordinator
│   │   ├── main.tsx                          # React root entrypoint
│   │   └── index.css                         # Tailwind CSS enterprise styling
│   │
│   ├── public/                               # Static favicon and branding assets
│   ├── package.json                          # Frontend dependencies and scripts
│   ├── tsconfig.json                         # TypeScript project configuration
│   ├── .env.example                          # Frontend environment variable template
│   └── vite.config.ts                        # Vite build configuration
│
├── sample_logs/                              # 100% synthetic test fixtures
│   ├── auth_bruteforce_sample.log            # Linux auth SSH brute-force fixture
│   ├── nginx_web_scan_sample.log             # Web scanner & directory traversal fixture
│   ├── syslog_standard_sample.log            # Standard BSD syslog (RFC 3164) fixture
│   ├── app_runtime_sample.log                # Application runtime error burst fixture
│   ├── malformed_test_sample.log             # Mixed corrupt & unparsed line fixture
│   └── README.md                             # Synthetic fixture documentation
│
├── tests/
│   └── backend/                              # Pytest automated test suite (64 tests)
│       ├── conftest.py                       # Pytest fixtures and backend path configuration
│       ├── test_health.py                    # Health & root endpoint tests
│       ├── test_models.py                    # Pydantic validation tests
│       ├── test_cache.py                     # LRU eviction, TTL expiration, concurrency tests
│       ├── test_redactor.py                  # Credential redaction & false-positive tests
│       ├── test_safeguards.py                # Line length, count, and size limit tests
│       ├── test_asgi_guard.py                # Protocol-level ASGI size guard tests
│       ├── test_asgi_middleware.py           # ASGI middleware stream tests
│       ├── test_parsers.py                   # Modular parser and format detection tests
│       ├── test_detector.py                  # Security heuristic detection rule tests
│       ├── test_pdf_report.py                # ReportLab PDF generation & pagination tests
│       └── test_api.py                       # End-to-end upload and export workflow tests
│
├── docs/
│   ├── ARCHITECTURE.md                       # System architecture and technical design
│   ├── SUPPORTED_FORMATS.md                  # Supported log formats and regex specs
│   └── DETECTION_RULES.md                    # Security detection rule taxonomy
│
├── .gitignore
└── README.md
```

---

## 5. Security Safeguards & Processing Boundaries

| Guard / Boundary | Ceiling | Enforcement Layer | Behavior on Violation |
|---|---|---|---|
| **Request Body Size** | 26 MB (25 MB + 1 MB multipart buffer) | ASGI Middleware (`RequestSizeLimitMiddleware`) | Immediate rejection with `HTTP 413 Payload Too Large` via `Content-Length` header check or streamed chunk byte counter before multipart spooling |
| **Individual File Size** | 25 MB (26,214,400 bytes) | Application Safeguard (`validate_file_size`) | `HTTP 413 Payload Too Large` |
| **Line Length** | 10,000 characters | Processing Safeguard (`sanitize_line`) | Overlength lines truncated to 10,000 characters and tagged ` [TRUNCATED]` to prevent ReDoS and memory abuse |
| **Line Count** | 250,000 lines | Streaming Guard (`validate_line_count`) | `HTTP 422 Unprocessable Entity` |
| **Active Sessions** | 5 concurrent sessions | In-Memory Cache (`SessionCache`) | Bounded capacity; thread-safe LRU eviction of the oldest accessed session |
| **Session Lifetime** | 60 minutes (3,600s) | In-Memory Cache (`SessionCache`) | Lazy purge on access + active `purge_expired()` |
| **Error Exposure** | N/A | Global Exception Handlers (`main.py`) | Sanitized errors; internal tracebacks and filesystem paths hidden |

---

## 6. Security Detection Catalog

LogsTracker uses **deterministic, explainable heuristic rules** to identify suspicious patterns in parsed log streams:

1. **`RULE_AUTH_BRUTE_FORCE_PATTERN`** (Severity: `HIGH`)
   - **Category**: Identity & Access Control
   - **MITRE ATT&CK**: T1110.001 (Brute Force: Password Guessing)
   - **Logic**: Detects $\ge 5$ failed authentication attempts (`Failed password`, `authentication failure`) originating from the same source IP within a rolling 300-second window.
   - **Evidence Attached**: Source IP address, targeted username(s), total failure count, and exact 1-based line numbers.

2. **`RULE_RAPID_ERROR_BURST`** (Severity: `MEDIUM`)
   - **Category**: Operational Reliability & Availability
   - **Logic**: Detects a surge of $\ge 20$ `ERROR` or `CRITICAL` log events within a 60-second window.
   - **Evidence Attached**: Impacted services/loggers, start/end timestamps, error volume, and exact line numbers.

3. **`RULE_WEB_PATH_TRAVERSAL`** (Severity: `HIGH`)
   - **Category**: Web Application Security
   - **MITRE ATT&CK**: T1083 (File and Directory Discovery)
   - **Logic**: Detects HTTP requests containing directory traversal sequences (`../`, `..\`, `%2e%2e%2f`) or sensitive system file probes (`/etc/passwd`, `/etc/shadow`, `win.ini`, `.env`, `.git/config`).
   - **Evidence Attached**: Client IP, target URI, HTTP status code, and exact line numbers.

4. **`RULE_SUSPICIOUS_SCANNER`** (Severity: `MEDIUM`)
   - **Category**: Automated Reconnaissance
   - **MITRE ATT&CK**: T1595.002 (Active Scanning: Vulnerability Scanning)
   - **Logic**: Detects requests originating from known security scanning tools identified via User-Agent strings (e.g., `nikto`, `sqlmap`, `masscan`, `acunetix`, `nmap`) or $\ge 15$ HTTP 404 responses from a single IP.
   - **Evidence Attached**: Source IP, User-Agent header, sample requested paths, and exact line numbers.

> [!IMPORTANT]
> **Conservative Threat Taxonomy**: LogsTracker classifies findings as **"Suspicious Patterns"** or **"Pattern Anomalies"**. It never claims an active compromise without operational corroboration.

---

## 7. SOC Incident Investigation & PDF Reporting Workflow

LogsTracker provides a full SOC triage lifecycle within the browser:

```
Upload Log File ──> Heuristic Detection ──> Interactive Investigation Drawer
                                                          │
                              ┌───────────────────────────┴───────────────────────────┐
                              ▼                                                       ▼
                Analyst Assessment Verdict                               Publication-Quality Escalation PDF
           [True Positive / False Positive / etc.]                                    Report
                              │                                                       │
                              ▼                                                       ▼
                 Ground-Truth Evaluation Metric                         Ready for Handover to L2 / IR Team
               [Precision, Recall, F1, Accuracy]                         (No App Required to Read Evidence)
```

1. **Investigate**: Click **Inspect** on any detected finding to open the SOC Investigation Drawer. View aggregated timelines, involved usernames, target IPs, and linked log evidence.
2. **Assess**: Record an analyst verdict (`True Positive`, `False Positive`, `True Negative`, `False Negative`), classification notes, and escalation justification.
3. **Evaluate**: Navigate to the **Evaluation** view to inspect overall detection precision, recall, specificity, and confusion matrix accuracy against benchmark data.
4. **Export Report**: Generate a publication-quality, multi-page PDF escalation document with executive summary cards, visual activity charts, MITRE ATT&CK mapping, complete evidentiary telemetry, and formal sign-off sections.

---

## 8. REST API Reference

All application endpoints are served under `/api/v1`:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Service health and engine readiness check |
| `GET` | `/` | Root information endpoint with links to OpenAPI docs |
| `POST` | `/api/v1/logs/upload` | Multipart file upload; runs parsing, detection, and caches session |
| `GET` | `/api/v1/logs/{analysis_id}` | Retrieves high-level analysis summary and security findings |
| `GET` | `/api/v1/logs/{analysis_id}/entries` | Paginated, filtered, and sanitized log entries for Log Explorer |
| `GET` | `/api/v1/logs/{analysis_id}/findings` | Retrieves list of detected security findings |
| `POST` | `/api/v1/logs/{analysis_id}/findings/{finding_id}/assessment` | Records analyst verdict (TP/FP/TN/FN) and escalation notes |
| `GET` | `/api/v1/logs/{analysis_id}/findings/{finding_id}/report` | Generates and streams publication-ready SOC Escalation PDF |
| `GET` | `/api/v1/logs/{analysis_id}/evaluation` | Computes confusion matrix and ground-truth benchmark metrics |
| `GET` | `/api/v1/logs/{analysis_id}/export` | Direct download of sanitized CSV or JSON triage export |
| `POST` | `/api/v1/logs/{analysis_id}/export` | Configured export download based on custom column preferences |

---

## 9. Installation & Getting Started

### 1. Clone the Repository
```bash
git clone https://github.com/<your-username>/LogsTracker.git
cd LogsTracker
```

---

### 2. Backend Setup & Startup

The backend runs on **FastAPI** with **Uvicorn**. Local development defaults to port **`8001`** (configured via `LOGSTRACKER_PORT`) to prevent port collision with Splunk running on port 8000.

#### Step 1: Navigate to backend directory
```bash
cd backend
```

#### Step 2: Create and activate a Python virtual environment
* **On Windows (PowerShell):**
  ```powershell
  python -m venv venv
  .\venv\Scripts\activate
  ```
* **On macOS / Linux:**
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  ```

#### Step 3: Install dependencies
```bash
pip install -r requirements.txt
```

#### Step 4: Configure environment variables
* **On Windows:**
  ```powershell
  copy .env.example .env
  ```
* **On macOS / Linux:**
  ```bash
  cp .env.example .env
  ```

#### Step 5: Start the backend server
```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

- **Health Endpoint**: `http://127.0.0.1:8001/api/v1/health`
- **Interactive Swagger Docs**: `http://127.0.0.1:8001/docs`

---

### 3. Frontend Setup & Startup

The frontend is a modern **React 19** application built with **Vite** and **Tailwind CSS**.

#### Step 1: Open a new terminal and navigate to frontend directory
```bash
cd frontend
```

#### Step 2: Install Node.js dependencies
```bash
npm install
```

#### Step 3: Configure environment variables
* **On Windows:**
  ```powershell
  copy .env.example .env
  ```
* **On macOS / Linux:**
  ```bash
  cp .env.example .env
  ```

#### Step 4: Start the Vite development server
```bash
npm run dev
```

Open `http://localhost:5173` in your browser.

#### Step 5: Build frontend for production (optional)
```bash
npm run build
```
Generates an optimized, type-checked production bundle in `frontend/dist/`.

---

### 4. Running Backend Tests

LogsTracker includes a 64-test automated pytest suite covering health checks, Pydantic models, in-memory caching, credential redaction, safety boundaries, ASGI size guards, regex parsers, security heuristic detectors, ReportLab PDF generation, and end-to-end API workflows.

From the `backend` directory (with your virtual environment activated):
```bash
pytest ../tests/backend -v
```
Or from the project root:
```bash
pytest tests/backend -v
```

---

## 10. Synthetic Sample Logs

Five clearly labeled synthetic test fixtures are available in `sample_logs/` using RFC 5737 documentation IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and private IPs:

1. `auth_bruteforce_sample.log`: 6 rapid SSH authentication failures from `192.0.2.45` triggering `RULE_AUTH_BRUTE_FORCE_PATTERN`.
2. `nginx_web_scan_sample.log`: Web access logs containing Nikto, sqlmap, directory traversal (`/etc/passwd`), and `.env` probes triggering `RULE_WEB_PATH_TRAVERSAL` and `RULE_SUSPICIOUS_SCANNER`.
3. `syslog_standard_sample.log`: BSD Syslog (RFC 3164) entries across multiple daemons (systemd, kernel, diskmon, postgresql, nginx).
4. `app_runtime_sample.log`: Formatted application logs featuring warning and error bursts crossing the `RULE_RAPID_ERROR_BURST` threshold.
5. `malformed_test_sample.log`: Mixed file with corrupted binary headers, unformatted strings, and JSON lines verifying 100% line accounting without crashes.

All sample log fixtures are strictly synthetic and free of real personal or organizational data. See [sample_logs/README.md](sample_logs/README.md) for detailed fixture documentation.

---

## 11. Security & Operational Limitations

- **No Authentication in V1**: LogsTracker V1 is designed for local triage and learning demonstrations. It does not implement multi-tenant authentication or RBAC.
- **Session IDs**: Session IDs (UUIDv4) identify in-memory analysis sessions; they are not cryptographic access tokens.
- **In-Memory Lifespan**: Analysis sessions are held in RAM with a 60-minute TTL and max 5 active sessions. Sessions do not persist across backend server restarts.
- **Public Deployment Warning**: Do not upload confidential, proprietary, or regulated production logs containing sensitive PII to any unauthenticated public instance.

---

## 12. License

This project is licensed under the MIT License. See the LICENSE file for details.
