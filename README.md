# LogsTracker

LogsTracker is an enterprise-grade, lightweight log analysis and security event detection platform. It provides deterministic multi-format log parsing, explainable heuristic threat detection, analyst triage workflows (TP/FP assessment), and publication-quality PDF incident escalation reporting—all operating entirely in-memory with zero external database dependencies.

**[Live Demo — Open LogsTracker](https://logs-tracker1.vercel.app/)**

---

## Features

- **Multi-Format Log Ingestion**: Parses Linux Auth/SSH, BSD Syslog (RFC 3164), Nginx/Apache Combined web access, and structured application runtime logs up to 25 MB.
- **Complete Line Accounting & Raw Preservation**: Retains every ingested line with 1-based sequential numbering. Unparsed, corrupt, or unrecognized lines are tagged as UNKNOWN and preserved with their raw text—never silently discarded.
- **Explainable Threat Detection**: Deterministic rules identify SSH brute-force attempts, web directory traversal probes, automated security scanners (Nikto, sqlmap), and rapid error surges.
- **SOC Investigation Drawer**: Inspect individual findings with linked line numbers, timeline visualizations, source IP analysis, targeted usernames, and MITRE ATT&CK mappings.
- **Analyst Assessment Workflow**: Document investigation notes, assign verdicts (`True Positive`, `False Positive`, `True Negative`, `False Negative`), and evaluate precision, recall, and F1-score against synthetic ground truth.
- **Publication-Grade PDF Reporting**: Generate multi-page, 10-section executive and technical escalation reports with visual timelines, evidentiary tables, and analyst sign-offs.
- **Privacy-First Redaction**: Automatically masks passwords, Bearer tokens, JWTs, AWS access keys, and private key blocks before UI rendering or export.

---

## Technology Stack

- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS, Recharts, Lucide React, Axios
- **Backend**: Python 3.12+, FastAPI, Uvicorn, Pydantic v2, ReportLab, python-multipart, charset-normalizer
- **Testing**: Pytest & HTTPX TestClient (64 automated tests covering parsers, detectors, safeguards, caching, and PDF generation)

---

## How It Works

```text
Upload (.log / .txt) ──> Grammar Detection ──> Modular Parsing & Line Accounting
                                                       │
                           ┌───────────────────────────┴───────────────────────────┐
                           ▼                                                       ▼
                 Heuristic Detectors                                       Log Explorer
              (Brute Force, Scanners, Traversal)                       (Filters, Search, Timeline)
                           │                                                       │
                           ▼                                                       ▼
                SOC Investigation Drawer                                Sanitized Data Export
             (Assess TP/FP & Add Analyst Notes)                           (CSV, JSON, PDF Report)
```

1. **Ingest**: Upload raw logs via the web interface. Files are decoded and streamed entirely in memory.
2. **Parse & Detect**: Parsers normalize timestamps, severities, hosts, and services. Detection heuristics flag suspicious patterns and attach evidentiary line references.
3. **Investigate**: Triage events in the Log Explorer or open the SOC Drawer to review evidence and classify findings.
4. **Escalate**: Download a sanitized CSV export or generate a comprehensive PDF incident handover report for L2 / IR teams.

---

## Local Installation & Run

### Prerequisites

- **Python**: 3.12 or newer
- **Node.js**: 18.0 or newer (LTS 20+ recommended)
- **Git**

### 1. Clone the Repository

```bash
git clone https://github.com/sachin-kumar-labs/LogsTracker.git
cd LogsTracker
```

### Quick Launch (Windows PowerShell)

Launch both backend and frontend with a single command:

```powershell
.\start_logs_tracker.ps1
```

To stop all running services:
```powershell
.\stop_logs_tracker.ps1
```

---

### Manual Setup & Execution

```powershell
cd backend
python -m venv venv
.\venv\Scripts\activate
# On Linux/macOS: source venv/bin/activate

pip install -r requirements.txt
copy .env.example .env
# On Linux/macOS: cp .env.example .env

python -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

- Backend API: `http://127.0.0.1:8001`
- Interactive API Docs: `http://127.0.0.1:8001/docs`

### 3. Frontend Setup

In a new terminal window:

```powershell
cd frontend
npm install
copy .env.example .env
# On Linux/macOS: cp .env.example .env

npm run dev
```

- Application UI: `http://localhost:5173`

### 4. Running Tests

```powershell
cd backend
pytest ../tests/backend -v
```

---

## Supported Formats & Processing Limits

### Supported Log Formats

| Format | Common Sources | Key Extracted Fields |
|---|---|---|
| **Linux Auth / SSH** | `auth.log`, `secure`, `sshd`, `sudo` | Timestamp, host, daemon, client IP, message |
| **Web Server Access** | Nginx, Apache Combined Access Log | Client IP, timestamp, method, path, status, user agent |
| **BSD Syslog** | RFC 3164 daemon logs | Timestamp, hostname, process, severity, message |
| **Application Runtime** | Standard formatted service logs | Datetime, log level, logger name, message body |

*Synthetic benchmark fixtures for all supported formats are provided in `sample_logs/`.*

### Processing Limits

- **Maximum Upload Size**: 25 MB per file
- **Maximum Line Length**: 10,000 characters (lines exceeding this are safely truncated and tagged `[TRUNCATED]` to prevent buffer and ReDoS abuse)
- **Maximum Line Count**: 250,000 lines per file
- **In-Memory Session Limits & TTL**:
  - *Default Configuration*: 3–5 concurrent active sessions with a 60-minute rolling TTL (`MAX_ACTIVE_SESSIONS=3`, `SESSION_TTL_MINUTES=60`).
  - *Live Render Production Deployment*: Configured with 2 active sessions and a 45-minute rolling TTL (`MAX_ACTIVE_SESSIONS=2`, `SESSION_TTL_MINUTES=45`) to optimize memory stability on Render's 512 MB free tier.

---

## Security & Limitations

- **In-Memory Lifespan**: All log entries and analysis sessions reside in RAM with zero database storage. Sessions automatically expire based on configured TTL (60 minutes default; 45 minutes on the live Render deployment) or whenever the server restarts or spins down from inactivity.
- **Unauthenticated Demonstration**: LogsTracker is designed for local triage workflows, training, and portfolio demonstration. It does not implement multi-tenant authentication or access control. Do not upload confidential production logs containing sensitive PII to public instances.
- **Credential Protection**: The built-in redactor automatically masks sensitive values (passwords, tokens, private keys) before data is displayed in the browser or exported to reports.
