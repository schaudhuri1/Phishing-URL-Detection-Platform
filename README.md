# Sentinel — Phishing URL Detection Platform

A full-stack security tool that analyses submitted URLs for phishing
indicators using multiple threat-intelligence sources, heuristic rules, and
a blended risk score, then generates downloadable incident investigation
reports.

**Stack:** React (Vite) · Node.js / Express · VirusTotal API · AbuseIPDB API

---

## Features

- **Multi-source threat intelligence** — queries the [VirusTotal](https://www.virustotal.com/) URL/domain reputation API and the [AbuseIPDB](https://www.abuseipdb.com/) IP reputation API for every submission.
- **Heuristic analysis engine** — a rules engine that inspects URL structure (IP-literal hosts, `@` obfuscation, excessive subdomains, punycode/homograph hosts, URL shorteners, brand-impersonation keywords, suspicious TLDs, etc.) and scores each finding.
- **Blended risk scoring** — combines VirusTotal engine consensus, AbuseIPDB confidence score, and heuristic findings into a single 0–100 score and a Low / Medium / High / Critical classification. Weights automatically re-normalise if an API key isn't configured, so the tool degrades gracefully.
- **Investigation dashboard** — a SOC-style UI showing the risk gauge, score breakdown, IOC details (URL, hostname, domain, resolved IPs), flagged antivirus engines, and every heuristic finding with severity.
- **Scan history** — every scan is persisted (via a local JSON datastore) and browsable from a history sidebar, with dashboard counters by severity.
- **Incident report generation** — one click generates a PDF investigation report per scan, including IOC summary, severity classification, threat-intel findings, heuristic findings, and a severity-appropriate remediation playbook.

## Architecture

```
phishing-detector/
├── backend/                  Express API
│   ├── server.js             App entrypoint
│   └── src/
│       ├── routes/           /api/scan, /api/scans, /api/scans/:id/report, /api/stats
│       ├── services/
│       │   ├── virusTotalService.js   VirusTotal URL + domain lookups
│       │   ├── abuseIPDBService.js    DNS resolution + AbuseIPDB IP checks
│       │   ├── heuristicService.js    Rule-based URL scoring
│       │   ├── riskScoreService.js    Weighted blend of all three signals
│       │   └── reportService.js       PDFKit incident report generation
│       ├── utils/urlParser.js         URL normalisation & decomposition
│       └── data/store.js              lowdb JSON persistence for scan history
│
└── frontend/                 React (Vite) dashboard
    └── src/
        ├── components/        ScanForm, RiskGauge, ScoreBreakdown, IocDetails,
        │                      IntelCards, FindingsList, ScanHistory, StatStrip
        ├── api/client.js      Fetch wrapper around the backend API
        └── App.jsx
```

### How a scan works

1. The frontend posts the submitted URL to `POST /api/scan`.
2. The backend normalises and decomposes the URL (`urlParser.js`).
3. In parallel, it runs heuristic analysis and queries VirusTotal + AbuseIPDB (resolving the hostname to an IP first).
4. `riskScoreService.js` blends the three signals into an overall score and severity.
5. The full result is persisted and returned to the frontend, which renders the dashboard and makes the scan available in history.
6. `GET /api/scans/:id/report` streams a generated PDF for that scan on demand.

## Setup

### Prerequisites

- Node.js 18+
- Free API keys from [VirusTotal](https://www.virustotal.com/gui/join-us) and [AbuseIPDB](https://www.abuseipdb.com/register) (the app runs without them, but threat-intel signals will show as unavailable and the score will rely on heuristics alone)

### 1. Backend

```bash
cd backend
npm install
cp .env.example .env
# edit .env and paste in your VIRUSTOTAL_API_KEY and ABUSEIPDB_API_KEY
npm run dev
```

The API starts on `http://localhost:4000`. Health check: `GET /api/health`.

### 2. Frontend

```bash
cd frontend
npm install
cp .env.example .env
npm run dev
```

The dashboard starts on `http://localhost:5173`.

## API Reference

| Method | Endpoint                | Description                                  |
|--------|--------------------------|-----------------------------------------------|
| POST   | `/api/scan`              | Submit `{ "url": "..." }` for analysis        |
| GET    | `/api/scans`             | List scan history (`?limit=`, `?severity=`)   |
| GET    | `/api/scans/:id`         | Retrieve a single scan's full result          |
| GET    | `/api/scans/:id/report`  | Download the PDF investigation report         |
| GET    | `/api/stats`             | Dashboard counts by severity                  |
| GET    | `/api/health`            | Service + API key configuration status        |

## Notes & limitations

- Scan history is stored in a local `db.json` file (via `lowdb`) for simplicity — swap in Postgres/Mongo for production use.
- VirusTotal's free tier is rate-limited (4 requests/minute); the app will surface API errors from either provider directly in the dashboard rather than failing silently.
- The heuristic rule set is intentionally conservative and documented in `heuristicService.js` — extend `SUSPICIOUS_KEYWORDS`, `SUSPICIOUS_TLDS`, or add new rules to tune detection for your use case.
