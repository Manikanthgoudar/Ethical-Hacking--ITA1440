# DNSGuard – DNS Security Auditor

> **Academic project — Ethical Hacking (ITA1440)**  
> Presented by **Manikanth Goudar (192311300)** · Guided by **Dr. Mayuranathan M**

---

An automated DNS security auditing tool that detects open zone transfers and DNSSEC misconfigurations.

```
Audit Console → NS Discovery → Zone Transfer (AXFR) → DNSSEC Check → Risk Scorer → PDF/JSON Report
```

## Features

| Module | What it checks |
|---|---|
| **NS Discovery** | NS records, A/AAAA addresses, RTT, reachability |
| **Zone Transfer** | AXFR over TCP per nameserver IP, with record preview |
| **DNSSEC** | DNSKEY, DS, RRSIG, chain of trust, algorithm strength |
| **Risk Scorer** | Critical / High / Medium / Low with remediation + RFC refs |
| **Reports** | PDF cover page + findings table; machine-readable JSON |
| **History** | Searchable scan history, score trend chart, delete |

## Quick start (Docker Compose)

```bash
cp .env.example .env          # review and edit if needed
docker compose up --build
```

App: **http://localhost:8080**  
API: **http://localhost:8000/api/docs**

## Local development

### Backend (Python 3.11)

```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --reload
# → http://localhost:8000
```

#### Run backend tests

```bash
cd backend
pip install pytest pytest-asyncio anyio httpx
pytest tests/ -v
```

### Frontend (Node 20+)

```bash
cd frontend
npm install
npm run dev
# → http://localhost:5173  (proxied to backend at :8000)
```

#### Run frontend tests

```bash
npm test
```

#### Build for production

```bash
npm run build        # outputs to frontend/dist/
```

## Project structure

```
├── backend/
│   ├── app/
│   │   ├── modules/
│   │   │   ├── ns_discovery.py     # Stage 1
│   │   │   ├── zone_transfer.py    # Stage 2
│   │   │   ├── dnssec_check.py     # Stage 3
│   │   │   ├── risk_scorer.py      # Stage 4
│   │   │   ├── report.py           # PDF / JSON generation
│   │   │   └── mock_scan.py        # Demo mode fixture data
│   │   ├── api.py                  # FastAPI app + endpoints
│   │   ├── engine.py               # Scan pipeline coordinator (SSE events)
│   │   ├── storage.py              # SQLAlchemy async CRUD
│   │   ├── models.py               # ORM models
│   │   ├── domain_validator.py     # Input validation + SSRF prevention
│   │   └── config.py               # Pydantic settings
│   ├── tests/
│   └── requirements.txt
│
├── frontend/
│   └── src/
│       ├── api/           # Typed API client
│       ├── components/    # UI, layout, charts, results, scan
│       ├── hooks/         # useTheme, useToast
│       ├── lib/           # utils, validation
│       ├── pages/         # Landing, Scan, Results, History, Learn, About
│       └── types/         # Shared TypeScript types
│
├── Dockerfile.backend
├── Dockerfile.frontend
├── docker-compose.yml
├── nginx.conf
└── README.md
```

## API reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Health check |
| `POST` | `/api/scans` | Start a scan `{domain, consent, options}` |
| `GET` | `/api/scans/{id}/events` | SSE progress stream |
| `GET` | `/api/scans/{id}` | Full result JSON |
| `GET` | `/api/scans` | History (pagination, search) |
| `DELETE` | `/api/scans/{id}` | Delete a scan |
| `GET` | `/api/scans/{id}/report.pdf` | Download PDF report |
| `GET` | `/api/scans/{id}/report.json` | Download JSON report |

## Demo mode

Click **"Vulnerable demo"** or **"Safe demo"** on the scan page to load realistic fixture data:

- `vulnerable.example` — open AXFR, deprecated RSASHA1 algorithm, expired RRSIG, no NSEC3
- `example.com` — AXFR refused, DNSSEC not enabled

You can also manually enter **`zonetransfer.me`**, a real domain maintained by [DigiNinja](https://digi.ninja/projects/zonetransferme.php) specifically for AXFR testing.

## Security design

- Mandatory authorisation consent checkbox; consent logged with each scan
- Domain input validated and sanitised server-side; IPs and RFC1918 targets blocked (SSRF prevention)
- Rate limiting: 10 scans/minute per IP
- CORS restricted to configured origins
- Security headers (X-Content-Type-Options, X-Frame-Options, etc.) via nginx
- Only non-intrusive DNS queries; no exploitation or brute force

## Limitations

- AXFR uses TCP; UDP queries use the configured public resolver (not the domain's own authoritative servers for DNSKEY/DS lookups — this is by design for consistency but means DNSSEC results reflect the resolver's view, not an authoritative answer)
- Full DNSSEC cryptographic validation requires the resolver to have DNSSEC validation enabled; querying 8.8.8.8 or 1.1.1.1 provides this
- Zone comparison / diff is score-trend only; fine-grained finding diff is not yet implemented
- Settings page is UI-only; backend settings must be changed via `.env`

## References

- RFC 1035 – Domain names: Implementation and specification
- RFC 4033/4034/4035 – DNS Security Extensions
- RFC 5936 – DNS Zone Transfer Protocol (AXFR)
- RFC 9364 – DNSSEC (BCP 237)
- RFC 2845 – TSIG
- RFC 8624 – DNSSEC Algorithm Recommendations
- RFC 7583 – DNSSEC Key Rollover Timing
- RFC 6781 – DNSSEC Operational Practices
- RFC 5155 – NSEC3
- [dnspython](https://www.dnspython.org)
- [zonetransfer.me](https://digi.ninja/projects/zonetransferme.php) — DigiNinja

---

*For educational and authorised testing only.*
