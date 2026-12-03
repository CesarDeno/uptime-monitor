<p align="center">
  <img src="cmd/api/favicon.png" width="84" alt="Uptime Monitor Logo" />
</p>

# Uptime Monitor

[![CI](https://github.com/CesarDeno/uptime-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/CesarDeno/uptime-monitor/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.23+-00ADD8?style=flat&logo=go&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat&logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-7-DC382D?style=flat&logo=redis&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat&logo=docker&logoColor=white)

Distributed HTTP availability and latency monitoring service written in **Go**, built with a two-service architecture (`api` + `worker`), PostgreSQL, Redis Pub/Sub, and SSRF protection.

---

## Architecture

```mermaid
flowchart LR
    Client["Client / Cloudflare Tunnel"] -->|HTTPS / REST + Bearer JWT| API["cmd/api (net/http + Scalar)"]
    API -->|Register / Login / Rate Limit| Auth["internal/auth (bcrypt + HS256 JWT)"]
    API -->|Users & scoped monitors| PG[("PostgreSQL 16 (users, monitors, checks)")]
    API -->|Publish monitors:events| Redis[("Redis 7 Pub/Sub")]
    Redis -->|Wake up worker| Worker["cmd/worker (errgroup pool)"]
    PG -->|Due monitors + owner email| Worker
    Worker -->|Store checks & prune 30d| PG
    Worker -->|HTTP GET via NewSafeHTTPClient| Targets["External Endpoints"]
    Worker -->|Publish alerts:uptime / Webhook| Alerts["Redis & Webhooks"]
    Worker -->|Resend API -> owner email| Email["Per-User Email Alerts"]
```

### Key Technical Decisions
* **Multi-user ownership & JWT auth:** Users register with email/password (`bcrypt`), receive a 24h HS256 JWT, and manage up to 5 private monitors whose Resend alerts are sent exclusively to their registered email (while public demo monitors remain visible without login).
* **Bounded concurrency:** `cmd/worker` uses `errgroup.Group` with `SetLimit(concurrency)` and per-check `context.WithTimeout` to prevent goroutine leaks and network saturation.
* **State-change alerting:** On `UP` ↔ `DOWN` transitions, `cmd/worker` publishes events to Redis (`alerts:uptime`), dispatches optional webhooks, and sends **Resend** email alerts directly to the monitor owner's registered email (falling back to `ALERT_EMAIL_TO` for public monitors).
* **SSRF protection:** `internal/ssrf` validates URL schemes/hosts on creation and blocks private, loopback, link-local, and `.internal` IPs **after DNS resolution** (`NewSafeHTTPClient`) before opening a TCP socket.
* **Explicit SQL without ORMs:** `internal/db` uses `pgx/v5` with an explicitly configured connection pool, embedded migrations (`//go:embed`), and `LATERAL JOIN` queries to compute 24-hour uptime percentages.
* **Automatic 30-day retention:** `cmd/worker` prunes check history older than 30 days on startup and every 24 hours (`PruneOldChecks`) to keep PostgreSQL storage bounded.
* **Production hygiene:** OS-signal graceful shutdown, HTTP security headers, per-IP rate limiting on auth routes, and structured JSON logging via `slog`.

---

## Project Structure

```text
uptime-monitor/
├── cmd/
│   ├── api/            # REST API, Scalar/OpenAPI docs, security headers, and logging
│   └── worker/         # Concurrent health-check worker, retention, and alerts
├── internal/
│   ├── auth/           # bcrypt password hashing, HS256 JWT, and IP rate limiter
│   ├── db/             # pgx/v5 pool, scoped queries, and state-change tracking
│   └── ssrf/           # URL validation and DNS-safe HTTP DialContext
├── migrations/         # Embedded SQL schema
├── .github/workflows/  # CI running go vet and go test -race
├── Dockerfile          # Multi-stage build for api and worker
└── docker-compose.yml  # Isolated stack (Postgres, Redis, API, Worker, Cloudflared)
```

---

## Quick Start (Docker)

```bash
cp .env.example .env
# Set a 32+ char JWT_SECRET in .env
docker compose up -d --build
```

The API will listen locally on `http://127.0.0.1:8090`.

---

## API Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Service health and PostgreSQL ping |
| `POST` | `/api/v1/auth/register` | Public (rate-limited) | Register user and return 24h JWT |
| `POST` | `/api/v1/auth/login` | Public (rate-limited) | Authenticate and return 24h JWT |
| `GET` | `/api/v1/monitors` | Optional Bearer JWT | Public demo monitors without token; user's own monitors with JWT |
| `POST` | `/api/v1/monitors` | Bearer JWT | Register a private monitor (max 5/user, min interval `60s`) |
| `DELETE` | `/api/v1/monitors/{id}` | Bearer JWT | Delete a monitor owned by the authenticated user |
| `GET` | `/api/v1/monitors/{id}/checks` | Optional Bearer JWT | Recent check history for public or owned monitors (`?limit=50`) |

### Usage Examples

**Register & get a JWT:**
```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:8090/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"dev@example.com","password":"strong-password-123"}' | jq -r .token)
```

**Create a monitor:**
```bash
curl -X POST http://127.0.0.1:8090/api/v1/monitors \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"My Site","url":"https://example.com","interval_seconds":60,"timeout_ms":5000}'
```

**Fetch current status (`GET /api/v1/monitors`):**
```json
{
  "monitors": [
    {
      "id": 1,
      "name": "My Site",
      "url": "https://example.com",
      "interval_seconds": 60,
      "timeout_ms": 5000,
      "is_active": true,
      "created_at": "2026-12-03T04:00:00Z",
      "last_up": true,
      "last_latency_ms": 142,
      "last_checked_at": "2026-12-03T04:01:00Z",
      "uptime_24h_pct": 100
    }
  ]
}
```

---

## Local Tests

```bash
go vet ./...
go test -v ./...
```
