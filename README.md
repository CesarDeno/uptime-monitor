# Uptime Monitor (Go)

Servicio distribuido de monitoreo de disponibilidad y latencia HTTP en Go, compuesto por una API REST (`cmd/api`) y un worker concurrente (`cmd/worker`), respaldado por PostgreSQL y Redis Pub/Sub.

## Arquitectura

* **`cmd/api`**: API REST en `net/http` (Go 1.23) con validación anti-SSRF, autenticación por Bearer Token para mutaciones y graceful shutdown.
* **`cmd/worker`**: Pool de goroutines con `context.WithTimeout` que ejecuta health-checks periódicos, persiste resultados en PostgreSQL y publica cambios de estado (`UP`/`DOWN`) en Redis (`alerts:uptime`) y webhook opcional.
* **`internal/db`**: Pool `pgx/v5`, migraciones embebidas (`//go:embed`) y consultas agregadas de uptime en las últimas 24 h.
* **`internal/ssrf`**: Bloqueo de IPs privadas, loopback y dominios `.local`/`.internal`.

## Ejecución rápida con Docker

```bash
cp .env.example .env
# Edita API_KEY en .env
docker compose up -d --build
```

La API quedará disponible en `http://127.0.0.1:8090`.

## Endpoints

* `GET /health` — Estado de la API y conexión a PostgreSQL.
* `GET /api/v1/monitors` — Lista monitores con último estado, latencia y `% uptime` (24 h).
* `POST /api/v1/monitors` — Crea un monitor (requiere `Authorization: Bearer <API_KEY>`).

```bash
curl -X POST http://127.0.0.1:8090/api/v1/monitors \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"Mi Sitio","url":"https://example.com","interval_seconds":60}'
```

* `GET /api/v1/monitors/{id}/checks?limit=50` — Historial de checks de un monitor.
