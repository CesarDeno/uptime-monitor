package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denogean/uptime-monitor/internal/db"
	"github.com/denogean/uptime-monitor/internal/ssrf"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	initCtx, initCancel := context.WithTimeout(ctx, 15*time.Second)
	defer initCancel()

	dsn := envOr("DATABASE_URL", "postgres://uptime:uptime_secret@localhost:5432/uptime?sslmode=disable")
	pool, err := db.Connect(initCtx, dsn)
	if err != nil {
		log.Error("database connection failed", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := db.Migrate(initCtx, pool); err != nil {
		log.Error("database migration failed", "err", err)
		os.Exit(1)
	}

	rdb := redis.NewClient(&redis.Options{Addr: envOr("REDIS_ADDR", "localhost:6379")})
	defer rdb.Close()

	srv := &http.Server{
		Addr:              ":" + envOr("API_PORT", "8080"),
		Handler:           newHandler(log, pool, rdb, os.Getenv("API_KEY")),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Info("api listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("api server error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	log.Info("api stopped")
}

//go:embed scalar.html
var scalarHTML []byte

//go:embed openapi.yaml
var openapiYAML []byte

//go:embed favicon.png
var faviconPNG []byte

func newHandler(log *slog.Logger, pool *pgxpool.Pool, rdb *redis.Client, apiKey string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(scalarHTML)
	})

	mux.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		_, _ = w.Write(openapiYAML)
	})

	mux.HandleFunc("GET /favicon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(faviconPNG)
	})

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if pool == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unhealthy"})
			return
		}
		if err := pool.Ping(r.Context()); err != nil {
			log.Error("health ping failed", "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unhealthy"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /api/v1/monitors", func(w http.ResponseWriter, r *http.Request) {
		monitors, err := db.ListMonitors(r.Context(), pool)
		if err != nil {
			log.Error("list monitors failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to list monitors")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"monitors": monitors})
	})

	mux.HandleFunc("POST /api/v1/monitors", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r, apiKey) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		var req struct {
			Name            string `json:"name"`
			URL             string `json:"url"`
			IntervalSeconds int    `json:"interval_seconds"`
			TimeoutMS       int    `json:"timeout_ms"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json body")
			return
		}

		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, "name is required")
			return
		}
		parsedURL, err := ssrf.ValidateURL(req.URL)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.IntervalSeconds == 0 {
			req.IntervalSeconds = 60
		}
		if req.IntervalSeconds < 15 {
			writeError(w, http.StatusBadRequest, "interval_seconds must be >= 15")
			return
		}
		if req.TimeoutMS == 0 {
			req.TimeoutMS = 5000
		}
		if req.TimeoutMS < 500 || req.TimeoutMS > 30000 {
			writeError(w, http.StatusBadRequest, "timeout_ms must be between 500 and 30000")
			return
		}

		m, err := db.CreateMonitor(r.Context(), pool, req.Name, parsedURL.String(), req.IntervalSeconds, req.TimeoutMS)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				writeError(w, http.StatusConflict, "monitor url already exists")
				return
			}
			log.Error("create monitor failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to create monitor")
			return
		}

		if rdb != nil {
			if err := rdb.Publish(r.Context(), "monitors:events", strconv.FormatInt(m.ID, 10)).Err(); err != nil {
				log.Warn("publish monitor event failed", "monitor_id", m.ID, "err", err)
			}
		}
		writeJSON(w, http.StatusCreated, m)
	})

	mux.HandleFunc("GET /api/v1/monitors/{id}/checks", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "invalid monitor id")
			return
		}
		limit := 50
		if qLimit := r.URL.Query().Get("limit"); qLimit != "" {
			if n, err := strconv.Atoi(qLimit); err == nil && n > 0 && n <= 100 {
				limit = n
			}
		}

		checks, err := db.ListChecks(r.Context(), pool, id, limit)
		if err != nil {
			log.Error("list checks failed", "monitor_id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "failed to list checks")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"checks": checks})
	})

	return withMiddleware(log, mux)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func withMiddleware(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")

		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		log.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func authorized(r *http.Request, apiKey string) bool {
	if apiKey == "" {
		return false
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(apiKey)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
