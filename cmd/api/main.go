package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denogean/uptime-monitor/internal/auth"
	"github.com/denogean/uptime-monitor/internal/db"
	"github.com/denogean/uptime-monitor/internal/ssrf"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

const tokenTTL = 24 * time.Hour

//go:embed scalar.html
var scalarHTML []byte

//go:embed openapi.yaml
var openapiYAML []byte

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	jwtSecret := []byte(os.Getenv("JWT_SECRET"))
	if len(jwtSecret) < 32 {
		log.Error("JWT_SECRET must be at least 32 characters")
		os.Exit(1)
	}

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
		Handler:           newHandler(log, pool, rdb, jwtSecret),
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

func newHandler(log *slog.Logger, pool *pgxpool.Pool, rdb *redis.Client, jwtSecret []byte) http.Handler {
	mux := http.NewServeMux()
	authLimiter := auth.NewRateLimiter(10, time.Minute)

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

	mux.HandleFunc("POST /api/v1/auth/register", func(w http.ResponseWriter, r *http.Request) {
		if !authLimiter.Allow(auth.ClientIP(r)) {
			writeError(w, http.StatusTooManyRequests, "too many requests")
			return
		}

		var req struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json body")
			return
		}

		email, ok := normalizeEmail(req.Email)
		if !ok {
			writeError(w, http.StatusBadRequest, "valid email is required")
			return
		}
		if len(req.Password) < 8 || len(req.Password) > 72 {
			writeError(w, http.StatusBadRequest, "password must be between 8 and 72 characters")
			return
		}

		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			log.Error("hash password failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to create user")
			return
		}

		u, err := db.CreateUser(r.Context(), pool, email, hash)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				writeError(w, http.StatusConflict, "email already registered")
				return
			}
			log.Error("create user failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to create user")
			return
		}

		token, err := auth.IssueToken(jwtSecret, u.ID, u.Email, tokenTTL)
		if err != nil {
			log.Error("issue token failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to issue token")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"user":       u,
			"token":      token,
			"expires_in": int(tokenTTL.Seconds()),
		})
	})

	mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if !authLimiter.Allow(auth.ClientIP(r)) {
			writeError(w, http.StatusTooManyRequests, "too many requests")
			return
		}

		var req struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json body")
			return
		}

		email, ok := normalizeEmail(req.Email)
		if !ok || req.Password == "" {
			writeError(w, http.StatusBadRequest, "email and password are required")
			return
		}

		u, err := db.GetUserByEmail(r.Context(), pool, email)
		if err != nil {
			if errors.Is(err, db.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "invalid credentials")
				return
			}
			log.Error("get user failed", "err", err)
			writeError(w, http.StatusInternalServerError, "login failed")
			return
		}
		if !auth.CheckPassword(u.PasswordHash, req.Password) {
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}

		token, err := auth.IssueToken(jwtSecret, u.ID, u.Email, tokenTTL)
		if err != nil {
			log.Error("issue token failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to issue token")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"user":       u,
			"token":      token,
			"expires_in": int(tokenTTL.Seconds()),
		})
	})

	mux.HandleFunc("GET /api/v1/monitors", func(w http.ResponseWriter, r *http.Request) {
		userID, ok := optionalUserID(r, jwtSecret)
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid or expired token")
			return
		}

		monitors, err := db.ListMonitors(r.Context(), pool, userID)
		if err != nil {
			log.Error("list monitors failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to list monitors")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"monitors": monitors})
	})

	mux.HandleFunc("POST /api/v1/monitors", func(w http.ResponseWriter, r *http.Request) {
		claims, ok := requireClaims(r, jwtSecret)
		if !ok {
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
		if req.IntervalSeconds < 60 {
			writeError(w, http.StatusBadRequest, "interval_seconds must be >= 60")
			return
		}
		if req.TimeoutMS == 0 {
			req.TimeoutMS = 5000
		}
		if req.TimeoutMS < 500 || req.TimeoutMS > 30000 {
			writeError(w, http.StatusBadRequest, "timeout_ms must be between 500 and 30000")
			return
		}

		m, err := db.CreateMonitor(r.Context(), pool, claims.UserID, req.Name, parsedURL.String(), req.IntervalSeconds, req.TimeoutMS)
		if err != nil {
			if errors.Is(err, db.ErrMonitorLimitReached) {
				writeError(w, http.StatusForbidden, "monitor limit reached (max 5 per user)")
				return
			}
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

	mux.HandleFunc("DELETE /api/v1/monitors/{id}", func(w http.ResponseWriter, r *http.Request) {
		claims, ok := requireClaims(r, jwtSecret)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "invalid monitor id")
			return
		}

		if err := db.DeleteMonitor(r.Context(), pool, id, claims.UserID); err != nil {
			if errors.Is(err, db.ErrNotFound) {
				writeError(w, http.StatusNotFound, "monitor not found")
				return
			}
			log.Error("delete monitor failed", "monitor_id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "failed to delete monitor")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /api/v1/monitors/{id}/checks", func(w http.ResponseWriter, r *http.Request) {
		userID, ok := optionalUserID(r, jwtSecret)
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid or expired token")
			return
		}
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

		checks, err := db.ListChecks(r.Context(), pool, id, userID, limit)
		if err != nil {
			if errors.Is(err, db.ErrNotFound) {
				writeError(w, http.StatusNotFound, "monitor not found")
				return
			}
			log.Error("list checks failed", "monitor_id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "failed to list checks")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"checks": checks})
	})

	return withMiddleware(log, mux)
}

func normalizeEmail(raw string) (string, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", false
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed || !strings.Contains(addr.Address, ".") {
		return "", false
	}
	return addr.Address, true
}

func requireClaims(r *http.Request, jwtSecret []byte) (auth.Claims, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return auth.Claims{}, false
	}
	claims, err := auth.VerifyToken(jwtSecret, token)
	if err != nil {
		return auth.Claims{}, false
	}
	return claims, true
}

func optionalUserID(r *http.Request, jwtSecret []byte) (*int64, bool) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return nil, true
	}
	claims, ok := requireClaims(r, jwtSecret)
	if !ok {
		return nil, false
	}
	return &claims.UserID, true
}

//go:embed favicon.png
var faviconPNG []byte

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
