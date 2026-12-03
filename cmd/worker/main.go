package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/denogean/uptime-monitor/internal/db"
	"github.com/denogean/uptime-monitor/internal/ssrf"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/errgroup"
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

	concurrency := 5
	if n, err := strconv.Atoi(os.Getenv("WORKER_CONCURRENCY")); err == nil && n > 0 && n <= 50 {
		concurrency = n
	}
	webhookURL := os.Getenv("ALERT_WEBHOOK_URL")
	client := ssrf.NewSafeHTTPClient()

	pubsub := rdb.Subscribe(ctx, "monitors:events")
	defer pubsub.Close()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	log.Info("worker started", "concurrency", concurrency)
	runBatch(ctx, log, pool, rdb, client, concurrency, webhookURL)

	for {
		select {
		case <-ctx.Done():
			log.Info("worker stopping")
			return
		case <-ticker.C:
			runBatch(ctx, log, pool, rdb, client, concurrency, webhookURL)
		case _, ok := <-pubsub.Channel():
			if !ok {
				return
			}
			runBatch(ctx, log, pool, rdb, client, concurrency, webhookURL)
		}
	}
}

func runBatch(ctx context.Context, log *slog.Logger, pool *pgxpool.Pool, rdb *redis.Client, client *http.Client, concurrency int, webhookURL string) {
	monitors, err := db.DueMonitors(ctx, pool)
	if err != nil {
		log.Error("fetch due monitors failed", "err", err)
		return
	}
	if len(monitors) == 0 {
		return
	}

	var g errgroup.Group
	g.SetLimit(concurrency)

	for _, m := range monitors {
		m := m
		g.Go(func() error {
			if ctx.Err() != nil {
				return nil
			}
			probeOne(ctx, log, pool, rdb, client, m, webhookURL)
			return nil
		})
	}
	_ = g.Wait()
}

func probeOne(ctx context.Context, log *slog.Logger, pool *pgxpool.Pool, rdb *redis.Client, client *http.Client, m db.Monitor, webhookURL string) {
	check := checkURL(ctx, client, m)

	changed, err := db.RecordCheck(ctx, pool, check)
	if err != nil {
		log.Error("record check failed", "monitor_id", m.ID, "err", err)
		return
	}

	if !changed {
		return
	}

	status := "DOWN"
	if check.IsUp {
		status = "UP"
	}
	payload, err := json.Marshal(map[string]any{
		"monitor_id":  m.ID,
		"name":        m.Name,
		"url":         m.URL,
		"status":      status,
		"status_code": check.StatusCode,
		"latency_ms":  check.LatencyMS,
		"error":       check.ErrorMessage,
	})
	if err != nil {
		log.Error("marshal alert payload failed", "monitor_id", m.ID, "err", err)
		return
	}

	if err := rdb.Publish(ctx, "alerts:uptime", payload).Err(); err != nil {
		log.Warn("publish alert failed", "monitor_id", m.ID, "err", err)
	}
	log.Warn("monitor state changed", "monitor", m.Name, "status", status)

	if webhookURL != "" {
		sendWebhook(ctx, log, client, webhookURL, payload)
	}
}

func checkURL(ctx context.Context, client *http.Client, m db.Monitor) db.Check {
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(m.TimeoutMS)*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, m.URL, nil)
	if err != nil {
		return db.Check{MonitorID: m.ID, IsUp: false, ErrorMessage: err.Error()}
	}
	req.Header.Set("User-Agent", "denogean-uptime-monitor/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	latencyMS := int(time.Since(start).Milliseconds())

	check := db.Check{
		MonitorID: m.ID,
		LatencyMS: latencyMS,
	}
	if err != nil {
		check.IsUp = false
		check.ErrorMessage = err.Error()
		return check
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	check.StatusCode = resp.StatusCode
	check.IsUp = resp.StatusCode >= 200 && resp.StatusCode < 400
	return check
}

func sendWebhook(ctx context.Context, log *slog.Logger, client *http.Client, webhookURL string, payload []byte) {
	wCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(wCtx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		log.Warn("build webhook request failed", "err", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		log.Warn("send webhook failed", "err", err)
		return
	}
	_ = resp.Body.Close()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
