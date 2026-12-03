package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"time"

	"github.com/denogean/uptime-monitor/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const MaxMonitorsPerUser = 5

var (
	ErrNotFound            = errors.New("not found")
	ErrMonitorLimitReached = errors.New("monitor limit reached")
)

type User struct {
	ID           int64     `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

type Monitor struct {
	ID              int64     `json:"id"`
	UserID          *int64    `json:"user_id,omitempty"`
	IsPublic        bool      `json:"is_public"`
	OwnerEmail      string    `json:"-"`
	Name            string    `json:"name"`
	URL             string    `json:"url"`
	IntervalSeconds int       `json:"interval_seconds"`
	TimeoutMS       int       `json:"timeout_ms"`
	IsActive        bool      `json:"is_active"`
	CreatedAt       time.Time `json:"created_at"`
}

type MonitorSummary struct {
	Monitor
	LastStatus    *bool      `json:"last_up"`
	LastLatencyMS *int       `json:"last_latency_ms"`
	LastCheckedAt *time.Time `json:"last_checked_at"`
	Uptime24hPct  float64    `json:"uptime_24h_pct"`
}

type Check struct {
	ID           int64     `json:"id"`
	MonitorID    int64     `json:"monitor_id"`
	StatusCode   int       `json:"status_code"`
	LatencyMS    int       `json:"latency_ms"`
	IsUp         bool      `json:"is_up"`
	ErrorMessage string    `json:"error_message,omitempty"`
	CheckedAt    time.Time `json:"checked_at"`
}

func Connect(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse db config: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping db: %w", err)
	}
	return pool, nil
}

func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	names, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}
	sort.Strings(names)

	for _, name := range names {
		sqlBytes, err := migrations.Files.ReadFile(name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		if _, err := pool.Exec(ctx, string(sqlBytes)); err != nil {
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
	}
	return nil
}

func CreateUser(ctx context.Context, pool *pgxpool.Pool, email, passwordHash string) (User, error) {
	const q = `
INSERT INTO users (email, password_hash)
VALUES ($1, $2)
RETURNING id, email, password_hash, created_at`

	var u User
	err := pool.QueryRow(ctx, q, email, passwordHash).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.CreatedAt)
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return u, nil
}

func GetUserByEmail(ctx context.Context, pool *pgxpool.Pool, email string) (User, error) {
	const q = `
SELECT id, email, password_hash, created_at
FROM users
WHERE email = $1`

	var u User
	err := pool.QueryRow(ctx, q, email).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("get user: %w", err)
	}
	return u, nil
}

func ListMonitors(ctx context.Context, pool *pgxpool.Pool, userID *int64) ([]MonitorSummary, error) {
	const base = `
SELECT
	m.id, m.user_id, m.is_public, m.name, m.url, m.interval_seconds, m.timeout_ms, m.is_active, m.created_at,
	lc.is_up, lc.latency_ms, lc.checked_at,
	COALESCE(stats.uptime_pct, 100.0) AS uptime_24h_pct
FROM monitors m
LEFT JOIN LATERAL (
	SELECT is_up, latency_ms, checked_at
	FROM checks
	WHERE monitor_id = m.id
	ORDER BY checked_at DESC
	LIMIT 1
) lc ON TRUE
LEFT JOIN LATERAL (
	SELECT ROUND(100.0 * AVG(CASE WHEN is_up THEN 1.0 ELSE 0.0 END), 2) AS uptime_pct
	FROM checks
	WHERE monitor_id = m.id AND checked_at >= NOW() - INTERVAL '24 hours'
) stats ON TRUE`

	var (
		rows pgx.Rows
		err  error
	)
	if userID == nil {
		rows, err = pool.Query(ctx, base+` WHERE m.is_public = TRUE ORDER BY m.id ASC`)
	} else {
		rows, err = pool.Query(ctx, base+` WHERE m.user_id = $1 ORDER BY m.id ASC`, *userID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]MonitorSummary, 0)
	for rows.Next() {
		var s MonitorSummary
		if err := rows.Scan(
			&s.ID, &s.UserID, &s.IsPublic, &s.Name, &s.URL, &s.IntervalSeconds, &s.TimeoutMS, &s.IsActive, &s.CreatedAt,
			&s.LastStatus, &s.LastLatencyMS, &s.LastCheckedAt, &s.Uptime24hPct,
		); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func CreateMonitor(ctx context.Context, pool *pgxpool.Pool, userID int64, name, targetURL string, intervalSec, timeoutMS int) (Monitor, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return Monitor{}, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var count int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM monitors WHERE user_id = $1`, userID).Scan(&count); err != nil {
		return Monitor{}, fmt.Errorf("count user monitors: %w", err)
	}
	if count >= MaxMonitorsPerUser {
		return Monitor{}, ErrMonitorLimitReached
	}

	const q = `
INSERT INTO monitors (user_id, is_public, name, url, interval_seconds, timeout_ms)
VALUES ($1, FALSE, $2, $3, $4, $5)
RETURNING id, user_id, is_public, name, url, interval_seconds, timeout_ms, is_active, created_at`

	var m Monitor
	err = tx.QueryRow(ctx, q, userID, name, targetURL, intervalSec, timeoutMS).Scan(
		&m.ID, &m.UserID, &m.IsPublic, &m.Name, &m.URL, &m.IntervalSeconds, &m.TimeoutMS, &m.IsActive, &m.CreatedAt,
	)
	if err != nil {
		return Monitor{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Monitor{}, fmt.Errorf("commit tx: %w", err)
	}
	return m, nil
}

func DeleteMonitor(ctx context.Context, pool *pgxpool.Pool, monitorID, userID int64) error {
	tag, err := pool.Exec(ctx, `DELETE FROM monitors WHERE id = $1 AND user_id = $2`, monitorID, userID)
	if err != nil {
		return fmt.Errorf("delete monitor: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func ListChecks(ctx context.Context, pool *pgxpool.Pool, monitorID int64, userID *int64, limit int) ([]Check, error) {
	var (
		ownerID  *int64
		isPublic bool
	)
	err := pool.QueryRow(ctx, `SELECT user_id, is_public FROM monitors WHERE id = $1`, monitorID).Scan(&ownerID, &isPublic)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("check monitor access: %w", err)
	}
	if !isPublic && (userID == nil || ownerID == nil || *ownerID != *userID) {
		return nil, ErrNotFound
	}

	const q = `
SELECT id, monitor_id, status_code, latency_ms, is_up, error_message, checked_at
FROM checks
WHERE monitor_id = $1
ORDER BY checked_at DESC
LIMIT $2`

	rows, err := pool.Query(ctx, q, monitorID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Check, 0)
	for rows.Next() {
		var c Check
		if err := rows.Scan(&c.ID, &c.MonitorID, &c.StatusCode, &c.LatencyMS, &c.IsUp, &c.ErrorMessage, &c.CheckedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func DueMonitors(ctx context.Context, pool *pgxpool.Pool) ([]Monitor, error) {
	const q = `
SELECT m.id, m.user_id, m.is_public, COALESCE(u.email, ''), m.name, m.url, m.interval_seconds, m.timeout_ms, m.is_active, m.created_at
FROM monitors m
LEFT JOIN users u ON u.id = m.user_id
LEFT JOIN LATERAL (
	SELECT checked_at
	FROM checks
	WHERE monitor_id = m.id
	ORDER BY checked_at DESC
	LIMIT 1
) lc ON TRUE
WHERE m.is_active = TRUE
  AND (lc.checked_at IS NULL OR lc.checked_at <= NOW() - (m.interval_seconds * INTERVAL '1 second'))
ORDER BY m.id ASC`

	rows, err := pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Monitor
	for rows.Next() {
		var m Monitor
		if err := rows.Scan(&m.ID, &m.UserID, &m.IsPublic, &m.OwnerEmail, &m.Name, &m.URL, &m.IntervalSeconds, &m.TimeoutMS, &m.IsActive, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// RecordCheck saves a check result and returns whether the up/down state changed from the previous check.
func RecordCheck(ctx context.Context, pool *pgxpool.Pool, c Check) (stateChanged bool, err error) {
	var prevUp bool
	err = pool.QueryRow(ctx, `
		SELECT is_up FROM checks WHERE monitor_id = $1 ORDER BY checked_at DESC LIMIT 1
	`, c.MonitorID).Scan(&prevUp)

	hasPrev := true
	if errors.Is(err, pgx.ErrNoRows) {
		hasPrev = false
		err = nil
	} else if err != nil {
		return false, fmt.Errorf("query previous check: %w", err)
	}

	_, err = pool.Exec(ctx, `
		INSERT INTO checks (monitor_id, status_code, latency_ms, is_up, error_message)
		VALUES ($1, $2, $3, $4, $5)
	`, c.MonitorID, c.StatusCode, c.LatencyMS, c.IsUp, c.ErrorMessage)
	if err != nil {
		return false, fmt.Errorf("insert check: %w", err)
	}

	return hasPrev && prevUp != c.IsUp, nil
}

// PruneOldChecks deletes check rows older than retentionDays and returns the number of removed rows.
func PruneOldChecks(ctx context.Context, pool *pgxpool.Pool, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	tag, err := pool.Exec(ctx, `
		DELETE FROM checks
		WHERE checked_at < NOW() - ($1 * INTERVAL '1 day')
	`, retentionDays)
	if err != nil {
		return 0, fmt.Errorf("prune old checks: %w", err)
	}
	return tag.RowsAffected(), nil
}
