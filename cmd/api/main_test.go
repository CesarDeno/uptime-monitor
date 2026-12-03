package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/denogean/uptime-monitor/internal/auth"
)

func TestAPIValidationAndAuth(t *testing.T) {
	t.Parallel()

	secret := []byte("0123456789abcdef0123456789abcdef")
	validToken, err := auth.IssueToken(secret, 1, "user@example.com", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken error: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := newHandler(log, nil, nil, secret)

	tests := []struct {
		name       string
		method     string
		target     string
		auth       string
		body       string
		wantStatus int
	}{
		{
			name:       "register rejects invalid email",
			method:     http.MethodPost,
			target:     "/api/v1/auth/register",
			body:       `{"email":"not-an-email","password":"password123"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "register rejects short password",
			method:     http.MethodPost,
			target:     "/api/v1/auth/register",
			body:       `{"email":"user@example.com","password":"short"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "login rejects empty password",
			method:     http.MethodPost,
			target:     "/api/v1/auth/login",
			body:       `{"email":"user@example.com","password":""}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "create monitor requires bearer token",
			method:     http.MethodPost,
			target:     "/api/v1/monitors",
			body:       `{"name":"Test","url":"https://example.com"}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "create monitor rejects invalid jwt",
			method:     http.MethodPost,
			target:     "/api/v1/monitors",
			auth:       "Bearer invalid.jwt.token",
			body:       `{"name":"Test","url":"https://example.com"}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "create monitor rejects ssrf private ip",
			method:     http.MethodPost,
			target:     "/api/v1/monitors",
			auth:       "Bearer " + validToken,
			body:       `{"name":"Local","url":"http://192.168.0.200:8080"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "create monitor rejects interval below 60s",
			method:     http.MethodPost,
			target:     "/api/v1/monitors",
			auth:       "Bearer " + validToken,
			body:       `{"name":"Fast","url":"https://example.com","interval_seconds":30}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "delete monitor requires bearer token",
			method:     http.MethodDelete,
			target:     "/api/v1/monitors/1",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "delete monitor rejects invalid id",
			method:     http.MethodDelete,
			target:     "/api/v1/monitors/abc",
			auth:       "Bearer " + validToken,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "list monitors rejects malformed bearer token",
			method:     http.MethodGet,
			target:     "/api/v1/monitors",
			auth:       "Bearer bad-token",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "checks rejects invalid monitor id",
			method:     http.MethodGet,
			target:     "/api/v1/monitors/abc/checks",
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
		})
	}
}

func TestDocsRoutes(t *testing.T) {
	t.Parallel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := newHandler(log, nil, nil, []byte("0123456789abcdef0123456789abcdef"))

	tests := []struct {
		name         string
		target       string
		wantStatus   int
		wantContains string
	}{
		{
			name:         "root serves scalar html",
			target:       "/",
			wantStatus:   http.StatusOK,
			wantContains: "@scalar/api-reference",
		},
		{
			name:         "openapi yaml served",
			target:       "/openapi.yaml",
			wantStatus:   http.StatusOK,
			wantContains: "openapi: 3.1.0",
		},
		{
			name:       "favicon png served",
			target:     "/favicon.png",
			wantStatus: http.StatusOK,
		},
		{
			name:       "unknown path still 404",
			target:     "/does-not-exist",
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if tc.wantContains != "" && !strings.Contains(rec.Body.String(), tc.wantContains) {
				t.Fatalf("body missing %q", tc.wantContains)
			}
		})
	}
}
