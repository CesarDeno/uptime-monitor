package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIValidationAndAuth(t *testing.T) {
	t.Parallel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := newHandler(log, nil, nil, "secret-key")

	tests := []struct {
		name       string
		method     string
		target     string
		auth       string
		body       string
		wantStatus int
	}{
		{
			name:       "missing bearer token",
			method:     http.MethodPost,
			target:     "/api/v1/monitors",
			body:       `{"name":"Test","url":"https://example.com"}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "wrong bearer token",
			method:     http.MethodPost,
			target:     "/api/v1/monitors",
			auth:       "Bearer wrong",
			body:       `{"name":"Test","url":"https://example.com"}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "reject ssrf private ip",
			method:     http.MethodPost,
			target:     "/api/v1/monitors",
			auth:       "Bearer secret-key",
			body:       `{"name":"Local","url":"http://192.168.0.200:8080"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "reject short interval",
			method:     http.MethodPost,
			target:     "/api/v1/monitors",
			auth:       "Bearer secret-key",
			body:       `{"name":"Fast","url":"https://example.com","interval_seconds":5}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "reject invalid monitor id",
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
	handler := newHandler(log, nil, nil, "secret-key")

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
