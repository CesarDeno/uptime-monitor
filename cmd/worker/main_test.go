package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/denogean/uptime-monitor/internal/db"
)

func TestCheckURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		handler    http.HandlerFunc
		timeoutMS  int
		wantUp     bool
		wantStatus int
	}{
		{
			name: "200 OK is up",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			},
			timeoutMS:  2000,
			wantUp:     true,
			wantStatus: http.StatusOK,
		},
		{
			name: "503 Service Unavailable is down",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
			timeoutMS:  2000,
			wantUp:     false,
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "slow endpoint times out",
			handler: func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(150 * time.Millisecond)
				w.WriteHeader(http.StatusOK)
			},
			timeoutMS:  30,
			wantUp:     false,
			wantStatus: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			got := checkURL(context.Background(), srv.Client(), db.Monitor{
				ID:        1,
				URL:       srv.URL,
				TimeoutMS: tc.timeoutMS,
			})

			if got.IsUp != tc.wantUp {
				t.Fatalf("IsUp = %v, want %v (err=%q)", got.IsUp, tc.wantUp, got.ErrorMessage)
			}
			if got.StatusCode != tc.wantStatus {
				t.Fatalf("StatusCode = %d, want %d", got.StatusCode, tc.wantStatus)
			}
		})
	}
}

func TestSendResendEmail(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		wantErr    bool
	}{
		{name: "200 OK succeeds", statusCode: http.StatusOK, wantErr: false},
		{name: "401 Unauthorized fails", statusCode: http.StatusUnauthorized, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gotAuth string
			var gotBody map[string]any

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth = r.Header.Get("Authorization")
				_ = json.NewDecoder(r.Body).Decode(&gotBody)
				w.WriteHeader(tc.statusCode)
			}))
			defer srv.Close()

			err := sendResendEmail(context.Background(), srv.Client(), resendConfig{
				apiKey:   "re_test_123",
				from:     "Uptime Monitor <alerts@denogean.dev>",
				to:       "owner@denogean.dev",
				endpoint: srv.URL,
			}, db.Monitor{ID: 1, Name: "Wishlist App", URL: "https://wishlist.denogean.dev/"}, "DOWN", db.Check{
				StatusCode:   503,
				LatencyMS:    120,
				ErrorMessage: "service unavailable",
			})

			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if gotAuth != "Bearer re_test_123" {
				t.Fatalf("Authorization = %q, want Bearer re_test_123", gotAuth)
			}
			if subj, _ := gotBody["subject"].(string); !strings.Contains(subj, "[DOWN] Wishlist App") {
				t.Fatalf("subject = %q, want [DOWN] Wishlist App", subj)
			}
		})
	}
}
