package main

import (
	"context"
	"net/http"
	"net/http/httptest"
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
