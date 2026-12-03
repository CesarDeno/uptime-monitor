package ssrf

import (
	"errors"
	"testing"
)

func TestValidateURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{name: "valid https", raw: "https://example.com/health", wantErr: nil},
		{name: "valid http with port", raw: "http://example.com:8080/ping", wantErr: nil},
		{name: "reject ftp", raw: "ftp://example.com/file", wantErr: ErrInvalidURL},
		{name: "reject empty host", raw: "https:///path", wantErr: ErrInvalidURL},
		{name: "reject localhost", raw: "http://localhost:8080/health", wantErr: ErrForbiddenIP},
		{name: "reject dot local", raw: "http://denogean-server.local:3000", wantErr: ErrForbiddenIP},
		{name: "reject loopback v4", raw: "http://127.0.0.1:8080", wantErr: ErrForbiddenIP},
		{name: "reject lan ip", raw: "http://192.168.0.200:8085", wantErr: ErrForbiddenIP},
		{name: "reject private 10.x", raw: "http://10.0.0.1/admin", wantErr: ErrForbiddenIP},
		{name: "reject metadata ip", raw: "http://169.254.169.254/latest/meta-data/", wantErr: ErrForbiddenIP},
		{name: "reject loopback v6", raw: "http://[::1]:8080", wantErr: ErrForbiddenIP},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateURL(tc.raw)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateURL(%q) error = %v, want %v", tc.raw, err, tc.wantErr)
			}
		})
	}
}
