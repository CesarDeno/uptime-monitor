package auth

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPasswordHashAndCheck(t *testing.T) {
	t.Parallel()

	hash, err := HashPassword("super-secret-pass")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if !CheckPassword(hash, "super-secret-pass") {
		t.Fatal("CheckPassword returned false for valid password")
	}
	if CheckPassword(hash, "wrong-password") {
		t.Fatal("CheckPassword returned true for wrong password")
	}
}

func TestJWTIssueAndVerify(t *testing.T) {
	t.Parallel()

	secret := []byte("0123456789abcdef0123456789abcdef")

	token, err := IssueToken(secret, 42, "user@example.com", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken error: %v", err)
	}

	claims, err := VerifyToken(secret, token)
	if err != nil {
		t.Fatalf("VerifyToken error: %v", err)
	}
	if claims.UserID != 42 || claims.Email != "user@example.com" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	tests := []struct {
		name  string
		token string
	}{
		{name: "tampered token", token: token + "x"},
		{name: "malformed token", token: "abc.def"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := VerifyToken(secret, tc.token); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("got err=%v, want ErrInvalidToken", err)
			}
		})
	}

	expired, err := IssueToken(secret, 1, "a@b.com", -time.Second)
	if err != nil {
		t.Fatalf("IssueToken expired error: %v", err)
	}
	if _, err := VerifyToken(secret, expired); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired token err=%v, want ErrInvalidToken", err)
	}
}

func TestRateLimiter(t *testing.T) {
	t.Parallel()

	now := time.Unix(1000, 0)
	rl := NewRateLimiter(2, time.Minute)
	rl.now = func() time.Time { return now }

	if !rl.Allow("1.2.3.4") || !rl.Allow("1.2.3.4") {
		t.Fatal("expected first 2 requests to be allowed")
	}
	if rl.Allow("1.2.3.4") {
		t.Fatal("expected 3rd request within window to be blocked")
	}
	if !rl.Allow("5.6.7.8") {
		t.Fatal("expected different IP to be allowed")
	}

	now = now.Add(time.Minute)
	if !rl.Allow("1.2.3.4") {
		t.Fatal("expected request after window reset to be allowed")
	}
}

func TestClientIP(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("CF-Connecting-IP", "203.0.113.10")
	if got := ClientIP(req); got != "203.0.113.10" {
		t.Fatalf("ClientIP = %q, want 203.0.113.10", got)
	}
}
