package ssrf

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

var (
	ErrInvalidURL  = errors.New("invalid url")
	ErrForbiddenIP = errors.New("private or local target is not allowed")
)

// ValidateURL ensures a monitor target is public HTTP(S) and not a local/private address.
// shortcut: checks literal IPs and localhost only; add DialContext IP check before opening public signups.
func ValidateURL(raw string) (*url.URL, error) {
	u, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, ErrInvalidURL
	}

	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return nil, ErrForbiddenIP
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
			return nil, ErrForbiddenIP
		}
	}

	return u, nil
}
