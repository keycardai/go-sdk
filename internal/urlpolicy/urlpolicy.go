package urlpolicy

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/keycardai/go-sdk/internal/ascii"
)

// Requirement describes the URL schemes permitted by the SDK's transport policy.
const Requirement = "must be an absolute HTTPS URL or an HTTP URL with a loopback host"

// Valid reports whether u uses HTTPS or HTTP with a loopback host.
func Valid(u *url.URL) bool {
	host := u.Hostname()
	if host == "" {
		return false
	}
	switch ascii.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		if ascii.EqualFold(host, "localhost") {
			return true
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return false
		}
		// An IPv4-mapped address such as ::ffff:127.0.0.1 is not ::1.
		if strings.Contains(host, ":") {
			return ip.Equal(net.IPv6loopback)
		}
		return ip.IsLoopback()
	default:
		return false
	}
}

// Do sends req after checking its URL against the policy, without following redirects.
func Do(client *http.Client, req *http.Request, invalid func() error) (*http.Response, error) {
	if !Valid(req.URL) {
		return nil, invalid()
	}
	checked := *client
	checked.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return checked.Do(req)
}
