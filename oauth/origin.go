package oauth

import (
	"net"
	"net/url"
	"strings"

	"github.com/keycardai/go-sdk/internal/ascii"
)

// Origins as Credential Placement defines them, for every client in this
// package that sends a credential.

// validOrigin reports whether u is an https URL with a host, or an http URL
// with a loopback host: localhost, an address in 127.0.0.0/8, or ::1.
func validOrigin(u *url.URL) bool {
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

// originOf returns the scheme, host and port of u, with ASCII letters in scheme
// and host lowercased and the default port filled in for http and https, so two
// URLs share an origin exactly when their originOf values are equal. A
// non-ASCII host never equals an ASCII one.
func originOf(u *url.URL) string {
	scheme := ascii.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(ascii.ToLower(u.Hostname()), port)
}
