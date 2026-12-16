package urlpolicy

import (
	"errors"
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

// Do sends req, applying the URL policy to it and to any redirect followed by client.
func Do(client *http.Client, req *http.Request, invalid func() error) (*http.Response, error) {
	if !Valid(req.URL) {
		return nil, invalid()
	}
	checked := *client
	checked.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if client.CheckRedirect != nil {
			if err := client.CheckRedirect(next, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if !Valid(next.URL) {
			return invalid()
		}
		return nil
	}
	return checked.Do(req)
}
