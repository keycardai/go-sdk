package oauth

import (
	"net"
	"net/http"
	"net/url"

	"github.com/keycardai/go-sdk/internal/ascii"
	"github.com/keycardai/go-sdk/internal/urlpolicy"
)

func validOrigin(u *url.URL) bool {
	return urlpolicy.Valid(u)
}

func checkEndpoint(name, endpoint string) error {
	_, err := parseEndpoint(name, endpoint)
	return err
}

func parseEndpoint(name, endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || !validOrigin(u) {
		return nil, &ConfigurationError{Message: name + " " + urlpolicy.Requirement}
	}
	return u, nil
}

func doAuthorizationRequest(client *http.Client, req *http.Request) (*http.Response, error) {
	return urlpolicy.Do(client, req, func() error {
		return &ConfigurationError{Message: "authorization server request URL " + urlpolicy.Requirement}
	})
}

func isRedirectStatus(status int) bool {
	return status >= http.StatusMultipleChoices && status < http.StatusBadRequest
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
