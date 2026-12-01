package oauth

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// ResourceTransport is an http.RoundTripper that authorizes requests to
// Resource's origin with a token from Source for Resource and Scopes. It
// removes every Authorization header from such a request and sets
// "Authorization: Bearer <token>".
//
// It is bound to one resource and never derives one from the request URL: the
// resource indicator is the caller's choice, and reconstructing it from a URL
// would be a second opinion about which resource was approved. A client that
// calls several resources uses one transport per resource.
//
// It follows Credential Placement's origin rule. Resource's origin is its
// scheme, host and port, with scheme and host compared without regard to case
// and a port equal to the scheme's default matching an absent one. A request to
// any other origin is sent unchanged and without calling Source, so it never
// prompts a human for a request that will not carry the token. That covers a
// redirect hop too, since each hop passes through the transport.
// [NewResourceClient] also refuses a redirect to another origin before it is
// sent.
//
// It adds no timeout: obtaining the token can wait on a human approving a
// prompt. An error from Source is returned as is, so the Is* predicates apply
// to it, and the request is not sent. Nor is it when Source returns neither an
// error nor a token with an AccessToken.
type ResourceTransport struct {
	// Source mints the token. Required.
	Source ResourceTokenSource
	// Resource is the RFC 8707 resource indicator every request to its origin
	// is authorized against. Required: an absolute https URL, or an http URL
	// whose host is loopback (localhost, 127.0.0.0/8 or ::1).
	Resource string
	// Scopes are requested alongside Resource.
	Scopes []string
	// Base sends the request. nil uses http.DefaultTransport.
	Base http.RoundTripper
}

// NewResourceTransport returns a ResourceTransport over http.DefaultTransport.
// It returns a *ConfigurationError when source is nil, or resource is not an
// absolute https URL or an http URL with a loopback host.
func NewResourceTransport(source ResourceTokenSource, resource string, scopes ...string) (*ResourceTransport, error) {
	t := &ResourceTransport{Source: source, Resource: resource, Scopes: scopes}
	if _, err := t.resourceOrigin(); err != nil {
		return nil, err
	}
	return t, nil
}

// NewResourceClient returns an http.Client with a ResourceTransport installed
// and no timeout, since obtaining the token can wait on a human; bound each
// request with its context. It follows a redirect only to the origin (scheme,
// host and port, with a default port matching an absent one) of the request
// that started the chain, and fails any other before it is sent. It returns a
// *ConfigurationError as [NewResourceTransport] does.
func NewResourceClient(source ResourceTokenSource, resource string, scopes ...string) (*http.Client, error) {
	t, err := NewResourceTransport(source, resource, scopes...)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: t, CheckRedirect: sameOriginRedirect}, nil
}

// maxResourceRedirects keeps http.Client's default limit, which setting
// CheckRedirect replaces.
const maxResourceRedirects = 10

func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxResourceRedirects {
		return fmt.Errorf("stopped after %d redirects", maxResourceRedirects)
	}
	first := via[0].URL
	if originOf(req.URL) != originOf(first) {
		return fmt.Errorf("refusing redirect from %s://%s to %s://%s: a ResourceTransport client follows redirects only within one origin",
			first.Scheme, first.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// RoundTrip implements http.RoundTripper. It sets the header on a clone, since
// a RoundTripper must not modify the request it is given.
func (t *ResourceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	origin, err := t.resourceOrigin()
	if err != nil {
		closeRequestBody(req)
		return nil, err
	}

	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if originOf(req.URL) != origin {
		return base.RoundTrip(req)
	}

	tok, err := t.Source.ResourceToken(req.Context(), t.Resource, t.Scopes...)
	if err != nil {
		closeRequestBody(req)
		return nil, err
	}
	if tok == nil || tok.AccessToken == "" {
		closeRequestBody(req)
		return nil, fmt.Errorf("ResourceTransport: %T returned no token and no error", t.Source)
	}

	authorized := req.Clone(req.Context())
	// Header.Set replaces only the canonical key; a header map built by hand
	// can hold "authorization" alongside it, and both would be sent.
	for name := range authorized.Header {
		if strings.EqualFold(name, "Authorization") {
			delete(authorized.Header, name)
		}
	}
	authorized.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	return base.RoundTrip(authorized)
}

// resourceOrigin validates the transport and returns Resource's origin.
func (t *ResourceTransport) resourceOrigin() (string, error) {
	if t.Source == nil {
		return "", &ConfigurationError{Message: "ResourceTransport requires a Source"}
	}
	if t.Resource == "" {
		return "", &ConfigurationError{Message: "ResourceTransport requires a Resource"}
	}
	// A resource with no origin, such as a URN, would never match a request,
	// so every request would go out unauthenticated without an error.
	u, err := url.Parse(t.Resource)
	if err != nil || u.Host == "" || (!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")) {
		return "", &ConfigurationError{Message: fmt.Sprintf("ResourceTransport: Resource %q is not an absolute https or http URL with a host", t.Resource)}
	}
	if !validOrigin(u) {
		return "", &ConfigurationError{Message: fmt.Sprintf("ResourceTransport: Resource %q is http with a host that is not loopback; the token would be sent in the clear", t.Resource)}
	}
	return originOf(u), nil
}

// validOrigin reports whether u is an https URL with a host, or an http URL
// with a loopback host.
func validOrigin(u *url.URL) bool {
	host := u.Hostname()
	if host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		if strings.EqualFold(host, "localhost") {
			return true
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return false
		}
		if strings.Contains(host, ":") {
			return ip.Equal(net.IPv6loopback)
		}
		return ip.IsLoopback()
	default:
		return false
	}
}

// originOf returns the scheme, host and port of u, with the default port
// filled in for http and https.
func originOf(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// closeRequestBody honors the RoundTripper contract that RoundTrip closes the
// request body, including on errors, when it returns before sending.
func closeRequestBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}
