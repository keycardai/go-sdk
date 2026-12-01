package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// stubResourceTokenSource returns tok, or err, and records the arguments of the
// last call.
type stubResourceTokenSource struct {
	tok *TokenResponse
	err error

	calls    int
	resource string
	scopes   []string
}

func (s *stubResourceTokenSource) ResourceToken(_ context.Context, resource string, scopes ...string) (*TokenResponse, error) {
	s.calls++
	s.resource, s.scopes = resource, scopes
	if s.err != nil {
		return nil, s.err
	}
	return s.tok, nil
}

// resourceServer records the Authorization header of each request it serves.
func resourceServer(t *testing.T) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var hits atomic.Int32
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		auth.Store(r.Header.Get("Authorization"))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, &auth
}

func TestResourceTransport_Row35_SetsBearer(t *testing.T) {
	srv, _, auth := resourceServer(t)
	src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok-35"}}
	client, err := NewResourceClient(src, srv.URL, "read")
	if err != nil {
		t.Fatalf("NewResourceClient: %v", err)
	}
	if client.Timeout != 0 {
		t.Errorf("client Timeout: got %v, want none", client.Timeout)
	}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	_ = resp.Body.Close()

	if got := auth.Load(); got != "Bearer tok-35" {
		t.Errorf("Authorization: got %v", got)
	}
	if src.resource != srv.URL || fmt.Sprint(src.scopes) != "[read]" {
		t.Errorf("source called with %q %v", src.resource, src.scopes)
	}
}

func TestResourceTransport_Row36_SourceErrorPropagates(t *testing.T) {
	srv, hits, _ := resourceServer(t)
	src := &stubResourceTokenSource{err: &AgentError{Code: AgentCodePermissionDenied, Message: "declined"}}
	client, err := NewResourceClient(src, srv.URL)
	if err != nil {
		t.Fatalf("NewResourceClient: %v", err)
	}

	_, err = client.Get(srv.URL)
	if !IsDeclined(err) {
		t.Errorf("IsDeclined: got false for %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("resource requests: got %d, want 0", n)
	}

	transport := &ResourceTransport{Source: src, Resource: srv.URL}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, err := transport.RoundTrip(req); err != src.err {
		t.Errorf("RoundTrip: got %v, want the source's error unwrapped", err)
	}
}

func TestResourceTransport_Row37_MissingSourceOrResource(t *testing.T) {
	src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok"}}
	tests := []struct {
		name     string
		source   ResourceTokenSource
		resource string
	}{
		{"without a source", nil, "https://api.example.com"},
		{"without a resource", src, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfgErr *ConfigurationError
			if _, err := NewResourceTransport(tt.source, tt.resource); !errors.As(err, &cfgErr) {
				t.Errorf("NewResourceTransport: got %v, want *ConfigurationError", err)
			}
			if _, err := NewResourceClient(tt.source, tt.resource); !errors.As(err, &cfgErr) {
				t.Errorf("NewResourceClient: got %v, want *ConfigurationError", err)
			}

			srv, hits, _ := resourceServer(t)
			req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
			transport := &ResourceTransport{Source: tt.source, Resource: tt.resource}
			if _, err := transport.RoundTrip(req); !errors.As(err, &cfgErr) {
				t.Errorf("RoundTrip: got %v, want *ConfigurationError", err)
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("resource requests: got %d, want 0", n)
			}
		})
	}
}

func TestResourceTransport_Row38_CallerRequestUnchanged(t *testing.T) {
	srv, _, auth := resourceServer(t)
	transport, err := NewResourceTransport(&stubResourceTokenSource{tok: &TokenResponse{AccessToken: "fresh"}}, srv.URL)
	if err != nil {
		t.Fatalf("NewResourceTransport: %v", err)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Authorization", "Bearer stale")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()

	if got := req.Header.Get("Authorization"); got != "Bearer stale" {
		t.Errorf("caller's Authorization: got %q, want it unchanged", got)
	}
	if got := auth.Load(); got != "Bearer fresh" {
		t.Errorf("sent Authorization: got %v, want the replaced value", got)
	}
}

// closeTracker records whether the transport closed the request body.
type closeTracker struct {
	*strings.Reader
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }

func TestResourceTransport_SourceWithoutTokenIsAnError(t *testing.T) {
	srv, hits, _ := resourceServer(t)
	for name, tok := range map[string]*TokenResponse{
		"nil token":          nil,
		"empty access token": {TokenType: "Bearer"},
	} {
		t.Run(name, func(t *testing.T) {
			transport := &ResourceTransport{Source: &stubResourceTokenSource{tok: tok}, Resource: srv.URL}
			req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
			resp, err := transport.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
				t.Fatal("RoundTrip succeeded")
			}
			if !strings.Contains(err.Error(), "no token") {
				t.Errorf("error does not say the source returned no token: %v", err)
			}
		})
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("resource requests: got %d, want 0", n)
	}
}

func TestResourceTransport_ClosesBodyOnError(t *testing.T) {
	tests := []struct {
		name      string
		transport *ResourceTransport
	}{
		{"source error", &ResourceTransport{Source: &stubResourceTokenSource{err: errors.New("no token")}, Resource: "https://api.example.com"}},
		{"invalid transport", &ResourceTransport{Resource: "https://api.example.com"}},
		{"nil token", &ResourceTransport{Source: &stubResourceTokenSource{}, Resource: "https://api.example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := &closeTracker{Reader: strings.NewReader("payload")}
			req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/", body)
			if _, err := tt.transport.RoundTrip(req); err == nil {
				t.Fatal("RoundTrip succeeded")
			}
			if !body.closed {
				t.Error("request body not closed")
			}
		})
	}
}

type recordingRoundTripper struct{ req *http.Request }

func (r *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r.req = req
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: req}, nil
}

func TestResourceTransport_SendsThroughBase(t *testing.T) {
	base := &recordingRoundTripper{}
	transport := &ResourceTransport{
		Source:   &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok-base"}},
		Resource: "https://api.example.com",
		Base:     base,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if base.req == nil {
		t.Fatal("Base was not used")
	}
	if got := base.req.Header.Get("Authorization"); got != "Bearer tok-base" {
		t.Errorf("Authorization at Base: got %q", got)
	}
}

// sendThrough sends a GET for target, carrying header, through transport over
// a recording Base, and returns the request Base received.
func sendThrough(t *testing.T, transport *ResourceTransport, target string, header http.Header) *http.Request {
	t.Helper()
	base := &recordingRoundTripper{}
	transport.Base = base
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("%s: RoundTrip: %v", target, err)
	}
	_ = resp.Body.Close()
	return base.req
}

func TestResourceTransport_Row45_OriginMatchIgnoresCaseAndDefaultPort(t *testing.T) {
	src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok-45"}}
	transport, err := NewResourceTransport(src, "https://API.example")
	if err != nil {
		t.Fatalf("NewResourceTransport: %v", err)
	}
	for _, target := range []string{"https://api.example/x", "https://api.example:443/y"} {
		if got := sendThrough(t, transport, target, nil).Header.Get("Authorization"); got != "Bearer tok-45" {
			t.Errorf("%s: Authorization: got %q", target, got)
		}
	}
}

func TestResourceTransport_Row46_OtherOriginIsSentUnchanged(t *testing.T) {
	src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok-46"}}
	transport, err := NewResourceTransport(src, "https://api.example")
	if err != nil {
		t.Fatalf("NewResourceTransport: %v", err)
	}
	for _, target := range []string{"https://other.example/x", "http://api.example/x", "https://api.example:8443/x"} {
		base := &recordingRoundTripper{}
		transport.Base = base
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer app")
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: RoundTrip: %v", target, err)
		}
		_ = resp.Body.Close()
		if base.req != req {
			t.Errorf("%s: Base got a different request, want the caller's, unchanged", target)
		}
		if got := req.Header.Values("Authorization"); fmt.Sprint(got) != "[Bearer app]" {
			t.Errorf("%s: Authorization: got %v, want [Bearer app]", target, got)
		}
	}
	if src.calls != 0 {
		t.Errorf("source calls: got %d, want 0", src.calls)
	}
}

func TestResourceTransport_Row47_HTTPResourceNotLoopback(t *testing.T) {
	assertUnusableResource(t, "http://api.example")
}

func TestResourceTransport_Row48_LoopbackHTTPResource(t *testing.T) {
	for _, resource := range []string{"http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000"} {
		src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok-48"}}
		transport, err := NewResourceTransport(src, resource)
		if err != nil {
			t.Fatalf("%s: NewResourceTransport: %v", resource, err)
		}
		if got := sendThrough(t, transport, resource+"/x", nil).Header.Get("Authorization"); got != "Bearer tok-48" {
			t.Errorf("%s: Authorization: got %q", resource, got)
		}
	}
}

func TestResourceTransport_Row49_ResourceWithoutOrigin(t *testing.T) {
	for _, resource := range []string{"urn:example:api", "api.example"} {
		t.Run(resource, func(t *testing.T) { assertUnusableResource(t, resource) })
	}
}

// assertUnusableResource checks that resource is a configuration error at
// construction and on RoundTrip, with no source call and no request sent.
func assertUnusableResource(t *testing.T, resource string) {
	t.Helper()
	src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok"}}
	var cfgErr *ConfigurationError
	if _, err := NewResourceTransport(src, resource); !errors.As(err, &cfgErr) {
		t.Errorf("NewResourceTransport: got %v, want *ConfigurationError", err)
	}
	if _, err := NewResourceClient(src, resource); !errors.As(err, &cfgErr) {
		t.Errorf("NewResourceClient: got %v, want *ConfigurationError", err)
	}
	base := &recordingRoundTripper{}
	transport := &ResourceTransport{Source: src, Resource: resource, Base: base}
	req, _ := http.NewRequest(http.MethodGet, "https://api.example/x", nil)
	if _, err := transport.RoundTrip(req); !errors.As(err, &cfgErr) {
		t.Errorf("RoundTrip: got %v, want *ConfigurationError", err)
	}
	if src.calls != 0 || base.req != nil {
		t.Errorf("source calls %d, request sent %v; want neither", src.calls, base.req != nil)
	}
}

func TestResourceTransport_Row50_EveryAuthorizationHeaderIsReplaced(t *testing.T) {
	src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok-50"}}
	transport, err := NewResourceTransport(src, "https://api.example")
	if err != nil {
		t.Fatalf("NewResourceTransport: %v", err)
	}
	sent := sendThrough(t, transport, "https://api.example/x", http.Header{
		"Authorization": {"Bearer one", "Bearer two"},
		// A non-canonical key, as a header map built by hand can hold.
		"authorization": {"Bearer three"},
	})
	var got []string
	for name, values := range sent.Header {
		if strings.EqualFold(name, "Authorization") {
			got = append(got, values...)
		}
	}
	if fmt.Sprint(got) != "[Bearer tok-50]" {
		t.Errorf("Authorization headers sent: got %v, want [Bearer tok-50]", got)
	}
}

func TestResourceTransport_Row51_CrossOriginRedirectIsRefused(t *testing.T) {
	other, otherHits, _ := resourceServer(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok-redirect"}}
	client, err := NewResourceClient(src, origin.URL)
	if err != nil {
		t.Fatalf("NewResourceClient: %v", err)
	}
	resp, err := client.Get(origin.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("cross-origin redirect followed, want an error")
	}
	if n := otherHits.Load(); n != 0 {
		t.Errorf("redirect target received %d request(s)", n)
	}
}

// redirectingBase answers /start with a 302 to location, and records the
// Authorization header of every other request.
type redirectingBase struct {
	location string
	auth     []string
}

func (b *redirectingBase) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/start" {
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {b.location}}, Body: http.NoBody, Request: req}, nil
	}
	b.auth = append(b.auth, req.Header.Get("Authorization"))
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: req}, nil
}

func TestResourceTransport_Row52_SameOriginRedirectCarriesToken(t *testing.T) {
	for _, location := range []string{"/landing", "https://api.example:443/landing", "https://API.EXAMPLE/landing"} {
		t.Run(location, func(t *testing.T) {
			src := &stubResourceTokenSource{tok: &TokenResponse{AccessToken: "tok-52"}}
			client, err := NewResourceClient(src, "https://api.example")
			if err != nil {
				t.Fatalf("NewResourceClient: %v", err)
			}
			base := &redirectingBase{location: location}
			client.Transport.(*ResourceTransport).Base = base
			resp, err := client.Get("https://api.example/start")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			_ = resp.Body.Close()
			if fmt.Sprint(base.auth) != "[Bearer tok-52]" {
				t.Errorf("Authorization on the hop: got %v, want [Bearer tok-52]", base.auth)
			}
		})
	}
}
