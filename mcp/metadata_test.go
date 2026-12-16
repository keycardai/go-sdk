package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthMetadataHandler_ProtectedResource(t *testing.T) {
	handler := AuthMetadataHandler(
		WithScopesSupported([]string{"mcp:tools", "read"}),
		WithResourceName("Test Server"),
	)

	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rec.Code)
	}

	var metadata ProtectedResourceMetadata
	if err := json.NewDecoder(rec.Body).Decode(&metadata); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if metadata.ResourceName != "Test Server" {
		t.Errorf("resource_name: got %q", metadata.ResourceName)
	}
	if len(metadata.ScopesSupported) != 2 {
		t.Errorf("scopes: got %v", metadata.ScopesSupported)
	}
	if metadata.Resource != "http://example.com" {
		t.Errorf("resource: got %q, want http://example.com (origin)", metadata.Resource)
	}
}

func TestAuthMetadataHandler_AuthorizationServersDefault(t *testing.T) {
	handler := AuthMetadataHandler(
		WithIssuer("https://zone.example.com"),
		WithScopesSupported([]string{"mcp:tools"}),
	)

	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var metadata ProtectedResourceMetadata
	json.NewDecoder(rec.Body).Decode(&metadata)

	if len(metadata.AuthorizationServers) != 1 || metadata.AuthorizationServers[0] != "https://zone.example.com" {
		t.Errorf("authorization_servers: got %v, want [https://zone.example.com]", metadata.AuthorizationServers)
	}
}

func TestAuthMetadataHandler_PathInsertedResource(t *testing.T) {
	handler := AuthMetadataHandler(WithIssuer("https://zone.example.com"))

	// RFC 9728 path insertion: a resource mounted at /mcp is advertised under
	// .well-known/oauth-protected-resource/mcp and must resolve to host + /mcp,
	// not the bare origin (the bug in ACC-591).
	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource/mcp", nil)
	req.Host = "mcp.example.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rec.Code)
	}
	var metadata ProtectedResourceMetadata
	if err := json.NewDecoder(rec.Body).Decode(&metadata); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	if metadata.Resource != "http://mcp.example.com/mcp" {
		t.Errorf("resource: got %q, want http://mcp.example.com/mcp", metadata.Resource)
	}
}

func TestAuthMetadataHandler_AuthorizationServersOmittedWithoutIssuer(t *testing.T) {
	// With no issuer configured, authorization_servers is omitted entirely (omitempty).
	// This is the contract change from dropping the MCP-Protocol-Version origin-as-AS
	// branch; a correct Keycard deployment always sets WithIssuer (the zone).
	handler := AuthMetadataHandler(WithScopesSupported([]string{"mcp:tools"}))

	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var metadata ProtectedResourceMetadata
	json.NewDecoder(rec.Body).Decode(&metadata)
	if len(metadata.AuthorizationServers) != 0 {
		t.Errorf("authorization_servers: got %v, want empty when no issuer is configured", metadata.AuthorizationServers)
	}
}

func TestAuthMetadataHandler_PathInsertedTrailingSlash(t *testing.T) {
	handler := AuthMetadataHandler(WithIssuer("https://zone.example.com"))

	// A path-inserted form with a trailing slash normalizes to the origin, so the
	// advertised resource still matches an origin-bound audience exactly.
	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource/", nil)
	req.Host = "mcp.example.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var metadata ProtectedResourceMetadata
	json.NewDecoder(rec.Body).Decode(&metadata)
	if metadata.Resource != "http://mcp.example.com" {
		t.Errorf("resource: got %q, want http://mcp.example.com (trailing slash normalized)", metadata.Resource)
	}
}

func TestAuthMetadataHandler_AuthorizationServer(t *testing.T) {
	// Mock upstream authorization server
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/oauth-authorization-server" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "https://auth.example.com",
			"authorization_endpoint": "https://auth.example.com/authorize",
			"token_endpoint":         "https://auth.example.com/token",
		})
	}))
	defer upstream.Close()

	handler := AuthMetadataHandler(
		WithIssuer(upstream.URL),
	)

	req := httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil)
	req.Host = "mcp.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rec.Code)
	}

	var metadata map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&metadata); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	// The upstream document is returned unmodified
	authEndpoint, ok := metadata["authorization_endpoint"].(string)
	if !ok {
		t.Fatal("missing authorization_endpoint")
	}
	if authEndpoint != "https://auth.example.com/authorize" {
		t.Errorf("authorization_endpoint: got %q, want upstream value verbatim", authEndpoint)
	}
	if metadata["issuer"] != "https://auth.example.com" || metadata["token_endpoint"] != "https://auth.example.com/token" {
		t.Errorf("upstream fields not passed through: %v", metadata)
	}
}

func TestAuthMetadataHandler_AuthorizationServer_ExistingQueryPreserved(t *testing.T) {
	const upstreamEndpoint = "https://auth.example.com/authorize?resource=stale&keep=1"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "https://auth.example.com",
			"authorization_endpoint": upstreamEndpoint,
		})
	}))
	defer upstream.Close()

	handler := AuthMetadataHandler(WithIssuer(upstream.URL))

	req := httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil)
	req.Host = "mcp.example.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rec.Code)
	}
	var metadata map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&metadata); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	if got := metadata["authorization_endpoint"]; got != upstreamEndpoint {
		t.Errorf("authorization_endpoint: got %q, want %q unchanged", got, upstreamEndpoint)
	}
}

func TestAuthMetadataHandler_AuthorizationServer_UpstreamError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintln(w, "internal error")
	}))
	defer upstream.Close()

	handler := AuthMetadataHandler(
		WithIssuer(upstream.URL),
	)

	req := httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Errorf("status: got %d, want 502", rec.Code)
	}
}

func TestAuthMetadataHandler_CustomHTTPClient(t *testing.T) {
	var requestReceived bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestReceived = true
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "https://auth.example.com",
			"authorization_endpoint": "https://auth.example.com/authorize",
		})
	}))
	defer upstream.Close()

	customClient := &http.Client{}
	handler := AuthMetadataHandler(
		WithIssuer(upstream.URL),
		WithMetadataHTTPClient(customClient),
	)

	req := httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !requestReceived {
		t.Error("upstream server was not contacted (custom HTTP client may not be used)")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status: got %d, want 200", rec.Code)
	}
}

// Spec row 12 (base): the metadata proxy does not contact a non-loopback HTTP issuer.
func TestAuthMetadataHandler_RejectsNonLoopbackIssuer(t *testing.T) {
	client := &http.Client{Transport: introspectionTransport(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected upstream request: %s", r.URL)
		return nil, nil
	})}
	handler := AuthMetadataHandler(WithIssuer("http://issuer.example"), WithMetadataHTTPClient(client))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, discoveryPath, nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
}

// Spec row 12c (base): the metadata proxy does not follow redirects from the authorization server.
func TestAuthMetadataHandler_DoesNotFollowRedirects(t *testing.T) {
	const redirectTarget = "https://other.example/redirected"
	var requests, redirectHits int
	client := &http.Client{Transport: introspectionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == redirectTarget {
			redirectHits++
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"issuer":"https://other.example"}`)),
			}, nil
		}
		requests++
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {redirectTarget}},
			Body:       http.NoBody,
		}, nil
	})}
	handler := AuthMetadataHandler(WithIssuer("https://issuer.example"), WithMetadataHTTPClient(client))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, discoveryPath, nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadGateway)
	}
	if requests != 1 || redirectHits != 0 {
		t.Fatalf("requests = %d, redirectHits = %d; want 1, 0", requests, redirectHits)
	}
}

func TestAuthMetadataHandler_CORSHeaders(t *testing.T) {
	handler := AuthMetadataHandler()

	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("missing CORS origin header")
	}
}

func TestAuthMetadataHandler_PublicJWKS(t *testing.T) {
	jwks := map[string]any{
		"keys": []any{
			map[string]any{"kty": "RSA", "kid": "server-key-1", "use": "sig", "n": "abc", "e": "AQAB"},
		},
	}
	handler := AuthMetadataHandler(WithPublicJWKS(jwks))

	req := httptest.NewRequest("GET", "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("missing CORS origin header")
	}

	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	keys, ok := body["keys"].([]any)
	if !ok || len(keys) != 1 {
		t.Fatalf("keys: got %v", body["keys"])
	}
	if kid := keys[0].(map[string]any)["kid"]; kid != "server-key-1" {
		t.Errorf("kid: got %v", kid)
	}
}

func TestAuthMetadataHandler_AdvertisesJWKSURI(t *testing.T) {
	jwks := map[string]any{"keys": []any{}}
	handler := AuthMetadataHandler(WithIssuer("https://zone.example.com"), WithPublicJWKS(jwks))

	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
	req.Host = "mcp.example.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var metadata ProtectedResourceMetadata
	if err := json.NewDecoder(rec.Body).Decode(&metadata); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	if metadata.JWKSURI != "http://mcp.example.com/.well-known/jwks.json" {
		t.Errorf("jwks_uri: got %q, want the served JWKS location", metadata.JWKSURI)
	}
}

func TestAuthMetadataHandler_JWKSURIOmittedWithoutPublicJWKS(t *testing.T) {
	handler := AuthMetadataHandler(WithIssuer("https://zone.example.com"))

	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var metadata ProtectedResourceMetadata
	json.NewDecoder(rec.Body).Decode(&metadata)
	if metadata.JWKSURI != "" {
		t.Errorf("jwks_uri: got %q, want empty when no JWKS is published", metadata.JWKSURI)
	}
}

func TestAuthMetadataHandler_PublicJWKSOmittedByDefault(t *testing.T) {
	handler := AuthMetadataHandler(WithIssuer("https://auth.example.com"))

	req := httptest.NewRequest("GET", "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// Without WithPublicJWKS the route is not registered, so no JWKS document is served.
	if rec.Code == http.StatusOK {
		t.Errorf("status: got 200, want non-200 (jwks route should not be registered without WithPublicJWKS)")
	}
}
