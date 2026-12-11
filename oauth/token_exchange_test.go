package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// Spec row 4f: reject a request ClientID with Basic before cold discovery.
func TestTokenExchangeClient_RejectsClientIDWithBasic(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected HTTP request: %s %s", r.Method, r.URL.Path)
		http.Error(w, "unexpected request", http.StatusBadRequest)
	}))
	defer server.Close()

	actor := IdentityTokenFunc(func(context.Context) (string, error) {
		t.Fatal("actor source called for an invalid Basic request")
		return "", nil
	})
	client := NewTokenExchangeClient(server.URL, WithClientCredentials("configured", "secret"), WithTokenExchangeActor(actor))
	_, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		SubjectToken: "subject",
		ClientID:     "request-id",
	})
	var configErr *ConfigurationError
	if !errors.As(err, &configErr) {
		t.Fatalf("expected ConfigurationError, got %v", err)
	}
}

// Spec row 4f: a ClientSecretCredential with a request ClientID is rejected before discovery.
func TestTokenExchangeClient_RejectsClientIDWithCredentialBasic(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected HTTP request: %s %s", r.Method, r.URL.Path)
		http.Error(w, "unexpected request", http.StatusBadRequest)
	}))
	defer server.Close()

	credential, err := NewClientSecret("configured", "secret")
	if err != nil {
		t.Fatal(err)
	}
	client := NewTokenExchangeClient(server.URL, WithTokenExchangeCredential(credential))
	_, err = client.ExchangeToken(context.Background(), TokenExchangeRequest{
		SubjectToken: "subject",
		ClientID:     "request-id",
	})
	var configErr *ConfigurationError
	if !errors.As(err, &configErr) {
		t.Fatalf("expected ConfigurationError, got %v", err)
	}
}

// Spec row 4g: an explicit assertion suppresses Basic with or without a request ClientID.
func TestTokenExchangeClient_AssertionTakesPrecedenceOverBasic(t *testing.T) {
	for _, tc := range []struct {
		name     string
		clientID string
	}{
		{name: "with client ID", clientID: "request-id"},
		{name: "without client ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/.well-known/oauth-authorization-server" {
					json.NewEncoder(w).Encode(map[string]string{
						"issuer":         "http://" + r.Host,
						"token_endpoint": "http://" + r.Host + "/token",
					})
					return
				}
				if r.URL.Path != "/token" || r.Method != http.MethodPost {
					t.Errorf("unexpected HTTP request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if err := r.ParseForm(); err != nil {
					t.Errorf("parse token request: %v", err)
					http.Error(w, "invalid form", http.StatusBadRequest)
					return
				}
				if _, present := r.Header["Authorization"]; present {
					t.Error("token request sent an Authorization header")
				}
				if r.PostForm.Get("client_assertion") != "assertion" ||
					r.PostForm.Get("client_assertion_type") != assertionType {
					t.Error("token request did not preserve the assertion and its type")
				}
				if r.PostForm.Get("client_id") != tc.clientID || r.PostForm.Has("client_id") != (tc.clientID != "") {
					t.Errorf("unexpected client_id form values: %q", r.PostForm["client_id"])
				}
				json.NewEncoder(w).Encode(map[string]string{"access_token": "issued"})
			}))
			defer server.Close()

			client := NewTokenExchangeClient(server.URL, WithClientCredentials("configured", "secret"))
			_, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
				SubjectToken:        "subject",
				ClientAssertion:     "assertion",
				ClientAssertionType: assertionType,
				ClientID:            tc.clientID,
			})
			if err != nil {
				t.Fatalf("exchange: %v", err)
			}
		})
	}
}

func TestTokenExchangeClient_ExchangeToken(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			})
		case "/token":
			if r.Method != http.MethodPost {
				t.Errorf("expected POST, got %s", r.Method)
			}
			if err := r.ParseForm(); err != nil {
				t.Fatalf("parsing form: %v", err)
			}
			if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" {
				t.Errorf("unexpected grant_type: %s", r.Form.Get("grant_type"))
			}
			if r.Form.Get("subject_token") != "user-token-123" {
				t.Errorf("unexpected subject_token: %s", r.Form.Get("subject_token"))
			}
			if r.Form.Get("resource") != "https://api.github.com" {
				t.Errorf("unexpected resource: %s", r.Form.Get("resource"))
			}

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"access_token": "exchanged-token-456",
				"token_type":   "bearer",
				"expires_in":   3600,
				"scope":        "repo user",
			})
		}
	}))
	defer tokenServer.Close()

	client := NewTokenExchangeClient(tokenServer.URL)

	resp, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		SubjectToken: "user-token-123",
		Resource:     "https://api.github.com",
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	if resp.AccessToken != "exchanged-token-456" {
		t.Errorf("access_token: got %q", resp.AccessToken)
	}
	if resp.TokenType != "bearer" {
		t.Errorf("token_type: got %q", resp.TokenType)
	}
	if resp.ExpiresIn == nil || *resp.ExpiresIn != 3600 {
		t.Errorf("expires_in: got %v", resp.ExpiresIn)
	}
	if len(resp.Scope) != 2 || resp.Scope[0] != "repo" || resp.Scope[1] != "user" {
		t.Errorf("scope: got %v", resp.Scope)
	}
}

// Spec row 3: Basic authenticates without a body client ID.
func TestTokenExchangeClient_BasicAuth(t *testing.T) {
	var receivedAuth string

	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			})
		case "/token":
			receivedAuth = r.Header.Get("Authorization")
			if err := r.ParseForm(); err != nil || r.PostForm.Has("client_id") {
				t.Errorf("unexpected Basic form: %v (error %v)", r.PostForm, err)
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"access_token": "token",
				"token_type":   "bearer",
			})
		}
	}))
	defer tokenServer.Close()

	client := NewTokenExchangeClient(tokenServer.URL,
		WithClientCredentials("my-client", "my-secret"),
	)

	_, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		SubjectToken: "user-token",
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	if receivedAuth == "" {
		t.Error("expected Authorization header")
	}
	if receivedAuth != "Basic bXktY2xpZW50Om15LXNlY3JldA==" {
		t.Errorf("unexpected Authorization header: %s", receivedAuth)
	}
}

func TestTokenExchangeClient_UnconfiguredCredentialIssuer(t *testing.T) {
	zone := newFakeZone(t)
	zone.script(stepToken)
	credential, err := NewMultiZoneClientSecret(map[string]ClientAuth{
		"https://other.example.com": {ClientID: "client", ClientSecret: "secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := NewTokenExchangeClient(zone.URL, WithTokenExchangeCredential(credential))
	_, err = client.ExchangeToken(context.Background(), TokenExchangeRequest{SubjectToken: "subject"})
	var configError *ClientSecretConfigurationError
	if !errors.As(err, &configError) {
		t.Errorf("got error %v, want ClientSecretConfigurationError", err)
	}
	if got := len(zone.tokenCalls()); got != 0 {
		t.Errorf("got %d token POSTs, want 0", got)
	}
}

type exchangeAssertionCredential struct {
	prepare func(string, string, *PrepareOptions) (*TokenExchangeRequest, error)
}

func (c exchangeAssertionCredential) Auth(string) *ClientAuth { return nil }

func (c exchangeAssertionCredential) PrepareTokenExchangeRequest(_ context.Context, subject, resource string, opts *PrepareOptions) (*TokenExchangeRequest, error) {
	return c.prepare(subject, resource, opts)
}

func TestTokenExchangeClient_AssertionCredential(t *testing.T) {
	const (
		resource      = "https://api.example.com"
		assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	)
	sourceError := errors.New("identity source failed")
	for _, tc := range []struct {
		name, callerAssertion, callerID, preparedID, wantID string
		sourceError                                         error
	}{
		// Spec row 4b: prepared authentication preserves caller scope and resource.
		{name: "prepare", preparedID: "credential-id", wantID: "credential-id"},
		// Spec row 4c: a supplied assertion skips preparation.
		{name: "caller assertion", callerAssertion: "caller-assertion", callerID: "caller-id", wantID: "caller-id"},
		// Spec row 4d: source failure sends no token POST.
		{name: "source failure", sourceError: sourceError},
		// Spec row 4e: the prepared ID replaces the caller's or is omitted.
		{name: "replace caller ID", callerID: "caller-id", preparedID: "credential-id", wantID: "credential-id"},
		{name: "omit caller ID", callerID: "caller-id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := newFakeZone(t)
			zone.script(stepToken)
			prepareCalls := 0
			credential := exchangeAssertionCredential{prepare: func(subject, target string, opts *PrepareOptions) (*TokenExchangeRequest, error) {
				prepareCalls++
				if subject != "subject" || target != resource || opts.Issuer != zone.URL || opts.TokenEndpoint != zone.URL+"/token" {
					t.Errorf("unexpected preparation arguments: %q, %q, %+v", subject, target, opts)
				}
				if tc.sourceError != nil {
					return nil, tc.sourceError
				}
				return &TokenExchangeRequest{
					SubjectToken: "ignored", Resource: "ignored", Scope: "ignored",
					ClientAssertion: "prepared-assertion", ClientAssertionType: assertionType, ClientID: tc.preparedID,
				}, nil
			}}
			client := NewTokenExchangeClient(zone.URL, WithTokenExchangeCredential(credential))
			req := TokenExchangeRequest{
				SubjectToken: "subject", Resource: resource, Scope: "read",
				ClientAssertion: tc.callerAssertion, ClientID: tc.callerID,
			}
			if tc.callerAssertion != "" {
				req.ClientAssertionType = assertionType
			}
			_, err := client.ExchangeToken(context.Background(), req)
			calls := zone.tokenCalls()
			if tc.sourceError != nil {
				if !errors.Is(err, tc.sourceError) || len(calls) != 0 {
					t.Fatalf("got error %v and %d token POSTs", err, len(calls))
				}
				return
			}
			if err != nil || len(calls) != 1 {
				t.Fatalf("got error %v and %d token POSTs", err, len(calls))
			}
			wantAssertion, wantPrepareCalls := "prepared-assertion", 1
			if tc.callerAssertion != "" {
				wantAssertion, wantPrepareCalls = tc.callerAssertion, 0
			}
			if prepareCalls != wantPrepareCalls {
				t.Errorf("got %d preparation calls, want %d", prepareCalls, wantPrepareCalls)
			}
			call := calls[0]
			for key, want := range map[string]string{
				"subject_token": "subject", "resource": resource, "scope": "read",
				"client_assertion": wantAssertion, "client_assertion_type": assertionType, "client_id": tc.wantID,
			} {
				if got := call.form.Get(key); got != want || (want == "" && call.form.Has(key)) {
					t.Errorf("%s: got %q, want %q", key, got, want)
				}
			}
			if call.header.Get("Authorization") != "" {
				t.Error("assertion request sent Authorization")
			}
		})
	}
}

// Spec row 7 (base): HTTP 400 invalid_grant is permanent and is not retried.
func TestTokenExchangeClient_ErrorResponse(t *testing.T) {
	var tokenRequests atomic.Int32
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			})
		case "/token":
			tokenRequests.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_grant",
				"error_description": "token expired",
			})
		}
	}))
	defer tokenServer.Close()

	client := NewTokenExchangeClient(tokenServer.URL)

	_, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		SubjectToken: "expired-token",
	})
	if err == nil {
		t.Fatal("expected error")
	}

	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) {
		t.Fatalf("expected *OAuthError, got %T: %v", err, err)
	}
	if oauthErr.ErrorCode != "invalid_grant" {
		t.Errorf("error code: got %q, want %q", oauthErr.ErrorCode, "invalid_grant")
	}
	if oauthErr.Message != "token expired" {
		t.Errorf("message: got %q, want %q", oauthErr.Message, "token expired")
	}
	if oauthErr.Status != http.StatusBadRequest || oauthErr.Retryable() {
		t.Errorf("status = %d, retryable = %v; want 400, false", oauthErr.Status, oauthErr.Retryable())
	}
	if got := tokenRequests.Load(); got != 1 {
		t.Errorf("token requests: got %d, want one", got)
	}
}

func TestTokenExchangeClient_ErrorResponse_NonJSON(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			})
		case "/token":
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("Internal Server Error"))
		}
	}))
	defer tokenServer.Close()

	client := NewTokenExchangeClient(tokenServer.URL)

	_, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		SubjectToken: "some-token",
	})
	if err == nil {
		t.Fatal("expected error")
	}

	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) {
		t.Fatalf("expected generic error, got *OAuthError: %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error should contain HTTP status: got %q", err.Error())
	}
}

func TestTokenExchangeClient_TokenEndpoint(t *testing.T) {
	requestCount := 0
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-authorization-server" {
			requestCount++
			json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			})
		}
	}))
	defer tokenServer.Close()

	client := NewTokenExchangeClient(tokenServer.URL)

	// First call triggers discovery
	endpoint, err := client.TokenEndpoint(context.Background())
	if err != nil {
		t.Fatalf("TokenEndpoint: %v", err)
	}
	expectedEndpoint := tokenServer.URL + "/token"
	if endpoint != expectedEndpoint {
		t.Errorf("endpoint: got %q, want %q", endpoint, expectedEndpoint)
	}

	// Second call should use cache (no additional discovery request)
	endpoint2, err := client.TokenEndpoint(context.Background())
	if err != nil {
		t.Fatalf("TokenEndpoint (cached): %v", err)
	}
	if endpoint2 != expectedEndpoint {
		t.Errorf("cached endpoint: got %q, want %q", endpoint2, expectedEndpoint)
	}
	if requestCount != 1 {
		t.Errorf("expected 1 discovery request, got %d", requestCount)
	}
}

func TestTokenExchangeClient_ClientAssertionFields(t *testing.T) {
	var receivedAssertion, receivedAssertionType string

	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			})
		case "/token":
			r.ParseForm()
			receivedAssertion = r.FormValue("client_assertion")
			receivedAssertionType = r.FormValue("client_assertion_type")
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"access_token": "token",
				"token_type":   "bearer",
			})
		}
	}))
	defer tokenServer.Close()

	client := NewTokenExchangeClient(tokenServer.URL)
	_, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
		SubjectToken:        "user-token",
		Resource:            "https://api.github.com",
		ClientAssertion:     "jwt-assertion-here",
		ClientAssertionType: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	if receivedAssertion != "jwt-assertion-here" {
		t.Errorf("client_assertion: got %q", receivedAssertion)
	}
	if receivedAssertionType != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Errorf("client_assertion_type: got %q", receivedAssertionType)
	}
}

func TestTokenExchangeClient_ClientAssertionWithClientID(t *testing.T) {
	var form url.Values
	var basicAuth bool

	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			})
		case "/token":
			r.ParseForm()
			form = r.PostForm
			_, _, basicAuth = r.BasicAuth()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "token_type": "bearer"})
		}
	}))
	defer tokenServer.Close()

	_, err := NewTokenExchangeClient(tokenServer.URL).ExchangeToken(context.Background(), TokenExchangeRequest{
		SubjectToken:        "user-token",
		ClientAssertion:     "platform-token",
		ClientAssertionType: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
		ClientID:            "acr_123",
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if form.Get("client_assertion") != "platform-token" ||
		form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
		form.Get("client_id") != "acr_123" {
		t.Errorf("body should carry client_assertion, client_assertion_type, and client_id, got %v", form)
	}
	if basicAuth {
		t.Error("assertion request should not send HTTP Basic auth")
	}
}

func TestTokenExchangeClient_RejectsInvalidTokenResponse(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "carriage return", body: `{"access_token":"bad\rtoken"}`},
		{name: "control characters", body: `{"access_token":"bad\r\ntoken","token_type":"Bearer"}`},
		{name: "delete", body: `{"access_token":"bad\u007ftoken"}`},
		{name: "empty token", body: `{"access_token":""}`},
		{name: "line feed", body: `{"access_token":"bad\ntoken"}`},
		{name: "malformed JSON", body: `{"access_token":`},
		{name: "null", body: `{"access_token":"bad\u0000token"}`},
		{name: "tab", body: `{"access_token":"bad\ttoken"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/.well-known/oauth-authorization-server":
					json.NewEncoder(w).Encode(map[string]string{
						"issuer":         "http://" + r.Host,
						"token_endpoint": "http://" + r.Host + "/token",
					})
				case "/token":
					w.Write([]byte(tc.body))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			client := NewTokenExchangeClient(server.URL)
			resp, err := client.ExchangeToken(context.Background(), TokenExchangeRequest{
				SubjectToken: "subject-token",
			})
			if err == nil {
				t.Fatalf("expected invalid token response to return an error, got response %#v", resp)
			}
			if resp != nil {
				t.Fatalf("expected nil response on error, got %#v", resp)
			}
		})
	}
}

func intPtr(v int) *int { return &v }
