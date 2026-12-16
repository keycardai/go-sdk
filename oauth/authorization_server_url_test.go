package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const authorizationServerDiscoveryPath = "/.well-known/oauth-authorization-server"

type authorizationServerOperation struct {
	name     string
	endpoint string
	run      func(context.Context, string, *http.Client) error
}

func authorizationServerOperations(t *testing.T) []authorizationServerOperation {
	t.Helper()
	secret := introspectionTestSecret(t)
	browserOpened := errors.New("stop after browser opens")
	return []authorizationServerOperation{
		{"discovery", "", func(ctx context.Context, issuer string, client *http.Client) error {
			_, err := FetchAuthorizationServerMetadata(ctx, issuer, WithDiscoveryHTTPClient(client))
			return err
		}},
		{"exchange", "token_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			c := NewTokenExchangeClient(issuer, WithTokenExchangeHTTPClient(client))
			_, err := c.ExchangeToken(ctx, TokenExchangeRequest{SubjectToken: "subject", Resource: "https://api.example"})
			return err
		}},
		{"impersonation", "token_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			c := NewTokenExchangeClient(issuer, WithTokenExchangeHTTPClient(client))
			_, err := c.Impersonate(ctx, ImpersonateRequest{UserIdentifier: "user", Resource: "https://api.example"})
			return err
		}},
		{"client credentials", "token_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			c := NewClientCredentialsClient(issuer, WithCCHTTPClient(client))
			_, err := c.RequestToken(ctx, ClientCredentialsRequest{ClientID: "client"})
			return err
		}},
		{"refresh", "token_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			_, err := RefreshAuthorization(ctx, issuer, RefreshAuthorizationRequest{ClientID: "client", RefreshToken: "refresh"},
				WithRefreshHTTPClient(client))
			return err
		}},
		{"device authorization", "device_authorization_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			c, err := NewDeviceAuthorizationClient(issuer, WithDevicePublicClient("client"), WithDeviceHTTPClient(client))
			if err != nil {
				return err
			}
			_, err = c.RequestDeviceAuthorization(ctx, DeviceAuthorizationRequest{})
			return err
		}},
		{"device poll", "token_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			c, err := NewDeviceAuthorizationClient(issuer, WithDevicePublicClient("client"), WithDeviceHTTPClient(client))
			if err != nil {
				return err
			}
			_, err = c.PollToken(ctx, DeviceAuthorization{DeviceCode: "device"})
			return err
		}},
		{"revocation", "revocation_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			return RevokeToken(ctx, issuer, RevokeTokenRequest{Token: "token", ClientID: "client"}, WithRevocationHTTPClient(client))
		}},
		{"introspection", "introspection_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			_, err := IntrospectToken(ctx, issuer, IntrospectTokenRequest{Token: "token", Credential: secret},
				WithIntrospectionHTTPClient(client))
			return err
		}},
		{"registration", "registration_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			_, err := RegisterClient(ctx, issuer, RegistrationRequest{}, WithRegistrationHTTPClient(client))
			return err
		}},
		{"userinfo", "userinfo_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			_, err := FetchUserInfo(ctx, issuer, "access", WithUserInfoHTTPClient(client))
			return err
		}},
		{"authorization code exchange", "token_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			_, err := ExchangeAuthorizationCode(ctx, issuer, AuthorizationCodeExchangeRequest{ClientID: "client", Code: "code"},
				WithAuthCodeHTTPClient(client))
			return err
		}},
		{"browser authorization", "authorization_endpoint", func(ctx context.Context, issuer string, client *http.Client) error {
			_, err := Authenticate(ctx, issuer, AuthenticateRequest{ClientID: "client", CallbackPort: EphemeralCallbackPort},
				WithAuthenticateHTTPClient(client), WithBrowserOpener(func(raw string) error {
					u, err := url.Parse(raw)
					if err != nil || u.Scheme+"://"+u.Host+u.Path != issuer+"/authorization_endpoint" {
						t.Errorf("unexpected browser URL: %q (%v)", raw, err)
					}
					return browserOpened
				}))
			if errors.Is(err, browserOpened) {
				return nil
			}
			return err
		}},
		{"jwks", "jwks_uri", func(ctx context.Context, issuer string, client *http.Client) error {
			_, err := NewJWKSOAuthKeyring(WithKeyringHTTPClient(client)).Key(ctx, issuer, "test-key", "RS256")
			var unknownKey *JWKSKeyNotFoundError
			if errors.As(err, &unknownKey) {
				return nil
			}
			return err
		}},
	}
}

// Spec row 12 (base): each operation rejects an insecure issuer before any request.
func TestAuthorizationServerURL_RejectsNonLoopbackIssuer(t *testing.T) {
	for _, op := range authorizationServerOperations(t) {
		t.Run(op.name, func(t *testing.T) {
			client := &http.Client{Transport: metadataTestTransport(func(r *http.Request) (*http.Response, error) {
				t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				return nil, errors.New("unexpected request")
			})}
			err := op.run(t.Context(), "http://zone.example", client)
			var configErr *ConfigurationError
			if !errors.As(err, &configErr) || !strings.Contains(configErr.Message, "issuer") {
				t.Fatalf("want issuer configuration error, got %v", err)
			}
		})
	}
}

// Spec row 12a (base): each operation stops before using an insecure endpoint.
func TestAuthorizationServerURL_RejectsNonLoopbackEndpoint(t *testing.T) {
	for _, op := range authorizationServerOperations(t) {
		if op.endpoint == "" {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			const issuer = "https://zone.example"
			client, discovery, requests := authorizationServerTestClient(t, issuer, op.endpoint, "http://zone.example")
			err := op.run(t.Context(), issuer, client)
			var configErr *ConfigurationError
			if !errors.As(err, &configErr) || !strings.Contains(configErr.Message, op.endpoint) {
				t.Fatalf("want %s configuration error, got %v", op.endpoint, err)
			}
			if discovery.Load() != 1 || requests.Load() != 0 {
				t.Fatalf("discovery = %d, endpoint requests = %d; want 1, 0", discovery.Load(), requests.Load())
			}
		})
	}
}

// Spec row 12b (base): each operation uses endpoints on loopback HTTP.
// Spec row 6c (token-revocation): revocation reaches the endpoint on loopback HTTP.
// Spec row 5b (token-introspection): introspection reaches the endpoint on loopback HTTP.
func TestAuthorizationServerURL_AllowsLoopback(t *testing.T) {
	for _, issuer := range []string{"http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000", "http://127.2.3.4:8080"} {
		for _, op := range authorizationServerOperations(t) {
			t.Run(issuer+"/"+op.name, func(t *testing.T) {
				client, discovery, requests := authorizationServerTestClient(t, issuer, "", "")
				if err := op.run(t.Context(), issuer, client); err != nil {
					t.Fatal(err)
				}
				var wantRequests int32
				if op.endpoint != "" && op.endpoint != "authorization_endpoint" {
					wantRequests = 1
				}
				if discovery.Load() != 1 || requests.Load() != wantRequests {
					t.Fatalf("discovery = %d, endpoint requests = %d; want 1, %d", discovery.Load(), requests.Load(), wantRequests)
				}
			})
		}
	}
}

func authorizationServerTestClient(t *testing.T, issuer, rejectedEndpoint, rejectedOrigin string) (*http.Client, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	bodies := map[string]string{
		"/token_endpoint":                `{"access_token":"access","token_type":"Bearer"}`,
		"/device_authorization_endpoint": fmt.Sprintf(`{"device_code":"device","user_code":"user","verification_uri":%q,"expires_in":600}`, issuer+"/verify"),
		"/revocation_endpoint":           "",
		"/introspection_endpoint":        `{"active":true}`,
		"/registration_endpoint":         `{"client_id":"client"}`,
		"/userinfo_endpoint":             `{"sub":"user"}`,
		"/jwks_uri":                      `{"keys":[]}`,
	}
	md := map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/authorization_endpoint"}
	for path := range bodies {
		md[path[1:]] = issuer + path
	}
	if rejectedEndpoint != "" {
		md[rejectedEndpoint] = rejectedOrigin + "/" + rejectedEndpoint
	}
	metadata, err := json.Marshal(md)
	if err != nil {
		t.Fatal(err)
	}
	var discovery, requests atomic.Int32
	return &http.Client{Transport: metadataTestTransport(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, ""
		if r.URL.Path == authorizationServerDiscoveryPath {
			discovery.Add(1)
			body = string(metadata)
		} else {
			requests.Add(1)
			var ok bool
			body, ok = bodies[r.URL.Path]
			if !ok {
				t.Errorf("unexpected endpoint request: %s %s", r.Method, r.URL)
				return nil, errors.New("unexpected endpoint request")
			}
			if r.URL.Path == "/registration_endpoint" {
				status = http.StatusCreated
			}
		}
		if r.URL.Scheme+"://"+r.URL.Host != issuer {
			t.Errorf("unexpected request origin: %s", r.URL)
		}
		return revocationTestResponse(status, body), nil
	})}, &discovery, &requests
}

// Spec row 12c (base): authorization server requests do not follow redirects and return a typed HTTP error.
func TestAuthorizationServerURL_DoesNotFollowRedirects(t *testing.T) {
	testAuthorizationServerRedirect(t, http.StatusFound, func() io.Reader { return http.NoBody })
}

// Spec row 12c (base): an OAuth error body on a 302 does not change the HTTP error.
func TestAuthorizationServerURL_RedirectWithOAuthErrorBody(t *testing.T) {
	testAuthorizationServerRedirect(t, http.StatusFound, func() io.Reader {
		return strings.NewReader(`{"error":"invalid_request"}`)
	})
}

// Spec row 12c (base): a 3xx without a Location or a readable body is still a typed HTTP error.
func TestAuthorizationServerURL_ThreeXXIgnoresBody(t *testing.T) {
	testAuthorizationServerRedirect(t, http.StatusNotModified, func() io.Reader {
		return errReader{errors.New("unreadable response body")}
	})
}

func testAuthorizationServerRedirect(t *testing.T, status int, body func() io.Reader) {
	t.Helper()
	const issuer = "https://zone.example"
	const redirectTarget = "https://other.example/redirected"

	for _, op := range authorizationServerOperations(t) {
		if op.endpoint == "authorization_endpoint" {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			md := map[string]string{
				"issuer":                        issuer,
				"authorization_endpoint":        issuer + "/authorization_endpoint",
				"token_endpoint":                issuer + "/token_endpoint",
				"device_authorization_endpoint": issuer + "/device_authorization_endpoint",
				"revocation_endpoint":           issuer + "/revocation_endpoint",
				"introspection_endpoint":        issuer + "/introspection_endpoint",
				"registration_endpoint":         issuer + "/registration_endpoint",
				"userinfo_endpoint":             issuer + "/userinfo_endpoint",
				"jwks_uri":                      issuer + "/jwks_uri",
			}
			metadata, err := json.Marshal(md)
			if err != nil {
				t.Fatal(err)
			}

			var endpointHits, redirectHits atomic.Int32
			client := &http.Client{Transport: metadataTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() == redirectTarget {
					redirectHits.Add(1)
					return revocationTestResponse(http.StatusOK, `{}`), nil
				}
				if op.endpoint != "" && r.URL.Path == authorizationServerDiscoveryPath {
					return revocationTestResponse(http.StatusOK, string(metadata)), nil
				}
				endpointHits.Add(1)
				resp := revocationTestResponse(status, "")
				resp.Body = io.NopCloser(body())
				if status == http.StatusFound {
					resp.Header.Set("Location", redirectTarget)
				}
				return resp, nil
			})}

			err = op.run(t.Context(), issuer, client)
			var httpErr *HTTPError
			if !errors.As(err, &httpErr) || httpErr.Status != status {
				t.Fatalf("want *HTTPError with status %d, got %T (%v)", status, err, err)
			}
			if endpointHits.Load() != 1 || redirectHits.Load() != 0 {
				t.Fatalf("endpoint hits = %d, redirect hits = %d; want 1, 0", endpointHits.Load(), redirectHits.Load())
			}
		})
	}
}

// Spec row 12c (base): a redirect from the token endpoint stops device polling even with a poll error body.
func TestWaitForToken_StopsOnRedirect(t *testing.T) {
	const issuer = "https://zone.example"
	const redirectTarget = "https://other.example/redirected"
	for _, code := range []string{"authorization_pending", "slow_down"} {
		t.Run(code, func(t *testing.T) {
			var polls, redirectHits int
			client := &http.Client{Transport: metadataTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() == redirectTarget {
					redirectHits++
					return revocationTestResponse(http.StatusOK, `{}`), nil
				}
				polls++
				if polls > 1 {
					return revocationTestResponse(http.StatusOK, `{"access_token":"access","token_type":"Bearer"}`), nil
				}
				resp := revocationTestResponse(http.StatusFound, fmt.Sprintf(`{"error":%q}`, code))
				resp.Header.Set("Location", redirectTarget)
				return resp, nil
			})}
			clock := newFakeDeviceClock()
			c := mustDeviceClient(t, issuer, WithDevicePublicClient("client"), WithDeviceHTTPClient(client),
				WithDeviceClock(clock), WithDeviceMetadata(&AuthorizationServerMetadata{
					Issuer: issuer, TokenEndpoint: issuer + "/token", DeviceAuthorizationEndpoint: issuer + "/device",
				}))
			token, err := c.WaitForToken(t.Context(), DeviceAuthorization{
				DeviceCode: "device", Interval: 5, ExpiresAt: clock.Now().Add(time.Minute),
			})
			var httpErr *HTTPError
			if !errors.As(err, &httpErr) || httpErr.Status != http.StatusFound || token != nil {
				t.Errorf("want nil token and *HTTPError with status 302; got token=%v, err=%T (%v)", token, err, err)
			}
			if polls != 1 || redirectHits != 0 {
				t.Errorf("token endpoint hits = %d, redirect hits = %d; want 1, 0", polls, redirectHits)
			}
		})
	}
}
