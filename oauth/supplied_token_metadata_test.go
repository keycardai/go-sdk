package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
)

type suppliedMetadataCredential struct {
	calls [][2]string
}

func (c *suppliedMetadataCredential) Auth(string) *ClientAuth { return nil }

func (c *suppliedMetadataCredential) PrepareTokenExchangeRequest(_ context.Context, _, _ string, opts *PrepareOptions) (*TokenExchangeRequest, error) {
	c.calls = append(c.calls, [2]string{opts.Issuer, opts.TokenEndpoint})
	return &TokenExchangeRequest{ClientAssertion: "assertion", ClientAssertionType: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, nil
}

func (c *suppliedMetadataCredential) ClientAuthentication(_ context.Context, issuer, endpoint string) (*ClientAuthentication, error) {
	c.calls = append(c.calls, [2]string{issuer, endpoint})
	return &ClientAuthentication{Form: url.Values{"client_assertion": {"assertion"}}}, nil
}

func TestSuppliedTokenMetadata(t *testing.T) {
	type grant func(context.Context) (*TokenResponse, error)
	for _, tc := range []struct {
		name string
		row  int
		new  func(string, *AuthorizationServerMetadata, *http.Client, ApplicationCredential) grant
	}{
		{"exchange", 32, func(issuer string, md *AuthorizationServerMetadata, httpClient *http.Client, credential ApplicationCredential) grant {
			client := NewTokenExchangeClient(issuer, WithTokenExchangeMetadata(md), WithTokenExchangeHTTPClient(httpClient), WithTokenExchangeCredential(credential))
			return func(ctx context.Context) (*TokenResponse, error) {
				return client.ExchangeToken(ctx, TokenExchangeRequest{SubjectToken: "subject"})
			}
		}},
		{"credentials", 13, func(issuer string, md *AuthorizationServerMetadata, httpClient *http.Client, credential ApplicationCredential) grant {
			client := NewClientCredentialsClient(issuer, WithCCMetadata(md), WithCCHTTPClient(httpClient), WithCCCredential(credential))
			return func(ctx context.Context) (*TokenResponse, error) {
				return client.RequestToken(ctx, ClientCredentialsRequest{})
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tokenPath = "/custom"
			const discoveryPath = "/.well-known/oauth-authorization-server"
			type request struct{ method, path string }
			requests := make(chan request, 10)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- request{r.Method, r.URL.Path}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case discoveryPath:
					fmt.Fprintf(w, `{"issuer":"https://%s","token_endpoint":"https://%s%s"}`, r.Host, r.Host, tokenPath)
				case "/redirect":
					w.Header().Set("Location", "https://"+r.Host+"/target")
					w.WriteHeader(http.StatusFound)
					fmt.Fprint(w, `{"error":"invalid_request"}`)
				default:
					fmt.Fprint(w, `{"access_token":"token","token_type":"Bearer"}`)
				}
			})
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			loopback := httptest.NewServer(handler)
			defer loopback.Close()
			assertRequests := func(t *testing.T, want ...request) {
				t.Helper()
				var got []request
				for len(requests) > 0 {
					got = append(got, <-requests)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("requests = %v; want %v", got, want)
				}
			}
			md := AuthorizationServerMetadata{Issuer: server.URL, TokenEndpoint: server.URL + tokenPath}

			// Spec rows 32 and 13: use supplied metadata and preserve the selected issuer.
			t.Run(fmt.Sprintf("row_%d_authentication", tc.row), func(t *testing.T) {
				for _, issuer := range []string{"", server.URL + "/"} {
					credential := &suppliedMetadataCredential{}
					if _, err := tc.new(issuer, &md, server.Client(), credential)(t.Context()); err != nil {
						t.Fatal(err)
					}
					wantIssuer := issuer
					if wantIssuer == "" {
						wantIssuer = md.Issuer
					}
					if want := [][2]string{{wantIssuer, md.TokenEndpoint}}; !reflect.DeepEqual(credential.calls, want) {
						t.Fatalf("credential calls = %v; want %v", credential.calls, want)
					}
					assertRequests(t, request{"POST", tokenPath})
				}
			})

			// Spec rows 33, 34, 36 and 14, 15, 17: invalid metadata is a configuration error.
			for _, invalid := range []struct {
				offset           int
				issuer, endpoint string
			}{
				{1, "https://other.example", md.TokenEndpoint},
				{2, server.URL, ""},
				{4, server.URL, "http://token.example/custom"},
			} {
				t.Run(fmt.Sprintf("row_%d_invalid_metadata", tc.row+invalid.offset), func(t *testing.T) {
					input := AuthorizationServerMetadata{Issuer: md.Issuer, TokenEndpoint: invalid.endpoint}
					_, err := tc.new(invalid.issuer, &input, server.Client(), nil)(t.Context())
					if !errors.As(err, new(*ConfigurationError)) {
						t.Fatalf("error = %v; want configuration error", err)
					}
					assertRequests(t)
				})
			}

			// Spec rows 35 and 16: issuer-only clients discover once within the TTL.
			t.Run(fmt.Sprintf("row_%d_issuer_only", tc.row+3), func(t *testing.T) {
				call := tc.new(server.URL, nil, server.Client(), nil)
				for range 2 {
					if _, err := call(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				assertRequests(t, request{"GET", discoveryPath}, request{"POST", tokenPath}, request{"POST", tokenPath})
			})

			// Spec rows 36a and 17a: accept loopback HTTP.
			t.Run(fmt.Sprintf("row_%da_loopback", tc.row+4), func(t *testing.T) {
				input := AuthorizationServerMetadata{Issuer: md.Issuer, TokenEndpoint: loopback.URL + tokenPath}
				if _, err := tc.new("", &input, loopback.Client(), nil)(t.Context()); err != nil {
					t.Fatal(err)
				}
				assertRequests(t, request{"POST", tokenPath})
			})

			// Spec rows 36b and 17b: return the redirect as an HTTP error.
			t.Run(fmt.Sprintf("row_%db_redirect", tc.row+4), func(t *testing.T) {
				input := AuthorizationServerMetadata{Issuer: md.Issuer, TokenEndpoint: server.URL + "/redirect"}
				_, err := tc.new("", &input, server.Client(), nil)(t.Context())
				var httpErr *HTTPError
				if !errors.As(err, &httpErr) || httpErr.Status != http.StatusFound {
					t.Fatalf("error = %v; want HTTP error with status 302", err)
				}
				assertRequests(t, request{"POST", "/redirect"})
			})
		})
	}
}
