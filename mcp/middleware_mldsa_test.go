//go:build go1.27

package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/keycardai/go-sdk/oauth"
)

// Spec row 6 (net-http) and row 26 (bearer-token-verification-middleware):
// accept the shared ML-DSA-65 token only with an explicit allowlist.
func TestResourceBinding_BearerAlgorithms(t *testing.T) {
	if _, err := oauth.NewJWTVerifier(nil, []string{"https://issuer.example"}, oauth.WithAlgorithms("ML-DSA-65"), oauth.WithAllowAnyAudience()); err != nil {
		t.Skipf("native ML-DSA is unavailable in this Go build: %v", err)
	}

	var fixture struct {
		Claims   json.RawMessage `json:"claims"`
		Clock    int64           `json:"clock"`
		Issuer   string          `json:"trusted_issuer"`
		Audience string          `json:"audience"`
		Vector   struct {
			JWK       json.RawMessage `json:"jwk"`
			RFCJWS    string          `json:"rfc_jws"`
			Signature string          `json:"access_token_signature"`
		} `json:"ML-DSA-65"`
	}
	raw, err := os.ReadFile("../oauth/testdata/ml-dsa.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	var claims bytes.Buffer
	if err := json.Compact(&claims, fixture.Claims); err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(fixture.Vector.RFCJWS, ".")
	token := header + "." + oauth.Base64URLEncode(claims.Bytes()) + "." + fixture.Vector.Signature

	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(fixture.Clock, 0)))
		jwksURL := fixture.Issuer + "/jwks"
		client := &http.Client{Transport: bindingTransport(func(r *http.Request) (*http.Response, error) {
			var body string
			switch r.URL.String() {
			case fixture.Issuer + "/.well-known/oauth-authorization-server":
				body = fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, fixture.Issuer, jwksURL)
			case jwksURL:
				body = fmt.Sprintf(`{"keys":[%s]}`, fixture.Vector.JWK)
			default:
				return nil, fmt.Errorf("unexpected fetch: %s", r.URL)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		keyring := WithBearerKeyring(oauth.NewJWKSOAuthKeyring(oauth.WithKeyringHTTPClient(client)))
		b := makeBinding(t, fixture.Issuer, WithResourceIdentifier(fixture.Audience))
		defaultAuth := bindingAuth(t, b, keyring)
		optInAuth := bindingAuth(t, b, keyring, WithBearerAlgorithms("ML-DSA-65"))
		rejected := sendBindingRequest(defaultAuth, fixture.Audience, token, nil)
		if rejected.Code != http.StatusUnauthorized || !strings.Contains(rejected.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatalf("default verification = %d; challenge = %q", rejected.Code, rejected.Header().Get("WWW-Authenticate"))
		}
		assertBindingResponse(t, sendBindingRequest(optInAuth, fixture.Audience, token, nil), http.StatusNoContent, "", "")
	})
}
