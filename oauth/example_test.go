package oauth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/keycardai/go-sdk/oauth"
)

func ExampleIsInsufficientAuthorization() {
	err := fmt.Errorf("token exchange: %w", &oauth.OAuthError{
		ErrorCode: "insufficient_authorization",
		Status:    http.StatusBadRequest,
	})
	fmt.Println(oauth.IsInsufficientAuthorization(err))
	// Output: true
}

func ExampleDiscoverCredential() {
	credential, err := oauth.DiscoverCredential(map[string]string{
		"KEYCARD_CLIENT_ID":     "my-client",
		"KEYCARD_CLIENT_SECRET": "example-secret",
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("%T\n", credential)
	// Output: *oauth.ClientSecretCredential
}

// ExampleGenerateCodeChallenge derives an S256 PKCE challenge from a verifier
// (RFC 7636 Appendix B vector).
func ExampleGenerateCodeChallenge() {
	challenge, err := oauth.GenerateCodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", oauth.PKCEMethodS256)
	if err != nil {
		panic(err)
	}
	fmt.Println(challenge)
	// Output: E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
}

// ExampleBuildAuthorizeURL builds an authorization-code request URL with PKCE.
func ExampleBuildAuthorizeURL() {
	url, err := oauth.BuildAuthorizeURL("https://zone.keycard.cloud/authorize", oauth.AuthorizeURLParams{
		ClientID:      "my-client",
		RedirectURI:   "http://127.0.0.1:8765/callback",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		Scopes:        []string{"openid"},
		State:         "xyz",
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(url)
	// Output: https://zone.keycard.cloud/authorize?client_id=my-client&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback&response_type=code&scope=openid&state=xyz
}

func ExampleRevokeToken() {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	err := oauth.RevokeToken(context.Background(), "", oauth.RevokeTokenRequest{
		Token:    "refresh-token",
		ClientID: "public-client",
	}, oauth.WithRevocationMetadata(&oauth.AuthorizationServerMetadata{
		Issuer:             server.URL,
		RevocationEndpoint: server.URL + "/revoke",
	}), oauth.WithRevocationHTTPClient(server.Client()))
	if err != nil {
		panic(err)
	}
	fmt.Println("revoked")
	// Output: revoked
}

func ExampleIntrospectToken() {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"active":false}`)
	}))
	defer server.Close()

	credential, err := oauth.NewClientSecret("confidential-client", "example-secret")
	if err != nil {
		panic(err)
	}
	result, err := oauth.IntrospectToken(context.Background(), "", oauth.IntrospectTokenRequest{
		Token:      "example-token",
		Credential: credential,
	}, oauth.WithIntrospectionMetadata(&oauth.AuthorizationServerMetadata{
		Issuer:                server.URL,
		IntrospectionEndpoint: server.URL + "/introspect",
	}), oauth.WithIntrospectionHTTPClient(server.Client()))
	if err != nil {
		panic(err)
	}
	fmt.Println("active:", result.Active)
	// Output: active: false
}

// ExampleNewResourceClient calls a resource with a token from the local Keycard
// agent. The socket comes from KEYCARD_SOCKET, set by `keycard run`, or is the
// `keycard agent` daemon's default, which needs the org and zone.
func ExampleNewResourceClient() {
	source, err := oauth.NewAgentTokenSource(
		oauth.WithAgentWorkload("nightly-report"),
		oauth.WithAgentOrg("org-id"),
		oauth.WithAgentZone("zone-id"),
	)
	if err != nil {
		panic(err)
	}
	client, err := oauth.NewResourceClient(source, "https://api.github.com", "repo")
	if err != nil {
		panic(err)
	}

	resp, err := client.Get("https://api.github.com/user")
	if oauth.IsDeclined(err) {
		fmt.Println("the request was declined")
		return
	}
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.Status)
}

// ExampleNewTokenPresentation shows where a Keycard-Password credential goes:
// the username in one header and the password in another. The printed forms
// leave out the secrets.
func ExampleNewTokenPresentation() {
	token := &oauth.TokenResponse{
		AccessToken: "plaid-secret",
		TokenType:   oauth.TokenTypeKeycardPassword,
		Username:    "plaid-client-id",
		Method: json.RawMessage(`{
			"username": {"in": "header", "name": "PLAID-CLIENT-ID"},
			"password": {"in": "header", "name": "PLAID-SECRET"}
		}`),
	}
	presentation, err := oauth.NewTokenPresentation(token)
	if err != nil {
		panic(err)
	}
	fmt.Println(presentation)
	fmt.Println(token)
	// Output:
	// {Headers:[Plaid-Client-Id Plaid-Secret] Query:[] Cookies:[]}
	// {TokenType:Keycard-Password ExpiresIn:<nil> Scope:[] IssuedTokenType: Method:{"username":{"in":"header","name":"PLAID-CLIENT-ID"},"password":{"in":"header","name":"PLAID-SECRET"}}}
}

// ExampleAccessContext_HTTPClient sends a request with the token granted for
// the resource the URL falls under.
func ExampleAccessContext_HTTPClient() {
	var ac *oauth.AccessContext // from mcp.AccessContextFromRequest or AuthProvider.ExchangeTokens

	resp, err := ac.HTTPClient().Get("https://api.pagerduty.com/incidents")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer resp.Body.Close()
}
