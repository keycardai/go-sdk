package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/keycardai/go-sdk/internal/printed/printedtest"
)

// Spec rows are the Unit Tests rows of
// specs/oauth-client/credential-placement.md in keycard-sdk-spec.

func apiKeyToken(key, method string) *TokenResponse {
	return &TokenResponse{AccessToken: key, TokenType: TokenTypeKeycardAPIKey, Method: []byte(method)}
}

func passwordToken(username, password, method string) *TokenResponse {
	return &TokenResponse{AccessToken: password, TokenType: TokenTypeKeycardPassword, Username: username, Method: []byte(method)}
}

func allowAll(string) bool { return true }

func TestNewTokenPresentation(t *testing.T) {
	headers := func(kv ...string) TokenPresentation {
		p := TokenPresentation{Headers: map[string]string{}, Query: map[string]string{}, Cookies: map[string]string{}}
		for i := 0; i < len(kv); i += 2 {
			p.Headers[kv[i]] = kv[i+1]
		}
		return p
	}
	cookieKey := "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~"
	for _, tc := range []struct {
		name  string
		token *TokenResponse
		opts  []PresentationOption
		want  TokenPresentation
	}{
		// Spec row 1.
		{name: "Bearer", token: &TokenResponse{AccessToken: "t", TokenType: "Bearer"},
			want: headers("Authorization", "Bearer t")},
		// Spec row 2.
		{name: "no token_type is Bearer", token: &TokenResponse{AccessToken: "t"},
			want: headers("Authorization", "Bearer t")},
		// Spec row 3.
		{name: "empty token_type is Bearer", token: &TokenResponse{AccessToken: "t", TokenType: ""},
			want: headers("Authorization", "Bearer t")},
		// Spec row 4.
		{name: "Bearer ignores method", token: &TokenResponse{AccessToken: "t", TokenType: "bearer", Method: []byte(`{"in":"header","name":"X-API-Key"}`)},
			want: headers("Authorization", "Bearer t")},
		// Spec row 5.
		{name: "Basic", token: &TokenResponse{AccessToken: "pw", TokenType: "Basic", UserID: "svc"},
			want: headers("Authorization", "Basic c3ZjOnB3")},
		// Spec row 6.
		{name: "API key in a header", token: apiKeyToken("k", `{"in":"header","name":"X-API-Key"}`),
			want: headers("X-Api-Key", "k")},
		// Spec row 7.
		{name: "API key in the Authorization header", token: apiKeyToken("k", `{"in":"header","name":"authorization"}`),
			want: headers("Authorization", "k")},
		// Spec row 8.
		{name: "API key in the query", token: apiKeyToken("k", `{"in":"query","name":"api_key"}`),
			want: TokenPresentation{Headers: map[string]string{}, Query: map[string]string{"api_key": "k"}, Cookies: map[string]string{}}},
		// Spec row 9.
		{name: "API key in a cookie", token: apiKeyToken("k", `{"in":"cookie","name":"X-API-KEY"}`),
			want: TokenPresentation{Headers: map[string]string{}, Query: map[string]string{}, Cookies: map[string]string{"X-API-KEY": "k"}}},
		// Spec row 10.
		{name: "API key with an auth scheme", token: apiKeyToken("k", `{"in":"scheme","name":"Sentry-Bearer"}`),
			want: headers("Authorization", "Sentry-Bearer k")},
		// Spec row 11.
		{name: "API key with an auth scheme parameter", token: apiKeyToken("u+abc123", `{"in":"scheme","name":"Token","scheme_parameter":"token"}`),
			want: headers("Authorization", "Token token=u+abc123")},
		// Spec row 12.
		{name: "token type matches without case", token: &TokenResponse{AccessToken: "k", TokenType: "keycard-api-key", Method: []byte(`{"in":"header","name":"X-API-Key"}`)},
			want: headers("X-Api-Key", "k")},
		// Spec row 13.
		{name: "password in two headers", token: passwordToken("plaid-client-id", "plaid-secret",
			`{"username":{"in":"header","name":"PLAID-CLIENT-ID"},"password":{"in":"header","name":"PLAID-SECRET"}}`),
			want: headers("Plaid-Client-Id", "plaid-client-id", "Plaid-Secret", "plaid-secret")},
		// Spec row 14.
		{name: "password username in the query and password in Authorization", token: passwordToken("u", "p",
			`{"username":{"in":"query","name":"client_id"},"password":{"in":"header","name":"Authorization"}}`),
			want: TokenPresentation{Headers: map[string]string{"Authorization": "p"}, Query: map[string]string{"client_id": "u"}, Cookies: map[string]string{}}},
		// Spec row 14a.
		{name: "password in two query parameters", token: passwordToken("u", "p",
			`{"username":{"in":"query","name":"client_id"},"password":{"in":"query","name":"secret"}}`),
			want: TokenPresentation{Headers: map[string]string{}, Query: map[string]string{"client_id": "u", "secret": "p"}, Cookies: map[string]string{}}},
		// Spec row 15.
		{name: "Mcp-Session-Id header", token: apiKeyToken("k", `{"in":"header","name":"Mcp-Session-Id"}`),
			want: headers("Mcp-Session-Id", "k")},
		// Spec row 16.
		{name: "allow-header permits Host", token: apiKeyToken("k", `{"in":"header","name":"Host"}`), opts: []PresentationOption{WithPlacementAllowHeader(allowAll)},
			want: headers("Host", "k")},
		// Spec row 17.
		{name: "cookie key with every cookie-octet", token: apiKeyToken(cookieKey, `{"in":"cookie","name":"k"}`),
			want: TokenPresentation{Headers: map[string]string{}, Query: map[string]string{}, Cookies: map[string]string{"k": cookieKey}}},
		// Entry names compare by ASCII case only. "ſ" (U+017F) is not "s".
		{name: "password entry names differ by a non-ASCII letter", token: passwordToken("u", "p",
			`{"username":{"in":"query","name":"\u017fid"},"password":{"in":"query","name":"sid"}}`),
			want: TokenPresentation{Headers: map[string]string{}, Query: map[string]string{"\u017fid": "u", "sid": "p"}, Cookies: map[string]string{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewTokenPresentation(tc.token, tc.opts...)
			if err != nil {
				t.Fatalf("NewTokenPresentation: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("presentation: got headers %q query %q cookies %q, want headers %q query %q cookies %q",
					got.Headers, got.Query, got.Cookies, tc.want.Headers, tc.want.Query, tc.want.Cookies)
			}
		})
	}
}

func TestNewTokenPresentation_Refusals(t *testing.T) {
	const secret = "s3cret-value"
	refuseInternal := WithPlacementAllowHeader(func(name string) bool {
		return DefaultAllowHeader(name) && !strings.HasPrefix(strings.ToLower(name), "x-internal-")
	})
	passwordMethod := `{"username":{"in":"header","name":"X-User"},"password":{"in":"header","name":"X-Secret"}}`
	type refusal struct {
		token *TokenResponse
		opts  []PresentationOption
	}
	for _, tc := range []struct {
		name  string
		cases []refusal
		want  CredentialPlacementReason
	}{
		// Spec row 18.
		{name: "unknown token type", want: PlacementUnsupportedTokenType, cases: []refusal{
			{token: &TokenResponse{AccessToken: secret, TokenType: "MAC"}},
			{token: &TokenResponse{AccessToken: secret, TokenType: " Bearer "}},
		}},
		// Token types compare by ASCII case only. "ſ" (U+017F) is not
		// "s", and the Kelvin sign (U+212A) is not "K".
		{name: "token type that matches only with Unicode case folding", want: PlacementUnsupportedTokenType, cases: []refusal{
			{token: &TokenResponse{AccessToken: secret, TokenType: "Ba\u017fic", UserID: "svc"}},
			{token: &TokenResponse{AccessToken: secret, TokenType: "\u212aeycard-API-Key", Method: []byte(`{"in":"header","name":"X-API-Key"}`)}},
		}},
		// Spec row 19.
		{name: "token type N_A", want: PlacementUnsupportedTokenType, cases: []refusal{{token: &TokenResponse{AccessToken: secret, TokenType: "N_A"}}}},
		// Spec row 20.
		{name: "API key without method", want: PlacementInvalidMethod, cases: []refusal{
			{token: &TokenResponse{AccessToken: secret, TokenType: TokenTypeKeycardAPIKey}},
			{token: apiKeyToken(secret, `null`)},
		}},
		// Spec row 21.
		{name: "method is not an object", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `"header"`)}, {token: apiKeyToken(secret, `[]`)}}},
		// Spec row 22.
		{name: "unknown in", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"body","name":"k"}`)}}},
		// Spec row 23.
		{name: "in compares with case", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"Header","name":"X-API-Key"}`)}}},
		// Spec row 24.
		{name: "method with an extra member", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"header","name":"X-API-Key","location":"x"}`)}}},
		// Spec row 25.
		{name: "method without in", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"name":"X-API-Key"}`)}}},
		// Spec row 26.
		{name: "method without a string name", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"header"}`)}, {token: apiKeyToken(secret, `{"in":"header","name":7}`)}}},
		// Spec row 27.
		{name: "scheme_parameter outside scheme", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"header","name":"X-API-Key","scheme_parameter":"token"}`)}}},
		// Spec row 28.
		{name: "invalid header name", want: PlacementInvalidMethod, cases: []refusal{
			{token: apiKeyToken(secret, `{"in":"header","name":""}`)},
			{token: apiKeyToken(secret, `{"in":"header","name":"X API"}`)},
		}},
		// Spec row 29.
		{name: "header the default allow-header refuses", want: PlacementInvalidMethod, cases: []refusal{
			{token: apiKeyToken(secret, `{"in":"header","name":"Host"}`)},
			{token: apiKeyToken(secret, `{"in":"header","name":"transfer-encoding"}`)},
			{token: apiKeyToken(secret, `{"in":"header","name":"X-Forwarded-For"}`)},
			{token: apiKeyToken(secret, `{"in":"header","name":"Sec-Fetch-Mode"}`)},
			{token: apiKeyToken(secret, `{"in":"header","name":"cookie"}`)},
			{token: apiKeyToken(secret, `{"in":"header","name":"Content-Type"}`)},
			{token: apiKeyToken(secret, `{"in":"header","name":"content-encoding"}`)},
			{token: apiKeyToken(secret, `{"in":"header","name":"Expect"}`)},
		}},
		// Spec row 30.
		{name: "header a custom allow-header refuses", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"header","name":"X-Internal-User"}`), opts: []PresentationOption{refuseInternal}}}},
		// Spec row 31.
		{name: "invalid header name with allow-all", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"header","name":"X API"}`), opts: []PresentationOption{WithPlacementAllowHeader(allowAll)}}}},
		// Spec row 32.
		{name: "password username in a refused header", want: PlacementInvalidMethod, cases: []refusal{{token: passwordToken("u", secret,
			`{"username":{"in":"header","name":"Host"},"password":{"in":"header","name":"X-Secret"}}`)}}},
		// Spec row 33.
		{name: "empty query name", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"query","name":""}`)}}},
		// Spec row 34.
		{name: "invalid cookie name", want: PlacementInvalidMethod, cases: []refusal{{token: apiKeyToken(secret, `{"in":"cookie","name":"a=b"}`)}}},
		// Spec row 35.
		{name: "invalid scheme name or parameter", want: PlacementInvalidMethod, cases: []refusal{
			{token: apiKeyToken(secret, `{"in":"scheme","name":"Token token"}`)},
			{token: apiKeyToken(secret, `{"in":"scheme","name":"Token","scheme_parameter":"a b"}`)},
		}},
		// Spec row 36.
		{name: "password method without password", want: PlacementInvalidMethod, cases: []refusal{{token: passwordToken("u", secret, `{"username":{"in":"header","name":"X-User"}}`)}}},
		// Spec row 37.
		{name: "password method with a third member", want: PlacementInvalidMethod, cases: []refusal{{token: passwordToken("u", secret,
			`{"username":{"in":"header","name":"X-User"},"password":{"in":"header","name":"X-Secret"},"realm":{"in":"header","name":"X-Realm"}}`)}}},
		// Spec row 38.
		{name: "password method in the API key shape", want: PlacementInvalidMethod, cases: []refusal{{token: passwordToken("u", secret, `{"in":"header","name":"X-Secret"}`)}}},
		// Spec row 39.
		{name: "password in a cookie or a scheme", want: PlacementInvalidMethod, cases: []refusal{
			{token: passwordToken("u", secret, `{"username":{"in":"header","name":"X-User"},"password":{"in":"cookie","name":"secret"}}`)},
			{token: passwordToken("u", secret, `{"username":{"in":"header","name":"X-User"},"password":{"in":"scheme","name":"Token"}}`)},
		}},
		// Spec row 40.
		{name: "password entry with scheme_parameter", want: PlacementInvalidMethod, cases: []refusal{{token: passwordToken("u", secret,
			`{"username":{"in":"header","name":"X-User"},"password":{"in":"header","name":"X-Secret","scheme_parameter":"token"}}`)}}},
		// Spec row 41.
		{name: "password entries with the same name", want: PlacementInvalidMethod, cases: []refusal{{token: passwordToken("u", secret,
			`{"username":{"in":"header","name":"X-Key"},"password":{"in":"header","name":"x-key"}}`)}}},
		// Spec row 42. One case covers both because a missing username and an
		// empty one are the same Go value.
		{name: "password without username", want: PlacementInvalidCredential, cases: []refusal{{token: passwordToken("", secret, passwordMethod)}}},
		// Spec row 43.
		{name: "Basic without a valid user_id", want: PlacementInvalidCredential, cases: []refusal{
			{token: &TokenResponse{AccessToken: secret, TokenType: TokenTypeBasic}},
			{token: &TokenResponse{AccessToken: secret, TokenType: TokenTypeBasic, UserID: "a:b"}},
		}},
		// Spec row 44.
		{name: "empty API key", want: PlacementInvalidCredential, cases: []refusal{{token: apiKeyToken("", `{"in":"header","name":"X-API-Key"}`)}}},
		// Spec row 45.
		{name: "control character in a header value", want: PlacementInvalidCredential, cases: []refusal{
			{token: apiKeyToken(secret+"\r\n", `{"in":"header","name":"X-API-Key"}`)},
			{token: passwordToken(secret+"\x00", secret, passwordMethod)},
		}},
		// Spec row 46.
		{name: "invalid cookie value", want: PlacementInvalidCredential, cases: []refusal{
			{token: apiKeyToken(secret+";b", `{"in":"cookie","name":"k"}`)},
			{token: apiKeyToken(secret+" b", `{"in":"cookie","name":"k"}`)},
			{token: apiKeyToken(secret+",b", `{"in":"cookie","name":"k"}`)},
			{token: apiKeyToken(secret+`"b`, `{"in":"cookie","name":"k"}`)},
			{token: apiKeyToken(secret+`\b`, `{"in":"cookie","name":"k"}`)},
			{token: apiKeyToken(secret+"\tb", `{"in":"cookie","name":"k"}`)},
			{token: apiKeyToken(secret+"éb", `{"in":"cookie","name":"k"}`)},
		}},
		// Spec row 47.
		{name: "header value with leading or trailing whitespace", want: PlacementInvalidCredential, cases: []refusal{
			{token: apiKeyToken(" "+secret, `{"in":"header","name":"X-API-Key"}`)},
			{token: apiKeyToken(secret+" ", `{"in":"header","name":"X-API-Key"}`)},
			{token: apiKeyToken(secret+"\t", `{"in":"header","name":"X-API-Key"}`)},
			{token: apiKeyToken(" "+secret, `{"in":"scheme","name":"Token"}`)},
			{token: passwordToken(secret+" ", secret, passwordMethod)},
		}},
	} {
		for i, c := range tc.cases {
			t.Run(fmt.Sprintf("%s %d", tc.name, i), func(t *testing.T) {
				p, err := NewTokenPresentation(c.token, c.opts...)
				if err == nil {
					t.Fatalf("NewTokenPresentation: got %v, want a %s refusal", p, tc.want)
				}
				var pe *CredentialPlacementError
				if !errors.As(err, &pe) {
					t.Fatalf("error %T is not a *CredentialPlacementError", err)
				}
				if pe.Reason != tc.want {
					t.Errorf("reason: got %s, want %s (%v)", pe.Reason, tc.want, err)
				}
				if pe.TokenType != c.token.TokenType {
					t.Errorf("token type: got %q, want %q", pe.TokenType, c.token.TokenType)
				}
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error message includes the secret: %v", err)
				}
			})
		}
	}
}

func TestNewTokenPresentation_ValidationBranches(t *testing.T) {
	const queryHeader = `{"username":{"in":"query","name":"username"},"password":{"in":"header","name":"X-Secret"}}`
	for _, tc := range []struct {
		name  string
		token *TokenResponse
		want  CredentialPlacementReason
	}{
		{"Bearer empty", &TokenResponse{TokenType: TokenTypeBearer}, PlacementInvalidCredential},
		{"Basic empty password", &TokenResponse{TokenType: TokenTypeBasic, UserID: "svc"}, PlacementInvalidCredential},
		{"API key empty query value", apiKeyToken("", `{"in":"query","name":"k"}`), PlacementInvalidCredential},
		{"API key empty cookie value", apiKeyToken("", `{"in":"cookie","name":"k"}`), PlacementInvalidCredential},
		{"API key invalid scheme value", apiKeyToken("k\r", `{"in":"scheme","name":"Key"}`), PlacementInvalidCredential},
		{"API key malformed JSON", apiKeyToken("k", `{"in":`), PlacementInvalidMethod},
		{"API key numeric in", apiKeyToken("k", `{"in":1,"name":"k"}`), PlacementInvalidMethod},
		{"API key numeric scheme parameter", apiKeyToken("k", `{"in":"scheme","name":"Key","scheme_parameter":1}`), PlacementInvalidMethod},
		{"password malformed entry", passwordToken("u", "p", `{"username":null,"password":{"in":"query","name":"p"}}`), PlacementInvalidMethod},
		{"password entry missing in", passwordToken("u", "p", `{"username":{"name":"u"},"password":{"in":"query","name":"p"}}`), PlacementInvalidMethod},
		{"password entry empty query name", passwordToken("u", "p", `{"username":{"in":"query","name":""},"password":{"in":"query","name":"p"}}`), PlacementInvalidMethod},
		{"password invalid header value", passwordToken("u", "p\n", queryHeader), PlacementInvalidCredential},
		{"password empty query value", passwordToken("u", "", `{"username":{"in":"query","name":"u"},"password":{"in":"query","name":"p"}}`), PlacementInvalidCredential},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewTokenPresentation(tc.token)
			var pe *CredentialPlacementError
			var ke KeycardError
			if !errors.As(err, &pe) || !errors.As(err, &ke) || pe.Reason != tc.want || pe.TokenType != tc.token.TokenType {
				t.Fatalf("got %v, want %s *CredentialPlacementError for %s", err, tc.want, tc.token.TokenType)
			}
			if len(got.Headers)+len(got.Query)+len(got.Cookies) > 0 {
				t.Errorf("invalid credential produced fields: %v", got)
			}
		})
	}
}

func TestTokenPresentation_ApplyWithoutHeaders(t *testing.T) {
	p, err := NewTokenPresentation(&TokenResponse{AccessToken: "t"})
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{}
	p.apply(req)
	if want := (http.Header{"Authorization": {"Bearer t"}}); !reflect.DeepEqual(req.Header, want) {
		t.Errorf("headers: got %v, want %v", req.Header, want)
	}
}

func TestTokenPresentation_ScrubTransportError(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://api.example/%invalid?api_key=k", Err: io.EOF}
	if got := (TokenPresentation{}).scrub(err); got != err || err.URL != "https://api.example/%invalid?api_key=k" {
		t.Fatalf("presentation without query fields changed error: %v", got)
	}
	p := TokenPresentation{Query: map[string]string{"api_key": "k"}}
	if got := p.scrub(err); got != err || err.URL != "" || !errors.Is(got, io.EOF) {
		t.Errorf("got %v, want original error with URL cleared and cause preserved", got)
	}
}

func TestDefaultAllowHeader(t *testing.T) {
	for name, want := range map[string]bool{
		"Authorization": true, "X-API-Key": true, "Mcp-Session-Id": true, "Set-Cookie": true,
		"Connection": false, "proxy-connection": false, "Keep-Alive": false, "TE": false,
		"Trailer": false, "Transfer-Encoding": false, "Upgrade": false, "Proxy-Authenticate": false,
		"Proxy-Authorization": false, "content-length": false, "Content-Type": false,
		"CONTENT-ENCODING": false, "Expect": false, "HOST": false, "Forwarded": false,
		"cookie": false, "x-forwarded-proto": false, "Sec-Fetch-Mode": false,
	} {
		if got := DefaultAllowHeader(name); got != want {
			t.Errorf("DefaultAllowHeader(%q): got %v, want %v", name, got, want)
		}
	}
}

// Spec row 48.
func TestDefaultAllowRedirect(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"https://a.example/x", "https://a.example:443/y", true},
		{"http://a.example/x", "http://a.example:80/y", true},
		{"https://a.example/x", "http://a.example/x", false},
		{"https://a.example/x", "https://b.example/x", false},
		{"https://a.example/x", "https://a.example:8443/x", false},
	} {
		from, _ := url.Parse(tc.from)
		to, _ := url.Parse(tc.to)
		if got := DefaultAllowRedirect(from, to); got != tc.want {
			t.Errorf("DefaultAllowRedirect(%s, %s): got %v, want %v", tc.from, tc.to, got, tc.want)
		}
	}
}

// Spec row 49.
func TestTokenPresentation_PrintedForm(t *testing.T) {
	token := passwordToken("the-username", "the-password",
		`{"username": {"in":"header","name":"PLAID-CLIENT-ID"}, "password":{"in":"query","name":"secret"}}`)
	token.RefreshToken = "the-refresh-token"
	token.UserID = "the-user-id"
	presentation, err := NewTokenPresentation(token)
	if err != nil {
		t.Fatal(err)
	}
	const tokenForm = `{TokenType:Keycard-Password ExpiresIn:<nil> Scope:[] IssuedTokenType: ` +
		`Method:{"username":{"in":"header","name":"PLAID-CLIENT-ID"},"password":{"in":"query","name":"secret"}}}`
	secrets := []string{"the-username", "the-password", "the-refresh-token", "the-user-id"}
	for _, tc := range []struct {
		name  string
		value any
		want  string
	}{
		{name: "token response", value: token, want: tokenForm},
		{name: "presentation", value: presentation, want: "{Headers:[Plaid-Client-Id] Query:[secret] Cookies:[]}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			printedtest.Check(t, tc.value, tc.want, secrets...)
		})
	}
}

func TestCredentialPlacementError_Retryable(t *testing.T) {
	for _, reason := range []CredentialPlacementReason{
		PlacementUnsupportedTokenType, PlacementInvalidMethod, PlacementInvalidCredential,
		PlacementInvalidOrigin, PlacementInvalidPath, PlacementAmbiguousResource,
		PlacementTooManyRedirects, PlacementRedirectRefused,
	} {
		if (&CredentialPlacementError{Reason: reason}).Retryable() {
			t.Errorf("%s: Retryable() = true, want false", reason)
		}
	}
}

// Token Exchange rows 28 to 31c (specs/oauth-client/token-exchange.md) and
// Client Credentials rows 5a to 5c. Each case runs through both grants against
// a token endpoint that answers with body.
func TestTokenResponse_PlacementMembers(t *testing.T) {
	method := `{"username": {"in": "header", "name": "PLAID-CLIENT-ID"}, "password": {"in": "header", "name": "PLAID-SECRET"}}`
	for _, tc := range []struct {
		name string
		body string
		want TokenResponse
		// wantErr is a substring of the error both grants return.
		wantErr           string
		wantAuthorization string
	}{
		// Token Exchange row 28, Client Credentials row 5a.
		{
			name: "Keycard-API-Key with method",
			body: `{"access_token":"k","token_type":"Keycard-API-Key","method":{"in": "query", "name": "api_key"}}`,
			want: TokenResponse{AccessToken: "k", TokenType: "Keycard-API-Key", Method: []byte(`{"in": "query", "name": "api_key"}`)},
		},
		// Token Exchange row 29, Client Credentials row 5b.
		{
			name: "Keycard-Password with username and method",
			body: `{"access_token":"p","token_type":"Keycard-Password","username":"u","method":` + method + `}`,
			want: TokenResponse{AccessToken: "p", TokenType: "Keycard-Password", Username: "u", Method: []byte(method)},
		},
		// Token Exchange row 30, Client Credentials row 5c.
		{
			name: "Basic with user_id",
			body: `{"access_token":"p","token_type":"Basic","user_id":"svc"}`,
			want: TokenResponse{AccessToken: "p", TokenType: "Basic", UserID: "svc"},
		},
		// Token Exchange row 31.
		{
			name: "unknown token type MAC",
			body: `{"access_token":"t","token_type":"MAC"}`,
			want: TokenResponse{AccessToken: "t", TokenType: "MAC"},
		},
		// A null method is the same as no method.
		{
			name: "null method",
			body: `{"access_token":"t","token_type":"Keycard-API-Key","method":null}`,
			want: TokenResponse{AccessToken: "t", TokenType: "Keycard-API-Key"},
		},
		// An absent or null token_type is Bearer.
		{
			name: "no token_type",
			body: `{"access_token":"t"}`,
			want: TokenResponse{AccessToken: "t", TokenType: TokenTypeBearer},
		},
		{
			name: "null token_type",
			body: `{"access_token":"t","token_type":null}`,
			want: TokenResponse{AccessToken: "t", TokenType: TokenTypeBearer},
		},
		// Spec row 31c: an empty token_type is kept, and placement sends it as Bearer.
		{
			name:              "empty token_type is preserved and placed as Bearer",
			body:              `{"access_token":"t","token_type":""}`,
			want:              TokenResponse{AccessToken: "t", TokenType: ""},
			wantAuthorization: "Bearer t",
		},
		// RFC 6749 section 5.1 and appendix A.13: token_type is a JSON string.
		{name: "number token_type", body: `{"access_token":"t","token_type":5}`, wantErr: "token_type is not a string"},
		{name: "object token_type", body: `{"access_token":"t","token_type":{}}`, wantErr: "token_type is not a string"},
		{name: "boolean token_type", body: `{"access_token":"t","token_type":true}`, wantErr: "token_type is not a string"},
	} {
		mux := http.NewServeMux()
		srv := httptest.NewServer(mux)
		mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "token_endpoint": srv.URL + "/token"})
		})
		mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tc.body)
		})
		grants := []struct {
			name string
			run  func(context.Context) (*TokenResponse, error)
		}{
			{"token exchange", func(ctx context.Context) (*TokenResponse, error) {
				return NewTokenExchangeClient(srv.URL).ExchangeToken(ctx, TokenExchangeRequest{SubjectToken: "st", Resource: "urn:r"})
			}},
			{"client credentials", func(ctx context.Context) (*TokenResponse, error) {
				return NewClientCredentialsClient(srv.URL, WithCCBasicAuth("id", "secret")).RequestToken(ctx, ClientCredentialsRequest{Resource: "urn:r"})
			}},
		}
		for _, g := range grants {
			t.Run(tc.name+"/"+g.name, func(t *testing.T) {
				got, err := g.run(context.Background())
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("got %+v, %v; want an error containing %q", got, err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(*got, tc.want) {
					t.Errorf("got %+v method %s, want %+v method %s", *got, got.Method, tc.want, tc.want.Method)
				}
				if tc.wantAuthorization != "" {
					presentation, err := NewTokenPresentation(got)
					if err != nil {
						t.Fatal(err)
					}
					req := httptest.NewRequest(http.MethodGet, "https://resource.example/", nil)
					req.Header.Set("Authorization", "Bearer app")
					presentation.apply(req)
					if got := req.Header.Values("Authorization"); !reflect.DeepEqual(got, []string{tc.wantAuthorization}) {
						t.Errorf("Authorization = %q, want [%q]", got, tc.wantAuthorization)
					}
				}
			})
		}
		srv.Close()
	}
}
