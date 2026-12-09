package oauth

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Spec rows are the Sending requests rows of
// specs/delegated-access/access-context.md in keycard-sdk-spec.

// fakeResource is the base http.RoundTripper under the AccessContext client.
// It answers without a network, so tests can use the spec's https origins. It
// records each request it receives.
type fakeResource struct {
	// redirects maps scheme://host/path to the Location of a 302.
	redirects map[string]string
	// fail makes every request fail with a *url.Error that holds the URL.
	fail bool
	sent []sentRequest
}

type sentRequest struct {
	URL    string
	Header http.Header
}

func (f *fakeResource) RoundTrip(req *http.Request) (*http.Response, error) {
	f.sent = append(f.sent, sentRequest{URL: req.URL.String(), Header: req.Header.Clone()})
	if f.fail {
		return nil, &url.Error{Op: "Get", URL: req.URL.String(), Err: errors.New("connection refused")}
	}
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: req}
	if loc, ok := f.redirects[req.URL.Scheme+"://"+req.URL.Host+req.URL.Path]; ok {
		resp.StatusCode = http.StatusFound
		resp.Header.Set("Location", loc)
	}
	return resp, nil
}

const testResource = "https://api.example"

func keyToken(key string) *TokenResponse {
	return apiKeyToken(key, `{"in":"header","name":"X-API-Key"}`)
}

func queryToken(key string) *TokenResponse {
	return apiKeyToken(key, `{"in":"query","name":"api_key"}`)
}

// clientCase is one request through the AccessContext client.
type clientCase struct {
	name string
	// tokens defaults to a header X-API-Key token "k" for testResource.
	tokens map[string]*TokenResponse
	// setup runs after the client is created.
	setup         func(ac *AccessContext)
	allowRedirect func(from, to *url.URL) bool
	// url is absolute, or a path on testResource.
	url       string
	header    http.Header
	redirects map[string]string
	fail      bool
}

// send runs tc and returns the requests the resource received and the error.
func (tc clientCase) send(t *testing.T) ([]sentRequest, error) {
	t.Helper()
	tokens := tc.tokens
	if tokens == nil {
		tokens = map[string]*TokenResponse{testResource: keyToken("k")}
	}
	ac := NewAccessContextWithTokens(tokens)
	resource := &fakeResource{redirects: tc.redirects, fail: tc.fail}
	opts := []HTTPClientOption{WithBaseTransport(resource)}
	if tc.allowRedirect != nil {
		opts = append(opts, WithPlacementAllowRedirect(tc.allowRedirect))
	}
	client := ac.HTTPClient(opts...)
	if tc.setup != nil {
		tc.setup(ac)
	}

	target := tc.url
	if strings.HasPrefix(target, "/") {
		target = testResource + target
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range tc.header {
		req.Header[k] = v
	}
	callerURL, callerHeader := req.URL.String(), req.Header.Clone()

	resp, err := client.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if req.URL.String() != callerURL || !reflect.DeepEqual(req.Header, callerHeader) {
		t.Errorf("caller's request changed: %s %v", req.URL, req.Header)
	}
	return resource.sent, err
}

// Each case checks every request the resource receives: its URL and its whole
// header. Hops have the Referer that http.Client adds.
func TestAccessContextHTTPClient(t *testing.T) {
	sent := func(url string, header http.Header) sentRequest { return sentRequest{URL: url, Header: header} }
	allowAllRedirects := func(_, _ *url.URL) bool { return true }
	for _, tc := range []struct {
		clientCase
		want []sentRequest
	}{
		// Spec row 17.
		{clientCase{name: "scheme placement replaces Authorization", url: "/mcp",
			header: http.Header{"Authorization": {"Bearer old"}},
			tokens: map[string]*TokenResponse{testResource: apiKeyToken("k", `{"in":"scheme","name":"Token","scheme_parameter":"token"}`)}},
			[]sentRequest{sent("https://api.example/mcp", http.Header{"Authorization": {"Token token=k"}})}},
		// Spec row 18.
		{clientCase{name: "header placement removes Authorization", url: "/mcp",
			header: http.Header{"Authorization": {"Bearer old"}}},
			[]sentRequest{sent("https://api.example/mcp", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 19.
		{clientCase{name: "query placement removes Authorization", url: "/mcp",
			header: http.Header{"Authorization": {"Bearer old"}},
			tokens: map[string]*TokenResponse{testResource: queryToken("k")}},
			[]sentRequest{sent("https://api.example/mcp?api_key=k", http.Header{})}},
		// Spec row 20.
		{clientCase{name: "header replaces any case", url: "/mcp",
			header: http.Header{"x-api-key": {"old"}}},
			[]sentRequest{sent("https://api.example/mcp", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 21.
		{clientCase{name: "query value form-encoded", url: "/mcp?x=1",
			tokens: map[string]*TokenResponse{testResource: queryToken("a b&c")}},
			[]sentRequest{sent("https://api.example/mcp?x=1&api_key=a+b%26c", http.Header{})}},
		// Spec row 22.
		{clientCase{name: "query replaces every parameter of that name", url: "/mcp?api_key=old&x=1&api_key=old2&y=%2F",
			tokens: map[string]*TokenResponse{testResource: queryToken("k")}},
			[]sentRequest{sent("https://api.example/mcp?x=1&y=%2F&api_key=k", http.Header{})}},
		// Spec row 23.
		{clientCase{name: "query compares the decoded name with case", url: "/mcp?api%5Fkey=old&API_KEY=1",
			tokens: map[string]*TokenResponse{testResource: queryToken("k")}},
			[]sentRequest{sent("https://api.example/mcp?API_KEY=1&api_key=k", http.Header{})}},
		// Spec row 24.
		{clientCase{name: "cookie replaces that cookie", url: "/mcp",
			header: http.Header{"Cookie": {"a=1; X-API-KEY=old; b=2"}},
			tokens: map[string]*TokenResponse{testResource: apiKeyToken("k", `{"in":"cookie","name":"X-API-KEY"}`)}},
			[]sentRequest{sent("https://api.example/mcp", http.Header{"Cookie": {"a=1; b=2; X-API-KEY=k"}})}},
		// Spec row 25.
		{clientCase{name: "cookie compares the name with case", url: "/mcp",
			header: http.Header{"Cookie": {"x-api-key=1"}},
			tokens: map[string]*TokenResponse{testResource: apiKeyToken("k", `{"in":"cookie","name":"X-API-KEY"}`)}},
			[]sentRequest{sent("https://api.example/mcp", http.Header{"Cookie": {"x-api-key=1; X-API-KEY=k"}})}},
		// Spec row 26.
		{clientCase{name: "two Cookie headers end as one", url: "/mcp",
			header: http.Header{"Cookie": {"X-API-KEY=a; b=2", "X-API-KEY=c"}},
			tokens: map[string]*TokenResponse{testResource: apiKeyToken("k", `{"in":"cookie","name":"X-API-KEY"}`)}},
			[]sentRequest{sent("https://api.example/mcp", http.Header{"Cookie": {"b=2; X-API-KEY=k"}})}},
		// Spec row 29.
		{clientCase{name: "resources that do not match go out unchanged", url: "/x",
			tokens: map[string]*TokenResponse{"api.example": keyToken("k"), "urn:example:api": keyToken("k")}},
			[]sentRequest{sent("https://api.example/x", http.Header{})}},
		// Spec row 30.
		{clientCase{name: "http localhost resource", url: "http://localhost:8080/mcp",
			tokens: map[string]*TokenResponse{"http://localhost:8080": keyToken("k")}},
			[]sentRequest{sent("http://localhost:8080/mcp", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 30.
		{clientCase{name: "http IPv4 loopback resource", url: "http://127.0.0.1/mcp",
			tokens: map[string]*TokenResponse{"http://127.0.0.1": keyToken("k")}},
			[]sentRequest{sent("http://127.0.0.1/mcp", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 30.
		{clientCase{name: "http IPv6 loopback resource", url: "http://[::1]:3000/mcp",
			tokens: map[string]*TokenResponse{"http://[::1]:3000": keyToken("k")}},
			[]sentRequest{sent("http://[::1]:3000/mcp", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 31.
		{clientCase{name: "default port matches absent port", url: "/mcp",
			tokens: map[string]*TokenResponse{"https://api.example:443": keyToken("k")}},
			[]sentRequest{sent("https://api.example/mcp", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 32.
		{clientCase{name: "another origin goes out unchanged", url: "https://other.example/x",
			header: http.Header{"Authorization": {"Bearer app"}}},
			[]sentRequest{sent("https://other.example/x", http.Header{"Authorization": {"Bearer app"}})}},
		// Spec row 32. Hosts compare by ASCII case only, so apİ.example (U+0130)
		// is another origin.
		{clientCase{name: "non-ASCII look-alike host goes out unchanged", url: "https://ap\u0130.example/x"},
			[]sentRequest{sent("https://ap%C4%B0.example/x", http.Header{})}},
		// Spec row 33.
		{clientCase{name: "longest path /a/b", url: "/a/b/c",
			tokens: map[string]*TokenResponse{testResource + "/a": keyToken("ka"), testResource + "/a/b": keyToken("kab")}},
			[]sentRequest{sent("https://api.example/a/b/c", http.Header{"X-Api-Key": {"kab"}})}},
		// Spec row 33.
		{clientCase{name: "longest path /a", url: "/a/x",
			tokens: map[string]*TokenResponse{testResource + "/a": keyToken("ka"), testResource + "/a/b": keyToken("kab")}},
			[]sentRequest{sent("https://api.example/a/x", http.Header{"X-Api-Key": {"ka"}})}},
		// Spec row 33.
		{clientCase{name: "/ab is not under /a", url: "/ab",
			tokens: map[string]*TokenResponse{testResource + "/a": keyToken("ka"), testResource + "/a/b": keyToken("kab")}},
			[]sentRequest{sent("https://api.example/ab", http.Header{})}},
		// Spec row 33a.
		{clientCase{name: "trailing slash resource, /mcp", url: "/mcp",
			tokens: map[string]*TokenResponse{testResource + "/mcp/": keyToken("k")}},
			[]sentRequest{sent("https://api.example/mcp", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 33a.
		{clientCase{name: "trailing slash resource, /mcp/x", url: "/mcp/x",
			tokens: map[string]*TokenResponse{testResource + "/mcp/": keyToken("k")}},
			[]sentRequest{sent("https://api.example/mcp/x", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 33a.
		{clientCase{name: "trailing slash resource, /mcpx", url: "/mcpx",
			tokens: map[string]*TokenResponse{testResource + "/mcp/": keyToken("k")}},
			[]sentRequest{sent("https://api.example/mcpx", http.Header{})}},
		// Spec row 33b.
		{clientCase{name: "resource without a path", url: "/x",
			tokens: map[string]*TokenResponse{"https://api.example": keyToken("k")}},
			[]sentRequest{sent("https://api.example/x", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 33b.
		{clientCase{name: "resource with path /", url: "/x",
			tokens: map[string]*TokenResponse{"https://api.example/": keyToken("k")}},
			[]sentRequest{sent("https://api.example/x", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 36.
		{clientCase{name: "token set after the client is created", url: "/x",
			setup: func(ac *AccessContext) { ac.SetToken(testResource, keyToken("new")) }},
			[]sentRequest{sent("https://api.example/x", http.Header{"X-Api-Key": {"new"}})}},
		// Spec row 40.
		{clientCase{name: "same-origin redirect with explicit default port", url: "/old",
			redirects: map[string]string{"https://api.example/old": "https://api.example:443/mcp"}},
			[]sentRequest{
				sent("https://api.example/old", http.Header{"X-Api-Key": {"k"}}),
				sent("https://api.example:443/mcp", http.Header{"X-Api-Key": {"k"}, "Referer": {"https://api.example/old"}}),
			}},
		// Spec row 41.
		{clientCase{name: "query placed on a same-origin redirect", url: "/old",
			tokens:    map[string]*TokenResponse{testResource: queryToken("k")},
			redirects: map[string]string{"https://api.example/old": "/mcp"}},
			[]sentRequest{
				sent("https://api.example/old?api_key=k", http.Header{}),
				sent("https://api.example/mcp?api_key=k", http.Header{"Referer": {"https://api.example/old"}}),
			}},
		// Spec row 44.
		{clientCase{name: "allowed hop to another origin drops placed names", url: "/mcp",
			header:        http.Header{"X-User": {"caller-value"}},
			allowRedirect: allowAllRedirects,
			tokens: map[string]*TokenResponse{testResource: passwordToken("the-user", "the-password",
				`{"username":{"in":"header","name":"X-User"},"password":{"in":"query","name":"pw"}}`)},
			redirects: map[string]string{"https://api.example/mcp": "https://other.example/mcp?pw=x"}},
			[]sentRequest{
				sent("https://api.example/mcp?pw=the-password", http.Header{"X-User": {"the-user"}}),
				sent("https://other.example/mcp", http.Header{"Referer": {"https://api.example/mcp"}}),
			}},
		// Spec row 45.
		{clientCase{name: "hop under another resource", url: "/a/1",
			tokens:    map[string]*TokenResponse{testResource + "/a": keyToken("ka"), testResource + "/b": keyToken("kb")},
			redirects: map[string]string{"https://api.example/a/1": "/b/2"}},
			[]sentRequest{
				sent("https://api.example/a/1", http.Header{"X-Api-Key": {"ka"}}),
				sent("https://api.example/b/2", http.Header{"Referer": {"https://api.example/a/1"}}),
			}},
		// Spec row 46.
		{clientCase{name: "request without a credential does not gain one", url: "https://other.example/x",
			redirects: map[string]string{"https://other.example/x": "https://api.example/x"}},
			[]sentRequest{
				sent("https://other.example/x", http.Header{}),
				sent("https://api.example/x", http.Header{"Referer": {"https://other.example/x"}}),
			}},
		// Spec row 46a.
		{clientCase{name: "hop back under the resource after leaving it", url: "/a/1",
			tokens: map[string]*TokenResponse{testResource + "/a": keyToken("k")},
			redirects: map[string]string{
				"https://api.example/a/1":    "/public",
				"https://api.example/public": "/a/admin",
			}},
			[]sentRequest{
				sent("https://api.example/a/1", http.Header{"X-Api-Key": {"k"}}),
				sent("https://api.example/public", http.Header{"Referer": {"https://api.example/a/1"}}),
				sent("https://api.example/a/admin", http.Header{"Referer": {"https://api.example/public"}}),
			}},
		// Spec row 46b.
		{clientCase{name: "hop back to the origin after leaving it", url: "/a/1",
			allowRedirect: allowAllRedirects,
			tokens:        map[string]*TokenResponse{testResource + "/a": keyToken("k")},
			redirects: map[string]string{
				"https://api.example/a/1": "https://other.example/x",
				"https://other.example/x": "https://api.example/a/2",
			}},
			[]sentRequest{
				sent("https://api.example/a/1", http.Header{"X-Api-Key": {"k"}}),
				sent("https://other.example/x", http.Header{"Referer": {"https://api.example/a/1"}}),
				sent("https://api.example/a/2", http.Header{"Referer": {"https://other.example/x"}}),
			}},
		// Spec row 46c.
		{clientCase{name: "hop without the credential drops caller Authorization", url: "/a/1",
			header:    http.Header{"Authorization": {"Bearer app"}, "authorization": {"Bearer mixed-case"}},
			tokens:    map[string]*TokenResponse{testResource + "/a": keyToken("k")},
			redirects: map[string]string{testResource + "/a/1": "/public", testResource + "/public": "/a/admin"}},
			[]sentRequest{
				sent(testResource+"/a/1", http.Header{"X-Api-Key": {"k"}}),
				sent(testResource+"/public", http.Header{"Referer": {testResource + "/a/1"}}),
				sent(testResource+"/a/admin", http.Header{"Referer": {testResource + "/public"}}),
			}},
		{clientCase{name: "same-origin hop from an unmatched request drops Authorization", url: "/public",
			header:    http.Header{"Authorization": {"Bearer app"}},
			tokens:    map[string]*TokenResponse{testResource + "/a": keyToken("k")},
			redirects: map[string]string{testResource + "/public": "/a/1"}},
			[]sentRequest{
				sent(testResource+"/public", http.Header{"Authorization": {"Bearer app"}}),
				sent(testResource+"/a/1", http.Header{"Referer": {testResource + "/public"}}),
			}},
		// Spec row 47.
		{clientCase{name: "allowed hop drops the placed query parameter from Location", url: "/mcp",
			allowRedirect: allowAllRedirects,
			tokens:        map[string]*TokenResponse{testResource: queryToken("k")},
			redirects:     map[string]string{"https://api.example/mcp": "https://other.example/mcp?api_key=k&x=1"}},
			[]sentRequest{
				sent("https://api.example/mcp?api_key=k", http.Header{}),
				sent("https://other.example/mcp?x=1", http.Header{"Referer": {"https://api.example/mcp"}}),
			}},
		// Spec row 49.
		{clientCase{name: "..b is not a dot segment", url: "/a/..b/x",
			tokens: map[string]*TokenResponse{testResource + "/a": keyToken("k")}},
			[]sentRequest{sent("https://api.example/a/..b/x", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 49a.
		{clientCase{name: "%2F stays encoded", url: "/api/v4/projects/group%2Fproject",
			tokens: map[string]*TokenResponse{testResource + "/api/v4": keyToken("k")}},
			[]sentRequest{sent("https://api.example/api/v4/projects/group%2Fproject", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 49b.
		{clientCase{name: "escape hex digits compare without case", url: "/api/v4/projects/team%2fapp/issues",
			tokens: map[string]*TokenResponse{testResource + "/api/v4/projects/team%2Fapp": keyToken("k")}},
			[]sentRequest{sent("https://api.example/api/v4/projects/team%2fapp/issues", http.Header{"X-Api-Key": {"k"}})}},
		// Spec row 49b.
		{clientCase{name: "%2F is not a segment boundary", url: "/api/v4/projects/team%2Fapp%2Fsub/issues",
			tokens: map[string]*TokenResponse{testResource + "/api/v4/projects/team%2Fapp": keyToken("k")}},
			[]sentRequest{sent("https://api.example/api/v4/projects/team%2Fapp%2Fsub/issues", http.Header{})}},
		// Spec row 49c.
		{clientCase{name: "%2F after the resource path", url: "/api/v4/groups/team%2Fsub/projects",
			tokens: map[string]*TokenResponse{testResource + "/api/v4/groups/team": keyToken("k")}},
			[]sentRequest{sent("https://api.example/api/v4/groups/team%2Fsub/projects", http.Header{})}},
		// Spec row 49d.
		{clientCase{name: "escaped unreserved character", url: "/~user/x",
			tokens: map[string]*TokenResponse{testResource + "/%7Euser": keyToken("k")}},
			[]sentRequest{sent("https://api.example/~user/x", http.Header{"X-Api-Key": {"k"}})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.send(t)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("sent:\n got %v\nwant %v", got, tc.want)
			}
		})
	}
}

// Each case checks the error, every URL the resource receives, and that the
// error does not include the key.
func TestAccessContextHTTPClient_Errors(t *testing.T) {
	const key = "the-api-key"
	refuseAll := func(_, _ *url.URL) bool { return false }
	globalError := func(ac *AccessContext) { ac.SetError(ErrorDetail{Message: "global failure"}) }
	twoResources := map[string]*TokenResponse{testResource + "/a": keyToken(key), testResource + "/b": keyToken(key)}
	loop := map[string]string{"https://api.example/a": "/a"}
	var loopSent []string
	for i := 0; i <= maxRedirects; i++ {
		loopSent = append(loopSent, "https://api.example/a")
	}
	for _, tc := range []struct {
		clientCase
		wantSent []string
		// wantReason is the reason of a *CredentialPlacementError.
		wantReason    CredentialPlacementReason
		wantTokenType string
		// wantAccess is the message of a *ResourceAccessError.
		wantAccess string
		// wantHop is the hop a redirect_refused message names.
		wantHop string
	}{
		// Spec row 27.
		{clientCase: clientCase{name: "Keycard-API-Key without method", url: "/x",
			tokens: map[string]*TokenResponse{testResource: {AccessToken: key, TokenType: TokenTypeKeycardAPIKey}}},
			wantReason: PlacementInvalidMethod, wantTokenType: TokenTypeKeycardAPIKey},
		// Spec row 28.
		{clientCase: clientCase{name: "http resource not loopback", url: "http://api.example/x",
			tokens: map[string]*TokenResponse{"http://api.example": keyToken(key)}},
			wantReason: PlacementInvalidOrigin, wantTokenType: TokenTypeKeycardAPIKey},
		// SetToken accepts a nil token. A request for it gets an error, not a
		// panic.
		{clientCase: clientCase{name: "nil token for an http resource not loopback", url: "http://api.example/x",
			tokens: map[string]*TokenResponse{"http://api.example": nil}},
			wantReason: PlacementInvalidOrigin},
		{clientCase: clientCase{name: "nil token", url: "/x",
			tokens: map[string]*TokenResponse{testResource: nil}},
			wantReason: PlacementInvalidCredential},
		// The spec's loopback hosts are localhost, 127.0.0.0/8 and ::1. An
		// IPv4-mapped IPv6 address is not one of them.
		{clientCase: clientCase{name: "IPv4-mapped loopback is not loopback", url: "http://[::ffff:127.0.0.1]/x",
			tokens: map[string]*TokenResponse{"http://[::ffff:127.0.0.1]": keyToken(key)}},
			wantReason: PlacementInvalidOrigin, wantTokenType: TokenTypeKeycardAPIKey},
		// Spec row 33c.
		{clientCase: clientCase{name: "two resources tie", url: "/mcp/x",
			tokens: map[string]*TokenResponse{testResource + "/mcp": keyToken(key), testResource + "/mcp/": keyToken(key)}},
			wantReason: PlacementAmbiguousResource},
		// Spec row 34.
		{clientCase: clientCase{name: "resource error", url: "/x",
			setup: func(ac *AccessContext) { ac.SetResourceError(testResource, ErrorDetail{Message: "exchange failed"}) }},
			wantAccess: "exchange failed"},
		// Spec row 34a.
		{clientCase: clientCase{name: "resource error before origin validation", url: "http://api.example/x",
			setup: func(ac *AccessContext) {
				ac.SetResourceError("http://api.example", ErrorDetail{Message: "exchange failed"})
			}},
			wantAccess: "exchange failed"},
		// Spec row 35.
		{clientCase: clientCase{name: "global error, request on the origin", url: "/x",
			tokens: map[string]*TokenResponse{}, setup: globalError},
			wantAccess: "global failure"},
		// Spec row 35.
		{clientCase: clientCase{name: "global error, request to another origin", url: "https://other.example/x",
			tokens: map[string]*TokenResponse{}, setup: globalError},
			wantAccess: "global failure"},
		// Spec row 37.
		{clientCase: clientCase{name: "connect failure", url: "/mcp", fail: true,
			tokens: map[string]*TokenResponse{testResource: queryToken(key)}},
			wantSent: []string{"https://api.example/mcp?api_key=" + key}},
		// Spec row 38.
		{clientCase: clientCase{name: "redirect to another host", url: "/mcp",
			redirects: map[string]string{"https://api.example/mcp": "https://other.example/mcp"}},
			wantSent: []string{"https://api.example/mcp"}, wantReason: PlacementRedirectRefused, wantHop: "https://other.example"},
		// Spec row 38.
		{clientCase: clientCase{name: "redirect to http", url: "/mcp",
			redirects: map[string]string{"https://api.example/mcp": "http://api.example/mcp"}},
			wantSent: []string{"https://api.example/mcp"}, wantReason: PlacementRedirectRefused, wantHop: "http://api.example"},
		// Spec row 38.
		{clientCase: clientCase{name: "redirect to another port", url: "/mcp",
			redirects: map[string]string{"https://api.example/mcp": "https://api.example:8443/mcp"}},
			wantSent: []string{"https://api.example/mcp"}, wantReason: PlacementRedirectRefused, wantHop: "https://api.example:8443"},
		// Spec row 38.
		{clientCase: clientCase{name: "redirect to a non-ASCII look-alike host", url: "/mcp",
			redirects: map[string]string{"https://api.example/mcp": "https://ap\u0130.example/mcp"}},
			wantSent: []string{"https://api.example/mcp"}, wantReason: PlacementRedirectRefused, wantHop: "https://ap\u0130.example"},
		// Spec row 39.
		{clientCase: clientCase{name: "refused redirect Location holds the key", url: "/mcp",
			tokens:    map[string]*TokenResponse{testResource: queryToken(key)},
			redirects: map[string]string{"https://api.example/mcp": "https://other.example/mcp?api_key=" + key}},
			wantSent: []string{"https://api.example/mcp?api_key=" + key}, wantReason: PlacementRedirectRefused, wantHop: "https://other.example"},
		// Spec row 42.
		{clientCase: clientCase{name: "second hop refused", url: "/a",
			redirects: map[string]string{
				"https://api.example/a": "/b",
				"https://api.example/b": "https://other.example/c",
			}},
			wantSent: []string{"https://api.example/a", "https://api.example/b"}, wantReason: PlacementRedirectRefused, wantHop: "https://other.example"},
		// Spec row 43.
		{clientCase: clientCase{name: "allowRedirect refuses a same-origin hop", url: "/mcp", allowRedirect: refuseAll,
			redirects: map[string]string{"https://api.example/mcp": "/other"}},
			wantSent: []string{"https://api.example/mcp"}, wantReason: PlacementRedirectRefused, wantHop: "https://api.example"},
		// Spec row 47.
		{clientCase: clientCase{name: "default allowRedirect", url: "/mcp",
			tokens:    map[string]*TokenResponse{testResource: queryToken(key)},
			redirects: map[string]string{"https://api.example/mcp": "https://other.example/mcp?api_key=" + key + "&x=1"}},
			wantSent: []string{"https://api.example/mcp?api_key=" + key}, wantReason: PlacementRedirectRefused, wantHop: "https://other.example"},
		// Spec row 48.
		{clientCase: clientCase{name: "encoded dot-dot segment", url: "/a/%2e%2e/b/x", tokens: twoResources},
			wantReason: PlacementInvalidPath},
		// Spec row 48.
		{clientCase: clientCase{name: "dot-dot segment", url: "/a/../b/x", tokens: twoResources},
			wantReason: PlacementInvalidPath},
		// Spec row 48.
		{clientCase: clientCase{name: "encoded dot segment", url: "/a/%2E/x", tokens: twoResources},
			wantReason: PlacementInvalidPath},
		// Spec row 48.
		{clientCase: clientCase{name: "dot segment", url: "/a/./x", tokens: twoResources},
			wantReason: PlacementInvalidPath},
		// Spec row 48a.
		{clientCase: clientCase{name: "encoded dot-dot and slash", url: "/a/%2e%2e%2fb/x", tokens: twoResources},
			wantReason: PlacementInvalidPath},
		// Spec row 48a.
		{clientCase: clientCase{name: "upper-case encoded dot-dot and slash", url: "/a/%2E%2E%2Fb/x", tokens: twoResources},
			wantReason: PlacementInvalidPath},
		// Spec row 50.
		{clientCase: clientCase{name: "redirect hop with a dot-dot segment", url: "/a",
			redirects: map[string]string{"https://api.example/a": "/a/%2e%2e/b"}},
			wantSent: []string{"https://api.example/a"}, wantReason: PlacementInvalidPath},
		// Spec row 51.
		{clientCase: clientCase{name: "too many redirects", url: "/a", redirects: loop},
			wantSent: loopSent, wantReason: PlacementTooManyRedirects, wantTokenType: TokenTypeKeycardAPIKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent, err := tc.send(t)
			if err == nil {
				t.Fatal("Do: got nil error")
			}
			var got []string
			for _, r := range sent {
				got = append(got, r.URL)
			}
			if !reflect.DeepEqual(got, tc.wantSent) {
				t.Errorf("sent: got %q, want %q", got, tc.wantSent)
			}
			if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "api_key") {
				t.Errorf("error includes the key or the placed parameter: %v", err)
			}
			var ue *url.Error
			for e := err; errors.As(e, &ue); e = ue.Err {
				if strings.Contains(ue.URL, key) || strings.Contains(ue.URL, "api_key") {
					t.Errorf("*url.Error URL includes the key or the placed parameter: %s", ue.URL)
				}
			}

			var pe *CredentialPlacementError
			var ae *ResourceAccessError
			switch {
			case tc.wantReason != "":
				if !errors.As(err, &pe) || pe.Reason != tc.wantReason {
					t.Fatalf("Do: got %v, want a %s *CredentialPlacementError", err, tc.wantReason)
				}
				wantTokenType := tc.wantTokenType
				if tc.wantReason == PlacementRedirectRefused {
					wantTokenType = TokenTypeKeycardAPIKey
				}
				if pe.TokenType != wantTokenType {
					t.Errorf("token type: got %q, want %q", pe.TokenType, wantTokenType)
				}
			case tc.wantAccess != "":
				if !errors.As(err, &ae) || ae.Message != tc.wantAccess {
					t.Fatalf("Do: got %v, want a *ResourceAccessError %q", err, tc.wantAccess)
				}
			default:
				if errors.As(err, &pe) || errors.As(err, &ae) {
					t.Fatalf("Do: got %v, want a network error", err)
				}
				if !errors.As(err, &ue) || ue.Err == nil || !strings.Contains(err.Error(), "connection refused") {
					t.Errorf("Do: got %v, want the connection error", err)
				}
			}
			for i, r := range sent {
				want := sentRequest{URL: r.URL, Header: http.Header{}}
				if !strings.Contains(r.URL, "?api_key=") {
					want.Header.Set("X-API-Key", "k")
				}
				if i > 0 {
					want.Header.Set("Referer", sent[i-1].URL)
				}
				if !reflect.DeepEqual(r.Header, want.Header) {
					t.Errorf("hop %d headers: got %v, want %v", i, r.Header, want.Header)
				}
			}
			if tc.wantHop != "" {
				if want := "redirect to " + tc.wantHop + " is not allowed"; pe.Message != want {
					t.Errorf("message: got %q, want %q", pe.Message, want)
				}
			}
		})
	}
}

// Spec row 42. The test also checks the arguments of each allowRedirect call.
func TestAccessContextHTTPClient_AllowRedirectArguments(t *testing.T) {
	var calls [][2]string
	record := func(from, to *url.URL) bool {
		calls = append(calls, [2]string{from.String(), to.String()})
		return DefaultAllowRedirect(from, to)
	}
	got, err := clientCase{
		url:           "/a",
		tokens:        map[string]*TokenResponse{testResource: queryToken("k")},
		allowRedirect: record,
		redirects: map[string]string{
			"https://api.example/a": "/b",
			"https://api.example/b": "https://other.example/c",
		},
	}.send(t)
	var pe *CredentialPlacementError
	if !errors.As(err, &pe) || pe.Reason != PlacementRedirectRefused || pe.TokenType != TokenTypeKeycardAPIKey {
		t.Fatalf("Do: got %v, want redirect_refused for %s", err, TokenTypeKeycardAPIKey)
	}
	wantSent := []sentRequest{
		{URL: testResource + "/a?api_key=k", Header: http.Header{}},
		{URL: testResource + "/b?api_key=k", Header: http.Header{"Referer": {testResource + "/a"}}},
	}
	if !reflect.DeepEqual(got, wantSent) {
		t.Errorf("sent: got %v, want %v", got, wantSent)
	}
	want := [][2]string{
		{"https://api.example/a", "https://api.example/b"},
		{"https://api.example/b", "https://other.example/c"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Errorf("allowRedirect calls: got %q, want %q", calls, want)
	}
}

// Spec row 52. The client's Do works as a function value passed to code that does
// not have the AccessContext.
func TestAccessContextHTTPClient_UsedAlone(t *testing.T) {
	resource := &fakeResource{}
	ac := NewAccessContextWithTokens(map[string]*TokenResponse{testResource: keyToken("k")})
	client := ac.HTTPClient(WithBaseTransport(resource))

	get := func(do func(*http.Request) (*http.Response, error)) {
		req, _ := http.NewRequest(http.MethodGet, testResource+"/x", nil)
		resp, err := do(req)
		if err != nil {
			t.Fatalf("do: %v", err)
		}
		resp.Body.Close()
	}
	get(client.Do)

	want := []sentRequest{{URL: "https://api.example/x", Header: http.Header{"X-Api-Key": {"k"}}}}
	if !reflect.DeepEqual(resource.sent, want) {
		t.Errorf("sent: got %v, want %v", resource.sent, want)
	}
}

// The response's Request is the caller's request. It does not have the placed
// query parameter.
func TestAccessContextHTTPClient_DotSegments(t *testing.T) {
	for _, tc := range []struct {
		target   string
		direct   string // empty means invalid_path
		redirect string // empty means invalid_path
	}{
		{"/a/./x", "", "/a/x"},
		{"/a/../b/x", "", "/b/x"},
		{"/a/%2e/x", "", ""},
		{"/a/.%2E/x", "", ""},
		{"/a/%2e%2E%2fb/x", "", ""},
		{"/a/%2F..%2Fx", "", ""},
		{"/a/%ff/%2e/x", "", ""},
		{"/a/%ff/x", "/a/%ff/x", "/a/%ff/x"},
		{"/a/%252e%252e/x", "/a/%252e%252e/x", "/a/%252e%252e/x"},
		{"/a/%252f../x", "/a/%252f../x", "/a/%252f../x"},
		{"/a/..b/x", "/a/..b/x", "/a/..b/x"},
		{"/a/.;x", "/a/.;x", "/a/.;x"},
		{"/a/x?ignored=%2e%2e%2f", "/a/x?ignored=%2e%2e%2f", "/a/x?ignored=%2e%2e%2f"},
	} {
		for _, redirect := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/redirect=%t", tc.target, redirect), func(t *testing.T) {
				received := make(chan string, maxRedirects+1)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					received <- r.RequestURI
					if r.Header.Get("X-API-Key") != "k" {
						t.Error("sent request did not carry the credential")
					}
					switch r.URL.Path {
					case "/start":
						w.Header().Set("Location", "/middle")
						w.WriteHeader(http.StatusFound)
					case "/middle":
						w.Header().Set("Location", tc.target)
						w.WriteHeader(http.StatusFound)
					}
				}))
				defer server.Close()
				client := NewAccessContextWithTokens(map[string]*TokenResponse{server.URL: keyToken("k")}).HTTPClient()
				target, wantPath := tc.target, tc.direct
				var want []string
				if redirect {
					target, wantPath = "/start", tc.redirect
					want = append(want, "/start", "/middle")
				}
				resp, err := client.Get(server.URL + target)
				if resp != nil {
					resp.Body.Close()
				}
				if wantPath == "" {
					var pe *CredentialPlacementError
					if !errors.As(err, &pe) || pe.Reason != PlacementInvalidPath || pe.TokenType != "" {
						t.Errorf("got %v, want invalid_path without a token type", err)
					}
				} else {
					if err != nil {
						t.Errorf("Get: %v", err)
					}
					want = append(want, wantPath)
				}
				var got []string
				for len(received) > 0 {
					got = append(got, <-received)
				}
				if !slices.Equal(got, want) {
					t.Errorf("request targets: got %q, want %q", got, want)
				}
			})
		}
	}
}

func TestAccessContextTransport_ResponseRequest(t *testing.T) {
	resource := &fakeResource{redirects: map[string]string{"https://api.example/old": "/mcp"}}
	ac := NewAccessContextWithTokens(map[string]*TokenResponse{testResource: queryToken("the-api-key")})
	client := ac.HTTPClient(WithBaseTransport(resource))

	resp, err := client.Get(testResource + "/old")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	resp.Body.Close()
	if got, want := resp.Request.URL.String(), "https://api.example/mcp"; got != want {
		t.Errorf("resp.Request.URL: got %s, want %s", got, want)
	}
	if got, want := resource.sent[len(resource.sent)-1].URL, "https://api.example/mcp?api_key=the-api-key"; got != want {
		t.Errorf("sent URL: got %s, want %s", got, want)
	}
}

func TestAccessContextHTTPClient_QueryCredentialNotInResponseHistory(t *testing.T) {
	const credential = "placed-secret"
	base := &fakeResource{redirects: map[string]string{
		testResource + "/start":  "/middle?api_key=" + credential + "#fragment",
		testResource + "/middle": "/end?keep=1&api_key=" + credential,
	}}
	client := NewAccessContextWithTokens(map[string]*TokenResponse{testResource: queryToken(credential)}).HTTPClient(
		WithBaseTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp, err := base.RoundTrip(r)
			if resp != nil && r.URL.Path == "/end" {
				resp.Header["Location"] = []string{"/safe?keep=2", "/fallback?api_key=" + credential}
				resp.Header["location"] = []string{"/alternate?api_key=" + credential}
			}
			return resp, err
		})),
	)
	resp, err := client.Get(testResource + "/start")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	wantURLs := []string{testResource + "/end?keep=1", testResource + "/middle#fragment", testResource + "/start"}
	wantLocations := [][]string{{"/safe?keep=2", "/fallback"}, {"/end?keep=1"}, {"/middle#fragment"}}
	for i, wantURL := range wantURLs {
		if resp == nil || resp.Request == nil {
			t.Fatalf("history stopped at response %d", i)
		}
		if got := resp.Request.URL.String(); got != wantURL {
			t.Errorf("response %d request URL: got %q, want %q", i, got, wantURL)
		}
		if got := resp.Header.Values("Location"); !slices.Equal(got, wantLocations[i]) {
			t.Errorf("response %d Location: got %q, want %q", i, got, wantLocations[i])
		}
		if strings.Contains(fmt.Sprint(resp.Header, resp.Request.Header), credential) {
			t.Errorf("response %d or its request header contains the placed credential", i)
		}
		resp = resp.Request.Response
	}
	if resp != nil {
		t.Error("unexpected extra redirect history")
	}
	var sent []string
	for _, req := range base.sent {
		sent = append(sent, req.URL)
		if strings.Contains(req.Header.Get("Referer"), credential) {
			t.Error("placed credential sent in Referer")
		}
	}
	if want := []string{
		testResource + "/start?api_key=" + credential,
		testResource + "/middle?api_key=" + credential + "#fragment",
		testResource + "/end?keep=1&api_key=" + credential,
	}; !slices.Equal(sent, want) {
		t.Errorf("sent URLs: got %q, want %q", sent, want)
	}
}

type trackedRequestBody struct {
	io.Reader
	closed bool
}

func (b *trackedRequestBody) Close() error {
	b.closed = true
	return nil
}

func TestAccessContextTransport_ClosesBodyOnRefusal(t *testing.T) {
	body := &trackedRequestBody{Reader: strings.NewReader("payload")}
	req, err := http.NewRequest(http.MethodPost, testResource+"/a/../b", body)
	if err != nil {
		t.Fatal(err)
	}
	base := &fakeResource{}
	_, err = NewAccessContext().Transport(base).RoundTrip(req)
	var pe *CredentialPlacementError
	if !errors.As(err, &pe) || pe.Reason != PlacementInvalidPath || !body.closed || len(base.sent) != 0 {
		t.Errorf("got %v, closed=%t, sent=%d; want invalid_path, closed body and no request", err, body.closed, len(base.sent))
	}
}

func TestAccessContextHTTPClient_AmbiguousRedirect(t *testing.T) {
	base := &fakeResource{redirects: map[string]string{testResource + "/start": "/target"}}
	client := NewAccessContextWithTokens(map[string]*TokenResponse{
		testResource: keyToken("root"), testResource + "/target": keyToken("one"), testResource + "/target/": keyToken("two"),
	}).HTTPClient(WithBaseTransport(base))
	_, err := client.Get(testResource + "/start")
	var pe *CredentialPlacementError
	if !errors.As(err, &pe) || pe.Reason != PlacementAmbiguousResource {
		t.Fatalf("Get: got %v, want ambiguous_resource", err)
	}
	if len(base.sent) != 1 || base.sent[0].Header.Get("X-API-Key") != "root" {
		t.Errorf("sent %v, want only the first request with its credential", base.sent)
	}
}

func TestAccessContextHTTPClient_CookieRedirect(t *testing.T) {
	for _, tc := range []struct{ cookie, want string }{
		{"; session=caller; other=kept", "other=kept"},
		{"session=caller", ""},
	} {
		t.Run(tc.cookie, func(t *testing.T) {
			base := &fakeResource{redirects: map[string]string{
				testResource + "/a/1": "/public",
			}}
			client := NewAccessContextWithTokens(map[string]*TokenResponse{
				testResource + "/a": apiKeyToken("placed", `{"in":"cookie","name":"session"}`),
			}).HTTPClient(WithBaseTransport(base))
			req, err := http.NewRequest(http.MethodGet, testResource+"/a/1", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Cookie", tc.cookie)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if len(base.sent) != 2 || !strings.HasSuffix(base.sent[0].Header.Get("Cookie"), "session=placed") ||
				base.sent[1].Header.Get("Cookie") != tc.want {
				t.Errorf("sent %v, want placed cookie on first request and %q on the hop", base.sent, tc.want)
			}
		})
	}
}

// roundTripFunc is an http.RoundTripper made from a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// The resource gets an error after the first request and before its refused
// redirect. The client returns the resource error, not redirect_refused.
func TestAccessContextHTTPClient_ResourceErrorBeforeRedirect(t *testing.T) {
	ac := NewAccessContextWithTokens(map[string]*TokenResponse{testResource: keyToken("k")})
	client := ac.HTTPClient(WithBaseTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		ac.SetResourceError(testResource, ErrorDetail{Message: "token revoked"})
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {"https://other.example/x"}},
			Body:       http.NoBody,
			Request:    req,
		}, nil
	})))

	_, err := client.Get(testResource + "/x")
	var ae *ResourceAccessError
	if !errors.As(err, &ae) || ae.Message != "token revoked" {
		t.Fatalf("Get: got %v, want *ResourceAccessError %q", err, "token revoked")
	}
}

// Requests through one client run while another goroutine changes the
// AccessContext. The race detector fails this test if AccessContext does not
// lock its fields. Each request gets 200 or the resource error that the other
// goroutine sets.
func TestAccessContextHTTPClient_ConcurrentChanges(t *testing.T) {
	ac := NewAccessContextWithTokens(map[string]*TokenResponse{testResource: keyToken("k")})
	client := ac.HTTPClient(WithBaseTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: req}, nil
	})))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			other := NewAccessContextWithTokens(map[string]*TokenResponse{testResource + "/" + strconv.Itoa(i%4): keyToken("k")})
			ac.Merge(other)
			other.Merge(ac)
			ac.SetResourceError(testResource, ErrorDetail{Message: "exchange failed"})
			ac.SetToken(testResource, keyToken("k"))
			_ = ac.String()
		}
	}()
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				resp, err := client.Get(testResource + "/x")
				if err != nil {
					var ae *ResourceAccessError
					if !errors.As(err, &ae) || ae.Message != "exchange failed" {
						t.Errorf("Get: got %v, want nil or *ResourceAccessError %q", err, "exchange failed")
					}
					continue
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("status: got %d, want 200", resp.StatusCode)
				}
			}
		}()
	}
	wg.Wait()
}

// normalizePath applies the percent-encoding normalizations of RFC 3986
// section 6.2.2: upper-case hex digits (6.2.2.1) and decode unreserved
// characters (6.2.2.2). It does not touch any other part of the path.
func TestNormalizePath(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
	}{
		{"empty", "", ""},
		{"no escapes", "/mcp/tools", "/mcp/tools"},
		{"root", "/", "/"},
		// RFC 3986 section 6.2.2.1: "%3a" and "%3A" are equivalent.
		{"lower-case hex digits", "/a%3ab", "/a%3Ab"},
		{"mixed-case hex digits", "/%aF", "/%AF"},
		// RFC 3986 section 2.3: "%7E" and "~" are equivalent.
		{"tilde", "/%7Euser", "/~user"},
		{"tilde, lower-case hex", "/%7euser", "/~user"},
		{"unreserved letters and digits", "/%41%7A%30%39", "/Az09"},
		{"unreserved marks", "/%2D%2E%5F%7E", "/-._~"},
		// RFC 3986 section 6.2.2, the example path after case and
		// percent-encoding normalization.
		{"RFC 3986 6.2.2 example", "/b/%63/%7bfoo%7d", "/b/c/%7Bfoo%7D"},
		// RFC 3986 section 2.2: an escaped reserved character is not the
		// same as the character itself.
		{"escaped slash stays encoded", "/group%2fproject", "/group%2Fproject"},
		{"escaped question mark stays encoded", "/a%3Fb", "/a%3Fb"},
		{"escaped percent stays encoded", "/100%25", "/100%25"},
		{"escaped space stays encoded", "/a%20b", "/a%20b"},
		{"UTF-8 escapes stay encoded", "/caf%c3%a9", "/caf%C3%A9"},
		{"escape at end of path", "/a%41", "/aA"},
		{"escape at start of path", "%41/a", "A/a"},
		// url.Parse rejects these, so they do not reach normalizePath from
		// a URL. normalizePath leaves them unchanged.
		{"truncated escape", "/a%4", "/a%4"},
		{"lone percent at end", "/a%", "/a%"},
		{"non-hex escape", "/a%zzb", "/a%zzb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizePath(tc.in); got != tc.want {
				t.Errorf("normalizePath(%q): got %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Every escaped octet decodes when it is in the unreserved set of RFC 3986
// section 2.3, and otherwise stays encoded with upper-case hex digits.
func TestNormalizePath_EveryOctet(t *testing.T) {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
	for c := 0; c < 256; c++ {
		in := fmt.Sprintf("%%%02x", c)
		want := fmt.Sprintf("%%%02X", c)
		if strings.IndexByte(unreserved, byte(c)) >= 0 {
			want = string(rune(c))
		}
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%q): got %q, want %q", in, got, want)
		}
	}
}

// A hop that leaves the resource goes out without the credential. The
// Location of its response still loses the placed query parameter, because a
// server can echo the key there. The client stops at that response so the test
// can read its Location.
func TestAccessContextTransport_LocationScrubbedAfterCredentialDropped(t *testing.T) {
	resource := &fakeResource{redirects: map[string]string{
		"https://api.example/a/1":    "/public",
		"https://api.example/public": "/next?api_key=k&x=1",
	}}
	ac := NewAccessContextWithTokens(map[string]*TokenResponse{testResource + "/a": queryToken("k")})
	client := &http.Client{
		Transport: ac.Transport(resource),
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) == 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	resp, err := client.Get(testResource + "/a/1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	resp.Body.Close()
	if got, want := resp.Header.Get("Location"), "/next?x=1"; got != want {
		t.Errorf("Location: got %q, want %q", got, want)
	}
	var sent []string
	for _, s := range resource.sent {
		sent = append(sent, s.URL)
	}
	if want := []string{"https://api.example/a/1?api_key=k", "https://api.example/public"}; !reflect.DeepEqual(sent, want) {
		t.Errorf("sent: got %q, want %q", sent, want)
	}
}

// A PlacementOption sets the header rule for HTTPClient and for Transport. The
// rule refuses the request before it is sent, so HTTPClient's default
// transport does not reach the network.
func TestAccessContext_AllowHeaderOption(t *testing.T) {
	refuseAll := WithPlacementAllowHeader(func(string) bool { return false })
	for _, tc := range []struct {
		name   string
		client func(ac *AccessContext, resource *fakeResource) *http.Client
	}{
		{"HTTPClient", func(ac *AccessContext, resource *fakeResource) *http.Client {
			return ac.HTTPClient(WithBaseTransport(resource), refuseAll)
		}},
		{"Transport", func(ac *AccessContext, resource *fakeResource) *http.Client {
			return &http.Client{Transport: ac.Transport(resource, refuseAll)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac := NewAccessContextWithTokens(map[string]*TokenResponse{testResource: keyToken("k")})
			resource := &fakeResource{}
			_, err := tc.client(ac, resource).Get(testResource + "/x")
			var pe *CredentialPlacementError
			if !errors.As(err, &pe) || pe.Reason != PlacementInvalidMethod {
				t.Fatalf("Get: got %v, want a %s refusal", err, PlacementInvalidMethod)
			}
			if len(resource.sent) != 0 {
				t.Errorf("sent: got %v, want none", resource.sent)
			}
		})
	}
}

// HTTPClient sends through the base WithBaseTransport sets, with the
// credential placed. A nil base, or no option, sends through
// http.DefaultTransport, which the test points at its server.
func TestWithBaseTransport(t *testing.T) {
	var atServer http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atServer = r.Header.Clone()
	}))
	defer srv.Close()
	defaultTransport := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	defer func() { http.DefaultTransport = defaultTransport }()

	for _, tc := range []struct {
		name     string
		opts     func(fake *fakeResource) []HTTPClientOption
		wantFake bool
	}{
		{"fake base", func(fake *fakeResource) []HTTPClientOption { return []HTTPClientOption{WithBaseTransport(fake)} }, true},
		{"nil base", func(*fakeResource) []HTTPClientOption { return []HTTPClientOption{WithBaseTransport(nil)} }, false},
		{"no option", func(*fakeResource) []HTTPClientOption { return nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			atServer = nil
			fake := &fakeResource{}
			ac := NewAccessContextWithTokens(map[string]*TokenResponse{srv.URL: keyToken("k")})
			resp, err := ac.HTTPClient(tc.opts(fake)...).Get(srv.URL + "/x")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			resp.Body.Close()

			if len(fake.sent) > 1 {
				t.Fatalf("fake base got %d requests, want at most 1", len(fake.sent))
			}
			var atFake http.Header
			if len(fake.sent) == 1 {
				atFake = fake.sent[0].Header
			}
			at, other := atServer, atFake
			if tc.wantFake {
				at, other = atFake, atServer
			}
			if at == nil || at.Get("X-Api-Key") != "k" {
				t.Errorf("expected base got headers %v, want X-Api-Key k", at)
			}
			if other != nil {
				t.Errorf("other base got headers %v, want no request", other)
			}
		})
	}
}
