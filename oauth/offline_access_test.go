package oauth

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Spec row 36: authorize and authenticate send only listed scopes and preserve inherited scope.
func TestPKCEOfflineAccessAuthorize(t *testing.T) {
	for _, tc := range []struct {
		name, query  string
		scopes, want []string
	}{
		{name: "explicit", scopes: []string{"openid", "offline_access"}, want: []string{"openid offline_access"}},
		{name: "foreground", query: "?scope=openid%20offline_access", scopes: []string{"openid"}, want: []string{"openid"}},
		{name: "omitted"},
		{name: "inherited", query: "?scope=openid%20offline_access", want: []string{"openid offline_access"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newAuthServer()
			defer server.Close()
			server.authorizeQuery = tc.query
			direct, err := BuildAuthorizeURL(server.URL+"/authorize"+tc.query, AuthorizeURLParams{
				ClientID: "cid", RedirectURI: "http://127.0.0.1/callback", CodeChallenge: "challenge", Scopes: tc.scopes,
			})
			if err != nil {
				t.Fatal(err)
			}
			stopped := errors.New("browser stopped before callback")
			var browserURL string
			_, err = Authenticate(t.Context(), server.URL, AuthenticateRequest{
				ClientID: "cid", CallbackPort: EphemeralCallbackPort, Scopes: tc.scopes,
			}, WithAuthenticateHTTPClient(server.Client()), WithBrowserOpener(func(raw string) error {
				browserURL = raw
				return stopped
			}))
			if !errors.Is(err, stopped) {
				t.Fatalf("Authenticate: got %v, want browser error", err)
			}
			for _, raw := range []string{direct, browserURL} {
				u, err := url.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				if got := u.Query()["scope"]; !slices.Equal(got, tc.want) {
					t.Errorf("scope in %q: got %q, want %q", raw, got, tc.want)
				}
			}
		})
	}
}

// Spec row 36: the code exchange reports response scope independently of refresh-token presence.
func TestPKCEOfflineAccessGrant(t *testing.T) {
	for _, tc := range []struct {
		name, body, refreshToken string
		want                     []string
	}{
		{name: "scope without refresh token", body: `{"access_token":"at","scope":"openid offline_access"}`, want: []string{"openid", "offline_access"}},
		{name: "foreground scope with refresh token", body: `{"access_token":"at","scope":"openid","refresh_token":"rt"}`, refreshToken: "rt", want: []string{"openid"}},
		{name: "omitted scope with refresh token", body: `{"access_token":"at","refresh_token":"rt"}`, refreshToken: "rt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := newFakeZone(t)
			zone.script(tokenStep{status: 200, body: json.RawMessage(tc.body)})
			token := exchangeOfflineAccessCode(t, zone)
			if token.RefreshToken != tc.refreshToken || !slices.Equal(token.Scope, tc.want) || (tc.want == nil && token.Scope != nil) {
				t.Errorf("got refresh token %q and scope %#v, want %q and %#v", token.RefreshToken, token.Scope, tc.refreshToken, tc.want)
			}
		})
	}
}

// Spec row 37: refresh succeeds without filling an omitted scope from the request or original grant.
func TestPKCEOfflineAccessRefresh(t *testing.T) {
	for _, tc := range []struct {
		name, priorScope string
		scopes, want     []string
	}{
		{name: "offline only", priorScope: "openid", scopes: []string{"offline_access"}, want: []string{"offline_access"}},
		{name: "multiple scopes", priorScope: "offline_access", scopes: []string{"openid", "offline_access"}, want: []string{"openid offline_access"}},
		{name: "empty", priorScope: "offline_access", scopes: []string{}},
		{name: "omitted", priorScope: "offline_access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := newFakeZone(t)
			zone.script(
				tokenStep{status: 200, body: map[string]string{"access_token": "at", "refresh_token": "rt", "scope": tc.priorScope}},
				offlineRefreshResponse(),
			)
			grant := exchangeOfflineAccessCode(t, zone)
			if !slices.Equal(grant.Scope, strings.Fields(tc.priorScope)) {
				t.Fatalf("prior grant scope: got %q, want %q", grant.Scope, tc.priorScope)
			}
			assertOfflineRefresh(t, zone, grant.RefreshToken, tc.scopes, tc.want)
		})
	}
}

// Spec row 39: device authorization sends offline_access only when listed.
func TestDeviceOfflineAccessRequest(t *testing.T) {
	for _, tc := range []struct {
		name         string
		scopes, want []string
	}{
		{name: "explicit", scopes: []string{"openid", "offline_access"}, want: []string{"openid offline_access"}},
		{name: "foreground", scopes: []string{"openid"}, want: []string{"openid"}},
		{name: "empty", scopes: []string{}},
		{name: "omitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := newFakeZone(t)
			client, _, _ := newWaitClient(t, zone, 5, 600)
			if _, err := client.RequestDeviceAuthorization(t.Context(), DeviceAuthorizationRequest{Scopes: tc.scopes}); err != nil {
				t.Fatal(err)
			}
			calls := zone.deviceCalls()
			if len(calls) != 1 {
				t.Fatalf("device calls: got %d, want 1", len(calls))
			}
			if got := calls[0].form["scope"]; !slices.Equal(got, tc.want) {
				t.Errorf("scope: got %q, want %q", got, tc.want)
			}
		})
	}
}

// Spec row 40: successful device polling reports scope independently of refresh-token presence.
func TestDeviceOfflineAccessGrant(t *testing.T) {
	for _, tc := range []struct {
		name, scope, refreshToken string
	}{
		{name: "offline scope with a refresh token", scope: "openid offline_access", refreshToken: "rt"},
		{name: "foreground scope with a refresh token", scope: "openid", refreshToken: "rt"},
		{name: "offline scope without a refresh token", scope: "openid offline_access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := newFakeZone(t)
			body := map[string]string{"access_token": "at", "scope": tc.scope}
			if tc.refreshToken != "" {
				body["refresh_token"] = tc.refreshToken
			}
			zone.script(tokenStep{status: 200, body: body})
			client, _, auth := newWaitClient(t, zone, 5, 600)
			token, err := client.PollToken(t.Context(), auth)
			if err != nil {
				t.Fatal(err)
			}
			if token.RefreshToken != tc.refreshToken || !slices.Equal(token.Scope, strings.Fields(tc.scope)) {
				t.Errorf("got refresh token %q and scope %q, want %q and %q", token.RefreshToken, token.Scope, tc.refreshToken, tc.scope)
			}
		})
	}
}

// Spec row 41: refreshing a device grant with offline_access leaves omitted scope unset.
func TestDeviceOfflineAccessRefresh(t *testing.T) {
	zone := newFakeZone(t)
	zone.script(stepToken, offlineRefreshResponse())
	client, _, auth := newWaitClient(t, zone, 5, 600)
	grant, err := client.PollToken(t.Context(), auth)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(grant.Scope, []string{"openid"}) {
		t.Fatalf("prior grant scope: got %q, want openid", grant.Scope)
	}
	assertOfflineRefresh(t, zone, grant.RefreshToken, []string{"offline_access"}, []string{"offline_access"})
}

func exchangeOfflineAccessCode(t *testing.T, zone *fakeZone) *TokenResponse {
	t.Helper()
	token, err := ExchangeAuthorizationCode(t.Context(), zone.URL, AuthorizationCodeExchangeRequest{
		Code: "code", CodeVerifier: "verifier", RedirectURI: "http://127.0.0.1/callback", ClientID: "public-1",
	}, WithAuthCodeHTTPClient(zone.httpClient()))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func offlineRefreshResponse() tokenStep {
	return tokenStep{status: 200, body: map[string]string{"access_token": "renewed", "refresh_token": "rotated"}}
}

func assertOfflineRefresh(t *testing.T, zone *fakeZone, refreshToken string, scopes, want []string) {
	t.Helper()
	token, err := RefreshAuthorization(t.Context(), zone.URL, RefreshAuthorizationRequest{
		ClientID: "public-1", RefreshToken: refreshToken, Scopes: scopes,
	}, WithRefreshHTTPClient(zone.httpClient()))
	if err != nil {
		t.Fatal(err)
	}
	calls := zone.tokenCalls()
	if len(calls) != 2 {
		t.Fatalf("token requests: got %d, want 2", len(calls))
	}
	form := calls[1].form
	if form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != refreshToken || !slices.Equal(form["scope"], want) {
		t.Errorf("unexpected refresh form: %v", form)
	}
	if token.AccessToken != "renewed" || token.RefreshToken != "rotated" || token.Scope != nil {
		t.Errorf("got access token %q, refresh token %q, and scope %#v; want renewed, rotated, and nil", token.AccessToken, token.RefreshToken, token.Scope)
	}
}
