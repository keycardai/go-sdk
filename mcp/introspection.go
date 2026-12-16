package mcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/keycardai/go-sdk/internal/urlpolicy"
	"github.com/keycardai/go-sdk/oauth"
)

// WithIntrospect enables an uncached token introspection check after local
// verification and before required scope checks. The default is false.
func WithIntrospect(enabled bool) BearerAuthOption {
	return func(cfg *bearerAuthConfig) { cfg.introspect = enabled }
}

// WithIntrospectionCredential supplies the credential of the Application that
// owns the protected resource. A zone-keyed credential uses verified issuer URLs
// as keys. A credential without zone keys requires exactly one trusted issuer.
func WithIntrospectionCredential(credential oauth.ApplicationCredential) BearerAuthOption {
	return func(cfg *bearerAuthConfig) { cfg.credential = credential }
}

// WithIntrospectionHTTPClient sets the HTTP client for introspection and its
// discovery requests. Both requests stop at redirects.
func WithIntrospectionHTTPClient(client *http.Client) BearerAuthOption {
	return func(cfg *bearerAuthConfig) { cfg.introspectHTTP = client }
}

// WithIntrospectionRequestTimeout sets the timeout for shared discovery and
// for an introspection request whose context has no deadline. The default is
// 10 seconds.
func WithIntrospectionRequestTimeout(timeout time.Duration) BearerAuthOption {
	return func(cfg *bearerAuthConfig) { cfg.introspectTime = timeout }
}

type bearerIntrospection struct {
	credential oauth.ApplicationCredential
	issuers    map[string]*oauth.IntrospectionMetadataResolver
	zones      map[string]struct{}
	options    []oauth.IntrospectionOption
	logged     sync.Map
}

func (cfg bearerAuthConfig) newIntrospection(trustedIssuers []string) (*bearerIntrospection, error) {
	if !cfg.introspect {
		return nil, nil
	}
	cred := cfg.credential
	if _, ok := cred.(oauth.ClientAuthenticator); !ok || nilPointer(cred) {
		return nil, configurationError("introspection requires a credential with client authentication")
	}
	if web, ok := cred.(*oauth.WebIdentityCredential); ok && web.ClientID() == "" {
		return nil, configurationError("introspection requires a web identity credential with a client id")
	}
	in := &bearerIntrospection{
		credential: cred,
		issuers:    make(map[string]*oauth.IntrospectionMetadataResolver, len(trustedIssuers)),
		zones:      make(map[string]struct{}),
	}
	for _, issuer := range trustedIssuers {
		if !validIntrospectionIssuer(issuer) {
			return nil, configurationError("introspection requires each trusted issuer to use HTTPS or HTTP on a loopback host, without user info, a query, or a fragment")
		}
		in.issuers[issuer] = nil
	}
	if keyed, ok := cred.(oauth.MultiZoneCredential); ok {
		for _, zone := range keyed.Zones() {
			if !validIntrospectionIssuer(zone) {
				return nil, configurationError("introspection requires each credential zone key to use HTTPS or HTTP on a loopback host, without user info, a query, or a fragment")
			}
			in.zones[zone] = struct{}{}
		}
	}
	if len(in.zones) == 0 {
		if len(in.issuers) != 1 {
			return nil, configurationError("introspection requires a zone-keyed credential unless exactly one issuer is trusted")
		}
		if secret, ok := cred.(*oauth.ClientSecretCredential); ok {
			auth := secret.Auth("")
			if auth == nil || auth.ClientID == "" || auth.ClientSecret == "" {
				return nil, configurationError("introspection requires a client id and client secret")
			}
		}
	}
	client := cfg.introspectHTTP
	if client == nil {
		client = http.DefaultClient
	}
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	in.options = append(in.options, oauth.WithIntrospectionHTTPClient(&noRedirect))
	if cfg.introspectTime > 0 {
		in.options = append(in.options, oauth.WithIntrospectionRequestTimeout(cfg.introspectTime))
	}
	if len(in.issuers) == 0 {
		for zone := range in.zones {
			in.issuers[zone] = nil
		}
	}
	for issuer := range in.issuers {
		in.issuers[issuer] = oauth.NewIntrospectionMetadataResolver(issuer, &noRedirect, cfg.introspectTime)
	}
	return in, nil
}

func validIntrospectionIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && urlpolicy.Valid(u) && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && !strings.Contains(issuer, "#")
}

func nilPointer(v any) bool {
	value := reflect.ValueOf(v)
	return value.Kind() == reflect.Pointer && value.IsNil()
}

func (in *bearerIntrospection) check(ctx context.Context, issuer, token string) (bool, error) {
	resolver, trusted := in.issuers[issuer]
	if !trusted {
		return false, configurationError("introspection requires a verified trusted issuer")
	}
	if _, configured := in.zones[issuer]; len(in.zones) != 0 && !configured {
		return false, configurationError(fmt.Sprintf("no introspection credential for zone %q", issuer))
	}
	md, err := resolver.Metadata(ctx)
	if err != nil {
		return false, err
	}
	result, err := oauth.IntrospectToken(ctx, issuer, oauth.IntrospectTokenRequest{
		Token: token, Credential: in.credential,
	}, append([]oauth.IntrospectionOption{oauth.WithIntrospectionMetadata(md)}, in.options...)...)
	if err != nil {
		return false, err
	}
	return result.Active, nil
}

func (in *bearerIntrospection) logFailure(issuer, token string, err error) {
	if _, trusted := in.issuers[issuer]; !trusted {
		issuer = ""
	}
	cause := introspectionFailureClass(err)
	key := struct{ issuer, cause string }{issuer, cause}
	if _, logged := in.logged.LoadOrStore(key, struct{}{}); logged {
		return
	}
	var configErr *oauth.ConfigurationError
	var networkErr *oauth.NetworkError
	var description string
	switch {
	case errors.As(err, &configErr):
		description = configErr.Message
	case errors.As(err, &networkErr):
		description = networkErr.Message
	}
	if token != "" {
		description = strings.ReplaceAll(description, token, "[redacted]")
	}
	slog.Warn("keycard: token introspection failed", "issuer", issuer, "cause", cause, "description", description)
}

func introspectionFailureClass(err error) string {
	var oauthErr *oauth.OAuthError
	var httpErr *oauth.HTTPError
	var networkErr *oauth.NetworkError
	var configErr *oauth.ConfigurationError
	var metadataErr *oauth.InvalidMetadataError
	var issuerErr *oauth.IssuerMismatchError
	switch {
	case errors.As(err, &oauthErr):
		cause := "OAuth error"
		switch oauthErr.ErrorCode {
		case "invalid_client", "invalid_request", "invalid_response", "server_error", "temporarily_unavailable":
			cause = "OAuth " + oauthErr.ErrorCode
		}
		if status := oauthErr.Status; status >= 100 && status <= 599 {
			return fmt.Sprintf("%s (HTTP %d)", cause, status)
		}
		return cause
	case errors.As(err, &httpErr):
		if status := httpErr.Status; status >= 100 && status <= 599 {
			return fmt.Sprintf("HTTP %d", status)
		}
		return "HTTP error"
	case errors.Is(err, context.DeadlineExceeded):
		return "request deadline exceeded"
	case errors.Is(err, context.Canceled):
		return "request canceled"
	case errors.As(err, &networkErr):
		return "network error"
	case errors.As(err, &configErr):
		return "configuration error"
	case errors.As(err, &metadataErr):
		return "invalid authorization server metadata"
	case errors.As(err, &issuerErr):
		return "authorization server issuer mismatch"
	default:
		return "other error"
	}
}
