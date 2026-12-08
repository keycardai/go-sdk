package oauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/keycardai/go-sdk/internal/ascii"
	"github.com/keycardai/go-sdk/internal/printed"
)

// The token types NewTokenPresentation accepts. It compares token_type without
// regard to case (RFC 6749 section 5.1).
const (
	TokenTypeBearer          = "Bearer"
	TokenTypeBasic           = "Basic"
	TokenTypeKeycardAPIKey   = "Keycard-API-Key"
	TokenTypeKeycardPassword = "Keycard-Password"
)

// TokenPresentation says where a token's credential goes on a request to the
// resource. Each map is name to value, is never nil, and may be empty.
//
// Headers keys are in canonical form (net/textproto). A method with in
// "scheme" becomes the Authorization header. Query and Cookies keys keep the
// case the token response gave.
//
// The values are secrets. String, GoString, and LogValue show the names in
// each map and leave out the values.
type TokenPresentation struct {
	Headers map[string]string
	Query   map[string]string
	Cookies map[string]string
}

func (p TokenPresentation) printed() printed.Struct {
	return printed.Struct{Type: "oauth.TokenPresentation", Fields: []printed.Field{
		{Name: "Headers", Key: "headers", Value: printed.Keys(p.Headers)},
		{Name: "Query", Key: "query", Value: printed.Keys(p.Query)},
		{Name: "Cookies", Key: "cookies", Value: printed.Keys(p.Cookies)},
	}}
}

// String implements [fmt.Stringer].
func (p TokenPresentation) String() string { return p.printed().String() }

// GoString implements [fmt.GoStringer].
func (p TokenPresentation) GoString() string { return p.printed().GoString() }

// LogValue implements [slog.LogValuer].
func (p TokenPresentation) LogValue() slog.Value { return p.printed().LogValue() }

// CredentialPlacementReason says which rule refused a credential.
type CredentialPlacementReason string

// Reasons a CredentialPlacementError gives.
const (
	// PlacementUnsupportedTokenType: token_type is not Bearer, Basic,
	// Keycard-API-Key or Keycard-Password.
	PlacementUnsupportedTokenType CredentialPlacementReason = "unsupported_token_type"
	// PlacementInvalidMethod: method is missing or breaks a rule.
	PlacementInvalidMethod CredentialPlacementReason = "invalid_method"
	// PlacementInvalidCredential: a secret is missing or cannot be sent where
	// method puts it.
	PlacementInvalidCredential CredentialPlacementReason = "invalid_credential"
	// PlacementInvalidOrigin: the resource is an http URL whose host is not
	// loopback.
	PlacementInvalidOrigin CredentialPlacementReason = "invalid_origin"
	// PlacementInvalidPath: a request or redirect hop has a "." or ".." path
	// segment.
	PlacementInvalidPath CredentialPlacementReason = "invalid_path"
	// PlacementAmbiguousResource: two resources have the longest path match
	// for a request.
	PlacementAmbiguousResource CredentialPlacementReason = "ambiguous_resource"
	// PlacementTooManyRedirects: a request got an 11th redirect.
	PlacementTooManyRedirects CredentialPlacementReason = "too_many_redirects"
	// PlacementRedirectRefused: the allow-redirect function refused a redirect
	// from a request with the credential.
	PlacementRedirectRefused CredentialPlacementReason = "redirect_refused"
)

// CredentialPlacementError says why a credential is not placed or sent. The
// message names the token type, when there is one, and the rule that failed.
// It never includes a secret.
type CredentialPlacementError struct {
	Reason CredentialPlacementReason
	// TokenType is empty for a path or resource-matching error.
	TokenType string
	Message   string
}

func (e *CredentialPlacementError) Error() string {
	if e.TokenType == "" {
		return fmt.Sprintf("credential placement %s: %s", e.Reason, e.Message)
	}
	return fmt.Sprintf("credential placement %s for token_type %q: %s", e.Reason, e.TokenType, e.Message)
}

func (*CredentialPlacementError) keycardError() {}

// Retryable returns false. The same call fails the same way until the zone's
// configuration, the resource or the redirect changes.
func (*CredentialPlacementError) Retryable() bool { return false }

// PresentationOption configures how a credential is placed on a request. It
// applies to NewTokenPresentation and AccessContext.Transport.
type PresentationOption interface {
	applyPresentation(*presentationConfig)
}

// HTTPClientOption configures AccessContext.HTTPClient: how it places a
// credential, which redirects it follows, and the base RoundTripper it sends
// through.
type HTTPClientOption interface {
	applyHTTPClient(*httpClientConfig)
}

// PlacementOption is an option that is both a PresentationOption and an
// HTTPClientOption.
type PlacementOption interface {
	PresentationOption
	HTTPClientOption
}

type presentationConfig struct {
	allowHeader func(name string) bool
}

func newPresentationConfig(opts []PresentationOption) presentationConfig {
	cfg := presentationConfig{allowHeader: DefaultAllowHeader}
	for _, opt := range opts {
		opt.applyPresentation(&cfg)
	}
	return cfg
}

type httpClientConfig struct {
	presentation  presentationConfig
	allowRedirect func(from, to *url.URL) bool
	base          http.RoundTripper
}

func newHTTPClientConfig(opts []HTTPClientOption) httpClientConfig {
	cfg := httpClientConfig{
		presentation:  presentationConfig{allowHeader: DefaultAllowHeader},
		allowRedirect: DefaultAllowRedirect,
	}
	for _, opt := range opts {
		opt.applyHTTPClient(&cfg)
	}
	return cfg
}

type allowHeaderOption func(name string) bool

func (o allowHeaderOption) applyPresentation(cfg *presentationConfig) { cfg.allowHeader = o }
func (o allowHeaderOption) applyHTTPClient(cfg *httpClientConfig)     { cfg.presentation.allowHeader = o }

type allowRedirectOption func(from, to *url.URL) bool

func (o allowRedirectOption) applyHTTPClient(cfg *httpClientConfig) { cfg.allowRedirect = o }

type baseTransportOption struct{ base http.RoundTripper }

func (o baseTransportOption) applyHTTPClient(cfg *httpClientConfig) { cfg.base = o.base }

// WithPlacementAllowHeader sets the function that decides whether a method may
// put a value in the header name. It is called only for names that are RFC
// 9110 tokens. Any other name is refused whatever allow returns. Default:
// DefaultAllowHeader. Call DefaultAllowHeader from allow to refuse more names
// and still refuse the default ones.
func WithPlacementAllowHeader(allow func(name string) bool) PlacementOption {
	return allowHeaderOption(allow)
}

// WithPlacementAllowRedirect sets the function AccessContext.HTTPClient calls
// before it follows a redirect from a request with the credential. from is
// the URL that answered with the redirect, as the caller sent it, without the
// placed query parameters. to is the redirect hop. Default:
// DefaultAllowRedirect.
func WithPlacementAllowRedirect(allow func(from, to *url.URL) bool) HTTPClientOption {
	return allowRedirectOption(allow)
}

// WithBaseTransport sets the RoundTripper AccessContext.HTTPClient sends
// requests through after it places the credential. A nil base, the default,
// means http.DefaultTransport.
func WithBaseTransport(base http.RoundTripper) HTTPClientOption {
	return baseTransportOption{base}
}

// refusedHeaders are the header names, in lower case, DefaultAllowHeader
// refuses. These headers control the connection, message framing, content
// decoding, routing or a proxy. Cookie is refused because a header named
// Cookie would skip the cookie value checks, which run only for in "cookie".
var refusedHeaders = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"content-length":      true,
	"content-type":        true,
	"content-encoding":    true,
	"expect":              true,
	"host":                true,
	"forwarded":           true,
	"cookie":              true,
}

// DefaultAllowHeader returns false for Connection, Proxy-Connection,
// Keep-Alive, TE, Trailer, Transfer-Encoding, Upgrade, Proxy-Authenticate,
// Proxy-Authorization, Content-Length, Content-Type, Content-Encoding, Expect,
// Host, Forwarded and Cookie, and for any name that starts with X-Forwarded-
// or Sec-, ignoring case. It returns true for every other name, Authorization
// included.
func DefaultAllowHeader(name string) bool {
	lower := strings.ToLower(name)
	if refusedHeaders[lower] {
		return false
	}
	return !strings.HasPrefix(lower, "x-forwarded-") && !strings.HasPrefix(lower, "sec-")
}

// DefaultAllowRedirect reports whether from and to have the same scheme, host
// and port. A port equal to the scheme's default matches an absent port.
func DefaultAllowRedirect(from, to *url.URL) bool {
	return originOf(from) == originOf(to)
}

// NewTokenPresentation returns where token's credential goes on a request to
// the resource, per its token_type and method. It does not make a request. It
// returns a *CredentialPlacementError when it refuses the token.
//
//   - Bearer, or no token_type: Authorization: Bearer <access_token>.
//   - Basic: Authorization: Basic base64(<user_id>:<access_token>).
//   - Keycard-API-Key: one field, where method says.
//   - Keycard-Password: Username where method.username says, and AccessToken
//     where method.password says.
//
// AccessContext.HTTPClient sends granted tokens and checks redirects. If you
// send these fields yourself, check every redirect hop with
// DefaultAllowRedirect or a stricter function, and do not send the credential
// to a hop that fails.
func NewTokenPresentation(token *TokenResponse, opts ...PresentationOption) (TokenPresentation, error) {
	return presentToken(token, newPresentationConfig(opts))
}

func presentToken(token *TokenResponse, cfg presentationConfig) (TokenPresentation, error) {
	if token == nil {
		return TokenPresentation{}, &CredentialPlacementError{Reason: PlacementInvalidCredential, Message: "token response is nil"}
	}
	p := placer{token: token, cfg: cfg, tokenType: tokenTypeName(token.TokenType), out: TokenPresentation{
		Headers: map[string]string{},
		Query:   map[string]string{},
		Cookies: map[string]string{},
	}}
	var err error
	switch p.tokenType {
	case TokenTypeBearer:
		err = p.bearer()
	case TokenTypeBasic:
		err = p.basic()
	case TokenTypeKeycardAPIKey:
		err = p.apiKey()
	case TokenTypeKeycardPassword:
		err = p.password()
	default:
		err = p.refuse(PlacementUnsupportedTokenType, "token_type is not Bearer, Basic, Keycard-API-Key or Keycard-Password")
	}
	if err != nil {
		return TokenPresentation{}, err
	}
	return p.out, nil
}

// tokenTypeName returns the constant spelling of a known token type, Bearer
// for an empty one, and t itself otherwise.
func tokenTypeName(t string) string {
	if t == "" {
		return TokenTypeBearer
	}
	for _, known := range []string{TokenTypeBearer, TokenTypeBasic, TokenTypeKeycardAPIKey, TokenTypeKeycardPassword} {
		if ascii.EqualFold(t, known) {
			return known
		}
	}
	return t
}

// apply sets p on req by the rules in the AccessContext.Transport doc. Fields
// of one kind go in name order, so the URL and Cookie header are the same on
// every request.
func (p TokenPresentation) apply(req *http.Request) {
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	takeHeader(req.Header, "Authorization")
	for _, name := range printed.Keys(p.Headers) {
		takeHeader(req.Header, name)
		req.Header.Set(name, p.Headers[name])
	}
	for _, name := range printed.Keys(p.Query) {
		req.URL.RawQuery = appendQueryParam(dropQueryParam(req.URL.RawQuery, name), name, p.Query[name])
	}
	for _, name := range printed.Keys(p.Cookies) {
		setCookie(req.Header, name, p.Cookies[name])
	}
}

// remove deletes every header, query parameter and cookie of req with the
// name of a field in p.
func (p TokenPresentation) remove(req *http.Request) {
	for name := range p.Headers {
		takeHeader(req.Header, name)
	}
	for name := range p.Query {
		req.URL.RawQuery = dropQueryParam(req.URL.RawQuery, name)
	}
	for name := range p.Cookies {
		if cookies := dropCookie(takeHeader(req.Header, "Cookie"), name); len(cookies) > 0 {
			req.Header.Set("Cookie", strings.Join(cookies, "; "))
		}
	}
}

// scrubLocation removes the query parameters of p from the Location header in
// h. The rest of the Location keeps its bytes.
func (p TokenPresentation) scrubLocation(h http.Header) {
	if len(p.Query) == 0 {
		return
	}
	for name, locations := range h {
		if ascii.EqualFold(name, "Location") {
			for i, loc := range locations {
				locations[i] = p.cleanLocation(loc)
			}
		}
	}
}

func (p TokenPresentation) cleanLocation(loc string) string {
	rest, fragment, hasFragment := strings.Cut(loc, "#")
	base, query, hasQuery := strings.Cut(rest, "?")
	if !hasQuery {
		return loc
	}
	kept := query
	for name := range p.Query {
		kept = dropQueryParam(kept, name)
	}
	if kept == query {
		return loc
	}
	loc = base
	if kept != "" {
		loc += "?" + kept
	}
	if hasFragment {
		loc += "#" + fragment
	}
	return loc
}

// scrub removes the query parameters of p from the URL of every *url.Error
// in err.
func (p TokenPresentation) scrub(err error) error {
	if len(p.Query) == 0 {
		return err
	}
	for e := err; e != nil; {
		var ue *url.Error
		if !errors.As(e, &ue) {
			break
		}
		if u, perr := url.Parse(ue.URL); perr == nil {
			for name := range p.Query {
				u.RawQuery = dropQueryParam(u.RawQuery, name)
			}
			ue.URL = u.String()
		} else {
			ue.URL = ""
		}
		e = ue.Err
	}
	return err
}

// takeHeader removes every header whose name equals name, ignoring case, and
// returns their values in order.
func takeHeader(h http.Header, name string) []string {
	var values []string
	for key, v := range h {
		if ascii.EqualFold(key, name) {
			values = append(values, v...)
			delete(h, key)
		}
	}
	return values
}

// dropQueryParam removes every parameter of rawQuery whose form-decoded name
// is name. The other parameters keep their order and bytes.
func dropQueryParam(rawQuery, name string) string {
	if rawQuery == "" {
		return ""
	}
	var kept []string
	for _, param := range strings.Split(rawQuery, "&") {
		key, _, _ := strings.Cut(param, "=")
		if decoded, err := url.QueryUnescape(key); err == nil && decoded == name {
			continue
		}
		kept = append(kept, param)
	}
	return strings.Join(kept, "&")
}

// appendQueryParam adds name=value, form-encoded, at the end of rawQuery.
func appendQueryParam(rawQuery, name, value string) string {
	param := url.QueryEscape(name) + "=" + url.QueryEscape(value)
	if rawQuery == "" {
		return param
	}
	return rawQuery + "&" + param
}

// setCookie replaces the cookie name in h's Cookie headers with name=value at
// the end, and leaves one Cookie header. Cookie names are compared with case.
func setCookie(h http.Header, name, value string) {
	cookies := dropCookie(takeHeader(h, "Cookie"), name)
	h.Set("Cookie", strings.Join(append(cookies, name+"="+value), "; "))
}

// dropCookie splits Cookie header values into cookies and removes every
// cookie named name, compared with case.
func dropCookie(lines []string, name string) []string {
	var kept []string
	for _, line := range lines {
		for _, cookie := range strings.Split(line, ";") {
			cookie = strings.TrimSpace(cookie)
			if cookie == "" {
				continue
			}
			key, _, _ := strings.Cut(cookie, "=")
			if strings.TrimSpace(key) == name {
				continue
			}
			kept = append(kept, cookie)
		}
	}
	return kept
}

// placer checks one token response and builds its presentation.
type placer struct {
	token     *TokenResponse
	cfg       presentationConfig
	tokenType string
	out       TokenPresentation
}

// entry is one field of a method: where it goes and its name.
type entry struct {
	in   string
	name string
}

func (p *placer) refuse(reason CredentialPlacementReason, format string, args ...any) error {
	return &CredentialPlacementError{Reason: reason, TokenType: p.tokenType, Message: fmt.Sprintf(format, args...)}
}

// set puts value in the map for e.in. Callers turn a "scheme" entry into an
// Authorization header first.
func (p *placer) set(e entry, value string) {
	switch e.in {
	case "header":
		p.out.Headers[http.CanonicalHeaderKey(e.name)] = value
	case "query":
		p.out.Query[e.name] = value
	case "cookie":
		p.out.Cookies[e.name] = value
	}
}

func (p *placer) bearer() error {
	if err := p.headerValue("access_token", p.token.AccessToken); err != nil {
		return err
	}
	p.set(entry{"header", "Authorization"}, "Bearer "+p.token.AccessToken)
	return nil
}

func (p *placer) basic() error {
	if p.token.UserID == "" {
		return p.refuse(PlacementInvalidCredential, "user_id is missing")
	}
	if strings.Contains(p.token.UserID, ":") {
		return p.refuse(PlacementInvalidCredential, "user_id has a colon (RFC 7617 section 2)")
	}
	if p.token.AccessToken == "" {
		return p.refuse(PlacementInvalidCredential, "access_token is empty")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(p.token.UserID + ":" + p.token.AccessToken))
	p.set(entry{"header", "Authorization"}, "Basic "+encoded)
	return nil
}

func (p *placer) apiKey() error {
	members, err := p.object(p.token.Method, "method", "in", "name", "scheme_parameter")
	if err != nil {
		return err
	}
	e, err := p.inAndName(members, "method")
	if err != nil {
		return err
	}
	schemeParameter, hasSchemeParameter, err := p.optionalString(members, "method", "scheme_parameter")
	if err != nil {
		return err
	}
	if hasSchemeParameter && e.in != "scheme" {
		return p.refuse(PlacementInvalidMethod, "method.scheme_parameter is set and method.in is %q, not scheme", e.in)
	}

	key := p.token.AccessToken
	switch e.in {
	case "header":
		if err := p.headerName("method", e.name); err != nil {
			return err
		}
		if err := p.headerValue("access_token", key); err != nil {
			return err
		}
	case "query":
		if e.name == "" {
			return p.refuse(PlacementInvalidMethod, "method.name is empty")
		}
		if key == "" {
			return p.refuse(PlacementInvalidCredential, "access_token is empty")
		}
	case "cookie":
		if !isToken(e.name) {
			return p.refuse(PlacementInvalidMethod, "cookie name %q in method.name is not an RFC 9110 token", e.name)
		}
		if err := p.cookieValue("access_token", key); err != nil {
			return err
		}
	case "scheme":
		if !isToken(e.name) {
			return p.refuse(PlacementInvalidMethod, "scheme name %q in method.name is not an RFC 9110 token", e.name)
		}
		if hasSchemeParameter && !isToken(schemeParameter) {
			return p.refuse(PlacementInvalidMethod, "method.scheme_parameter %q is not an RFC 9110 token", schemeParameter)
		}
		if err := p.headerValue("access_token", key); err != nil {
			return err
		}
		value := e.name + " " + key
		if hasSchemeParameter {
			value = e.name + " " + schemeParameter + "=" + key
		}
		p.set(entry{"header", "Authorization"}, value)
		return nil
	default:
		return p.refuse(PlacementInvalidMethod, "method.in %q is not header, query, cookie or scheme", e.in)
	}
	p.set(e, key)
	return nil
}

func (p *placer) password() error {
	members, err := p.object(p.token.Method, "method", "username", "password")
	if err != nil {
		return err
	}
	_, hasUser := members["username"]
	_, hasPass := members["password"]
	if !hasUser || !hasPass {
		return p.refuse(PlacementInvalidMethod, "method does not have both username and password")
	}
	user, err := p.passwordEntry(members["username"], "method.username")
	if err != nil {
		return err
	}
	pass, err := p.passwordEntry(members["password"], "method.password")
	if err != nil {
		return err
	}
	if user.in == pass.in && ascii.EqualFold(user.name, pass.name) {
		return p.refuse(PlacementInvalidMethod, "method.username and method.password both name %s %q", user.in, user.name)
	}

	if p.token.Username == "" {
		return p.refuse(PlacementInvalidCredential, "username is missing")
	}
	if err := p.entryValue("username", user, p.token.Username); err != nil {
		return err
	}
	if err := p.entryValue("access_token", pass, p.token.AccessToken); err != nil {
		return err
	}
	p.set(user, p.token.Username)
	p.set(pass, p.token.AccessToken)
	return nil
}

// passwordEntry checks one entry of a Keycard-Password method.
func (p *placer) passwordEntry(raw json.RawMessage, path string) (entry, error) {
	members, err := p.object(raw, path, "in", "name")
	if err != nil {
		return entry{}, err
	}
	e, err := p.inAndName(members, path)
	if err != nil {
		return entry{}, err
	}
	switch e.in {
	case "header":
		if err := p.headerName(path, e.name); err != nil {
			return entry{}, err
		}
	case "query":
		if e.name == "" {
			return entry{}, p.refuse(PlacementInvalidMethod, "%s.name is empty", path)
		}
	default:
		return entry{}, p.refuse(PlacementInvalidMethod, "%s.in %q is not header or query", path, e.in)
	}
	return e, nil
}

func (p *placer) entryValue(secret string, e entry, value string) error {
	if value == "" {
		return p.refuse(PlacementInvalidCredential, "%s is empty", secret)
	}
	if e.in == "header" {
		return p.headerValue(secret, value)
	}
	return nil
}

// object decodes raw as a JSON object whose members are all in allowed.
func (p *placer) object(raw json.RawMessage, path string, allowed ...string) (map[string]json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, p.refuse(PlacementInvalidMethod, "%s is missing", path)
	}
	if !strings.HasPrefix(trimmed, "{") {
		return nil, p.refuse(PlacementInvalidMethod, "%s is not an object", path)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, p.refuse(PlacementInvalidMethod, "%s is not an object", path)
	}
	for key := range members {
		known := false
		for _, a := range allowed {
			if key == a {
				known = true
				break
			}
		}
		if !known {
			return nil, p.refuse(PlacementInvalidMethod, "%s has unknown member %q", path, key)
		}
	}
	return members, nil
}

func (p *placer) inAndName(members map[string]json.RawMessage, path string) (entry, error) {
	in, ok, err := p.optionalString(members, path, "in")
	if err != nil {
		return entry{}, err
	}
	if !ok {
		return entry{}, p.refuse(PlacementInvalidMethod, "%s has no in", path)
	}
	name, ok, err := p.optionalString(members, path, "name")
	if err != nil {
		return entry{}, err
	}
	if !ok {
		return entry{}, p.refuse(PlacementInvalidMethod, "%s has no name", path)
	}
	return entry{in: in, name: name}, nil
}

func (p *placer) optionalString(members map[string]json.RawMessage, path, key string) (string, bool, error) {
	raw, ok := members[key]
	if !ok {
		return "", false, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil || strings.TrimSpace(string(raw)) == "null" {
		return "", false, p.refuse(PlacementInvalidMethod, "%s.%s is not a string", path, key)
	}
	return s, true, nil
}

func (p *placer) headerName(path, name string) error {
	if !isToken(name) {
		return p.refuse(PlacementInvalidMethod, "header name %q in %s.name is not an RFC 9110 token", name, path)
	}
	if !p.cfg.allowHeader(name) {
		return p.refuse(PlacementInvalidMethod, "header name %q in %s.name is not allowed", name, path)
	}
	return nil
}

// headerValue refuses an empty value, a value with a character other than
// visible ASCII, space or horizontal tab, and a value that starts or ends with
// a space or tab. Receivers strip that whitespace (RFC 9110 section 5.5).
func (p *placer) headerValue(secret, value string) error {
	if value == "" {
		return p.refuse(PlacementInvalidCredential, "%s is empty", secret)
	}
	if strings.Trim(value, " \t") != value {
		return p.refuse(PlacementInvalidCredential, "%s starts or ends with a space or tab", secret)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c != '\t' && (c < 0x20 || c > 0x7e) {
			return p.refuse(PlacementInvalidCredential, "%s has a character that cannot go in a header", secret)
		}
	}
	return nil
}

// cookieValue refuses an empty value, or one with a character that is not a
// cookie-octet (RFC 6265 section 4.1.1).
func (p *placer) cookieValue(secret, value string) error {
	if value == "" {
		return p.refuse(PlacementInvalidCredential, "%s is empty", secret)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == ',' || c == ';' || c == '\\' {
			return p.refuse(PlacementInvalidCredential, "%s has a character that cannot go in a cookie", secret)
		}
	}
	return nil
}

// isToken reports whether s is an RFC 9110 token (section 5.6.2).
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}
