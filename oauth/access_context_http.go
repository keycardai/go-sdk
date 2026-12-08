package oauth

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// maxRedirects is how many redirects HTTPClient follows for one request.
const maxRedirects = 10

// HTTPClient returns a client that sends each granted token to the resource it
// was granted for. Its Transport is the one Transport returns; see Transport
// for how it picks and places the token. To send through another base
// RoundTripper, pass WithBaseTransport.
//
// The client follows up to 10 redirects, and returns a *CredentialPlacementError
// with reason too_many_redirects on the 11th. Before it follows a redirect from
// a request that has the credential, it calls the allow-redirect function
// (default DefaultAllowRedirect). If that returns false, the client returns a
// *CredentialPlacementError with reason redirect_refused, and does not send the
// hop. The error names the hop's scheme, host and port, and not its path or
// query.
//
// The client removes the caller's Authorization header from every redirect
// hop that does not carry a Keycard credential, including when the original
// request is to an origin with no resource.
//
// To stop at the first redirect, set CheckRedirect to return
// http.ErrUseLastResponse. Transport still removes placed query parameters
// from the Location header.
func (ac *AccessContext) HTTPClient(opts ...HTTPClientOption) *http.Client {
	cfg := newHTTPClientConfig(opts)
	t := ac.newTransport(cfg.base, cfg.presentation)
	return &http.Client{
		Transport: t,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return t.checkRedirect(cfg.allowRedirect, req, via)
		},
	}
}

// Transport returns an http.RoundTripper that sends each granted token to the
// resource it was granted for, through base. A nil base means
// http.DefaultTransport.
//
// For each request, Transport finds the resource the URL falls under. The
// resource must be an http or https URL with the request's scheme, host and
// port. A port equal to the scheme's default matches an absent port. The
// request path must equal the resource path, or start with it followed by "/".
// One trailing "/" is dropped from the resource path first, and both paths are
// compared after percent-encoding normalization (RFC 3986 section 6.2.2). Of
// the resources with a token or a recorded error, the one with the longest
// path wins. A request that is not under any resource goes out unchanged.
//
// For a request under a resource, Transport calls Access when it sends, so it
// uses a token set after Transport was created. It places the token with
// NewTokenPresentation and sets the fields on a copy of the request:
//
//   - It first removes every Authorization header.
//   - A header replaces every header of that name, ignoring case.
//   - A query parameter replaces every parameter with that form-decoded name
//     and goes at the end.
//   - A cookie replaces every cookie of that name and goes at the end of one
//     Cookie header.
//
// Transport does not send the request, and returns:
//
//   - the *ResourceAccessError of a global error, for every request;
//   - a *CredentialPlacementError with reason invalid_path for a path with a
//     "." or ".." segment after decoding %2E and %2F once;
//   - a *CredentialPlacementError with reason ambiguous_resource when two
//     resources tie for the longest path;
//   - the *ResourceAccessError from Access for the resource;
//   - a *CredentialPlacementError with reason invalid_origin for an http
//     resource whose host is not loopback;
//   - the *CredentialPlacementError from NewTokenPresentation.
//
// A redirect hop gets the credential only when it falls under the same
// resource as the first request, and every earlier hop had the credential.
// On a redirect hop without the credential, Transport removes Authorization
// and every header, query parameter and cookie with the name of a placed field.
// It removes placed query parameters from the Location header of every response in a redirect chain
// that starts under a resource, whether or not that hop had the credential,
// and from the URL of a *url.Error the base returns. The returned
// response's Request is the request Transport was given, without the
// credential.
//
// Transport does not call the allow-redirect function or limit redirects.
// HTTPClient's CheckRedirect does that.
func (ac *AccessContext) Transport(base http.RoundTripper, opts ...PresentationOption) http.RoundTripper {
	return ac.newTransport(base, newPresentationConfig(opts))
}

func (ac *AccessContext) newTransport(base http.RoundTripper, cfg presentationConfig) *accessTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &accessTransport{ac: ac, cfg: cfg, base: base}
}

type accessTransport struct {
	ac   *AccessContext
	cfg  presentationConfig
	base http.RoundTripper
}

func (t *accessTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out, presentation, err := t.prepare(req)
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	resp, err := t.base.RoundTrip(out)
	if err != nil {
		return nil, presentation.scrub(err)
	}
	presentation.scrubLocation(resp.Header)
	resp.Request = req
	return resp, nil
}

// prepare returns the request to send for req and the presentation of its
// resource's token.
func (t *accessTransport) prepare(req *http.Request) (out *http.Request, p TokenPresentation, err error) {
	if err := t.ac.globalAccessError(); err != nil {
		return nil, p, err
	}
	if hasDotSegment(req.URL) {
		return nil, p, &CredentialPlacementError{Reason: PlacementInvalidPath, Message: `request path has a "." or ".." segment`}
	}
	resource, credentialed, err := t.route(requestChain(req))
	if err != nil {
		return nil, p, err
	}
	if resource == "" {
		if req.Response != nil {
			out = req.Clone(req.Context())
			takeHeader(out.Header, "Authorization")
			return out, p, nil
		}
		return req, p, nil
	}
	token, err := t.ac.Access(resource)
	if err != nil {
		return nil, p, err
	}
	if credentialed {
		if u, err := url.Parse(resource); err != nil || !validOrigin(u) {
			return nil, p, &CredentialPlacementError{
				Reason:    PlacementInvalidOrigin,
				TokenType: tokenTypeOf(token),
				Message:   "resource is an http URL whose host is not loopback",
			}
		}
	}
	p, err = presentToken(token, t.cfg)
	if err != nil {
		return nil, p, err
	}
	out = req.Clone(req.Context())
	if credentialed {
		p.apply(out)
	} else {
		takeHeader(out.Header, "Authorization")
		p.remove(out)
	}
	return out, p, nil
}

// checkRedirect is HTTPClient's CheckRedirect. allow is the allow-redirect
// function.
func (t *accessTransport) checkRedirect(allow func(from, to *url.URL) bool, req *http.Request, via []*http.Request) error {
	chain := make([]*url.URL, len(via))
	for i, r := range via {
		chain[i] = r.URL
	}
	resource, credentialed, err := t.route(chain)
	if len(via) > maxRedirects {
		var tokenType string
		if credentialed {
			token, _ := t.ac.Access(resource)
			tokenType = tokenTypeOf(token)
		}
		return &CredentialPlacementError{
			Reason: PlacementTooManyRedirects, TokenType: tokenType,
			Message: "stopped after " + strconv.Itoa(maxRedirects) + " redirects",
		}
	}
	if err != nil || !credentialed {
		return err
	}
	if allow(via[len(via)-1].URL, req.URL) {
		return nil
	}
	token, err := t.ac.Access(resource)
	if err != nil {
		return err
	}
	return &CredentialPlacementError{
		Reason:    PlacementRedirectRefused,
		TokenType: tokenTypeOf(token),
		Message:   "redirect to " + req.URL.Scheme + "://" + req.URL.Host + " is not allowed",
	}
}

// tokenTypeOf returns the token type an error names for token, or "" for a
// nil token.
func tokenTypeOf(token *TokenResponse) string {
	if token == nil {
		return ""
	}
	return tokenTypeName(token.TokenType)
}

// route returns the resource the first URL of chain falls under, or "" when
// it falls under none. credentialed is true when every URL in chain falls
// under that resource.
func (t *accessTransport) route(chain []*url.URL) (resource string, credentialed bool, err error) {
	resource, err = t.ac.resourceFor(chain[0])
	if err != nil || resource == "" {
		return "", false, err
	}
	for _, u := range chain[1:] {
		r, err := t.ac.resourceFor(u)
		if err != nil {
			return "", false, err
		}
		if r != resource {
			return resource, false, nil
		}
	}
	return resource, true, nil
}

// requestChain returns the URLs of the redirect chain that ends at req, in
// the order they were sent. net/http sets a hop's req.Response to the response
// that redirected to it.
func requestChain(req *http.Request) []*url.URL {
	urls := []*url.URL{req.URL}
	for r := req; r.Response != nil && r.Response.Request != nil; {
		r = r.Response.Request
		urls = append(urls, r.URL)
	}
	slices.Reverse(urls)
	return urls
}

// resourceFor returns the resource u falls under, or "" when it falls under
// none.
func (ac *AccessContext) resourceFor(u *url.URL) (string, error) {
	origin := originOf(u)
	path := normalizePath(u.EscapedPath())
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	best, bestLen, tied := "", -1, false
	consider := func(resource string) {
		r, err := url.Parse(resource)
		if err != nil || (r.Scheme != "http" && r.Scheme != "https") || r.Host == "" || originOf(r) != origin {
			return
		}
		prefix := strings.TrimSuffix(normalizePath(r.EscapedPath()), "/")
		if path != prefix && !strings.HasPrefix(path, prefix+"/") {
			return
		}
		switch {
		case len(prefix) > bestLen:
			best, bestLen, tied = resource, len(prefix), false
		case len(prefix) == bestLen && resource != best:
			tied = true
		}
	}
	for resource := range ac.tokens {
		consider(resource)
	}
	for resource := range ac.resourceErrors {
		consider(resource)
	}
	if tied {
		return "", &CredentialPlacementError{
			Reason:  PlacementAmbiguousResource,
			Message: "more than one resource has the longest path match for the request",
		}
	}
	return best, nil
}

// normalizePath upper-cases the hex digits of each percent-escape in p, and
// decodes escapes of unreserved characters (RFC 3986 sections 6.2.2.1 and
// 6.2.2.2). Other escapes, such as %2F, stay encoded.
func normalizePath(p string) string {
	if !strings.Contains(p, "%") {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '%' && i+2 < len(p) {
			if c, err := strconv.ParseUint(p[i+1:i+3], 16, 8); err == nil {
				if isUnreserved(byte(c)) {
					b.WriteByte(byte(c))
				} else {
					b.WriteByte('%')
					b.WriteString(strings.ToUpper(p[i+1 : i+3]))
				}
				i += 2
				continue
			}
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

var dotSegmentEscapes = strings.NewReplacer("%2E", ".", "%2e", ".", "%2F", "/", "%2f", "/")

// hasDotSegment reports whether u's escaped path has a "." or ".." segment
// after decoding %2E and %2F once. Servers handle dot segments in different
// ways, so the transport cannot tell which resource such a request goes to.
func hasDotSegment(u *url.URL) bool {
	for seg := range strings.SplitSeq(dotSegmentEscapes.Replace(u.EscapedPath()), "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}
