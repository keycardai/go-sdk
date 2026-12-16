// Package a2a implements Keycard's agent-to-agent (A2A) delegation contract: one
// agent service calling another on the user's behalf, carrying the user's identity
// through every hop.
//
// A delegated call is three steps. It discovers the target agent's card from
// <target>/.well-known/agent-card.json, performs an RFC 8693 token exchange (the
// inbound user token is the subject and the calling agent's own credential
// authenticates the exchange) to obtain a token scoped to the target, and invokes the
// target's A2A JSON-RPC endpoint with that token as the bearer credential. The user
// remains the subject at each hop; the authorization server records the calling agent
// in the token's act chain for audit.
//
// This package implements the delegation contract only. Hosting an agent inside a
// specific agent framework (its server, request-handler, and agent-card wiring) is
// framework-specific glue and out of scope.
package a2a

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/keycardai/go-sdk/internal/ascii"
	"github.com/keycardai/go-sdk/internal/printed"
	"github.com/keycardai/go-sdk/internal/urlpolicy"
	"github.com/keycardai/go-sdk/oauth"
)

const (
	defaultProtocolVersion = ProtocolVersion10
	defaultInvokeTimeout   = 30 * time.Second
	defaultJSONRPCPath     = "/a2a/jsonrpc"
	subjectTokenTypeAccess = "urn:ietf:params:oauth:token-type:access_token"
)

// DelegationClient delegates calls from one agent to another, carrying the user's
// identity through an RFC 8693 token exchange. Construct it once per calling agent.
//
// String, GoString, and LogValue show the token exchange client's issuer and
// client ID, never its secret.
type DelegationClient struct {
	exchange       *oauth.TokenExchangeClient
	discovery      *ServiceDiscovery
	httpClient     *http.Client
	wire           wireProtocol
	invokeTimeout  time.Duration
	peerLimit      int64
	trustedOrigins map[string]struct{}
}

func (c *DelegationClient) printed() printed.Struct {
	return printed.Struct{Type: "a2a.DelegationClient", Fields: []printed.Field{
		{Name: "Exchange", Key: "exchange", Value: c.exchange},
		{Name: "InvokeTimeout", Key: "invoke_timeout", Value: c.invokeTimeout},
	}}
}

// String implements [fmt.Stringer].
func (c *DelegationClient) String() string { return c.printed().String() }

// GoString implements [fmt.GoStringer].
func (c *DelegationClient) GoString() string { return c.printed().GoString() }

// LogValue implements [slog.LogValuer].
func (c *DelegationClient) LogValue() slog.Value {
	if c == nil {
		return slog.AnyValue(nil)
	}
	return c.printed().LogValue()
}

// DelegationOption configures a DelegationClient.
type DelegationOption func(*delegationConfig)

type delegationConfig struct {
	httpClient      *http.Client
	discovery       *ServiceDiscovery
	protocolVersion string
	invokeTimeout   time.Duration
	peerLimit       int64
	trustedOrigins  []string
}

// WithTrustedEndpointOrigins allows card endpoints on the listed HTTP or HTTPS
// origins in addition to the target's own origin. The default list is empty.
func WithTrustedEndpointOrigins(origins ...string) DelegationOption {
	trusted := append([]string(nil), origins...)
	return func(cfg *delegationConfig) { cfg.trustedOrigins = append(cfg.trustedOrigins, trusted...) }
}

// WithHTTPClient sets the HTTP client used for the token exchange and the agent
// invocation. Unless a ServiceDiscovery is supplied via WithServiceDiscovery, this
// client also governs agent-card discovery. The default client has a 30 second timeout.
func WithHTTPClient(c *http.Client) DelegationOption {
	return func(cfg *delegationConfig) { cfg.httpClient = c }
}

// WithMaxPeerResponseBytes configures the decoded limit for agent-card and invocation
// replies read by default HTTP clients. The limit defaults to 64 MiB and must be
// positive. It does not affect token exchange or caller-supplied HTTP clients. A
// ServiceDiscovery passed with WithServiceDiscovery keeps its own agent-card limit;
// set that limit with WithDiscoveryMaxPeerResponseBytes.
func WithMaxPeerResponseBytes(limit int64) DelegationOption {
	return func(cfg *delegationConfig) { cfg.peerLimit = limit }
}

// WithInvokeTimeout bounds the total time for a single Invoke call (discovery, token
// exchange, and invocation combined). It is enforced via the context, independent of any
// HTTP client timeout, so it still applies when a caller supplies an http.Client with no
// Timeout of its own. Defaults to 30 seconds; a value <= 0 disables it.
func WithInvokeTimeout(d time.Duration) DelegationOption {
	return func(cfg *delegationConfig) { cfg.invokeTimeout = d }
}

// WithServiceDiscovery supplies a shared ServiceDiscovery (for a shared agent-card
// cache). When unset, the client uses its own ServiceDiscovery with default settings.
func WithServiceDiscovery(d *ServiceDiscovery) DelegationOption {
	return func(cfg *delegationConfig) { cfg.discovery = d }
}

// WithProtocolVersion selects the A2A protocol generation the client speaks to the
// target: the JSON-RPC method name, the version header, and the message encoding move
// together, so the advertised version always matches the envelope. Defaults to
// ProtocolVersion10 (method SendMessage, header A2A-Version: 1.0, ROLE_USER roles and
// untagged text parts). ProtocolVersion03 speaks to agents still on the 0.3
// generation (method message/send, header x-a2a-protocol-version: 0.3, "user" roles
// and kind-tagged parts); the Message and Part types callers see are unchanged, the
// translation happens at the wire. NewDelegationClient returns a ConfigurationError
// for any other value.
func WithProtocolVersion(v string) DelegationOption {
	return func(cfg *delegationConfig) { cfg.protocolVersion = v }
}

// NewDelegationClient builds a delegation client for one calling agent. issuer is the
// Keycard zone authorization server where each token exchange is performed; clientID
// and clientSecret are the calling agent's own credential, used to authenticate the
// exchange and to identify the agent in the act chain. It returns a ConfigurationError
// if the issuer does not use HTTPS or HTTP on a loopback host, or if the
// client ID or client secret is empty.
func NewDelegationClient(issuer, clientID, clientSecret string, opts ...DelegationOption) (*DelegationClient, error) {
	if strings.TrimSpace(issuer) == "" {
		return nil, &ConfigurationError{Message: "issuer must not be empty"}
	}
	u, err := url.Parse(issuer)
	if err != nil || !urlpolicy.Valid(u) {
		return nil, &ConfigurationError{Message: "issuer " + urlpolicy.Requirement}
	}
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" {
		return nil, &ConfigurationError{Message: "client_id and client_secret must not be empty"}
	}

	cfg := delegationConfig{
		protocolVersion: defaultProtocolVersion,
		invokeTimeout:   defaultInvokeTimeout,
		peerLimit:       defaultPeerResponseBytes,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.peerLimit <= 0 {
		return nil, &ConfigurationError{Message: "peer response limit must be positive"}
	}
	trustedOrigins := make(map[string]struct{}, len(cfg.trustedOrigins))
	for _, raw := range cfg.trustedOrigins {
		origin, ok := endpointOrigin(raw, true)
		if !ok {
			return nil, &ConfigurationError{Message: "invalid trusted endpoint origin: expected a bare HTTP or HTTPS origin"}
		}
		trustedOrigins[origin] = struct{}{}
	}

	wire, ok := wireFor(cfg.protocolVersion)
	if !ok {
		return nil, &ConfigurationError{Message: fmt.Sprintf("unsupported A2A protocol version %q (supported: %s, %s)", cfg.protocolVersion, ProtocolVersion10, ProtocolVersion03)}
	}

	httpClient := cfg.httpClient
	peerLimit := int64(0)
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultInvokeTimeout}
		peerLimit = cfg.peerLimit
	}

	discovery := cfg.discovery
	if discovery == nil {
		dopts := []DiscoveryOption{WithDiscoveryMaxPeerResponseBytes(cfg.peerLimit)}
		if cfg.httpClient != nil {
			// A caller-supplied client governs discovery too (e.g. a shared proxy).
			dopts = append(dopts, WithDiscoveryHTTPClient(cfg.httpClient))
		}
		discovery = NewServiceDiscovery(dopts...)
	}

	exchange := oauth.NewTokenExchangeClient(issuer,
		oauth.WithClientCredentials(clientID, clientSecret),
		oauth.WithTokenExchangeHTTPClient(httpClient),
	)

	return &DelegationClient{
		exchange:       exchange,
		discovery:      discovery,
		httpClient:     httpClient,
		wire:           wire,
		invokeTimeout:  cfg.invokeTimeout,
		peerLimit:      peerLimit,
		trustedOrigins: trustedOrigins,
	}, nil
}

// Invoke delegates a call to the target agent on the user's behalf. It discovers the
// target's card, exchanges subjectToken (the inbound user token) for a token scoped to
// the target, and invokes the target's JSON-RPC endpoint with that token, sending msg.
// The token goes in Authorization: Bearer. The agent answers with a message or a task;
// see Result.
//
// A discovery, exchange, or invocation failure is returned as a *DiscoveryError, an
// OAuth error from the exchange (wrapped), or an *InvocationError respectively. On an
// exchange failure the target agent is not invoked. An endpoint on an untrusted
// origin returns a *ConfigurationError before the exchange. When the exchange returns
// a token_type other than Bearer, the agent is not invoked, and the *InvocationError
// wraps an *oauth.CredentialPlacementError with reason unsupported_token_type.
func (c *DelegationClient) Invoke(ctx context.Context, target, subjectToken string, msg Message) (*Result, error) {
	if strings.TrimSpace(subjectToken) == "" {
		return nil, &ConfigurationError{Message: "subject_token must not be empty"}
	}

	if c.invokeTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.invokeTimeout)
		defer cancel()
	}

	card, err := c.discovery.GetCard(ctx, target)
	if err != nil {
		return nil, err
	}

	audience := strings.TrimRight(target, "/")
	endpoint := c.jsonRPCEndpoint(target, card)
	origin, valid := endpointOrigin(endpoint, false)
	targetOrigin, targetValid := endpointOrigin(target, false)
	_, trusted := c.trustedOrigins[origin]
	if !valid || !targetValid {
		return nil, &ConfigurationError{Message: fmt.Sprintf("invalid invocation endpoint or target URL for %q", target)}
	}
	if origin != targetOrigin && !trusted {
		return nil, &ConfigurationError{Message: fmt.Sprintf("endpoint origin %s is not trusted for target %q", origin, target)}
	}
	tokenResp, err := c.exchange.ExchangeToken(ctx, oauth.TokenExchangeRequest{
		SubjectToken:     subjectToken,
		SubjectTokenType: subjectTokenTypeAccess,
		Resource:         audience,
		Audience:         audience,
	})
	if err != nil {
		return nil, fmt.Errorf("a2a delegation: token exchange for %s: %w", audience, err)
	}
	if t := tokenResp.TokenType; t != "" && !ascii.EqualFold(t, oauth.TokenTypeBearer) {
		return nil, &InvocationError{Message: "sending token", Err: &oauth.CredentialPlacementError{
			Reason:    oauth.PlacementUnsupportedTokenType,
			TokenType: t,
			Message:   "A2A delegation sends the token as Bearer",
		}}
	}

	respMsg, task, err := c.invoke(ctx, target, targetOrigin, endpoint, tokenResp.AccessToken, msg)
	if err != nil {
		return nil, err
	}

	return &Result{Message: respMsg, Task: task, AgentCard: card}, nil
}

func endpointOrigin(raw string, requireBare bool) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	host := u.Hostname()
	if host == "" {
		return "", false
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return "", false
		}
	}
	if requireBare {
		path := u.EscapedPath()
		if (path != "" && path != "/") || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || u.User != nil {
			return "", false
		}
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	switch scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return "", false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", false
	}
	if strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return "", false
		}
		host = addr.String()
	} else {
		host = strings.ToLower(host)
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.FormatUint(number, 10)), true
}

// jsonRPCEndpoint resolves the target's JSON-RPC endpoint. A 1.0 card is searched
// for a JSONRPC interface matching the client's protocol version, then any JSONRPC
// interface; a 0.3 card's url is used when set; otherwise the target base URL with
// the conventional /a2a/jsonrpc path.
func (c *DelegationClient) jsonRPCEndpoint(target string, card AgentCard) string {
	var anyJSONRPC string
	for _, iface := range card.SupportedInterfaces {
		if !strings.EqualFold(iface.ProtocolBinding, "JSONRPC") || strings.TrimSpace(iface.URL) == "" {
			continue
		}
		if iface.ProtocolVersion == c.wire.version {
			return iface.URL
		}
		if anyJSONRPC == "" {
			anyJSONRPC = iface.URL
		}
	}
	if anyJSONRPC != "" {
		return anyJSONRPC
	}
	if strings.TrimSpace(card.URL) != "" {
		return card.URL
	}
	return strings.TrimRight(target, "/") + defaultJSONRPCPath
}

type jsonRPCRequest struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      string        `json:"id"`
	Method  string        `json:"method"`
	Params  messageParams `json:"params"`
}

type messageParams struct {
	Message wireMessage `json:"message"`
}

type jsonRPCResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *jsonRPCError   `json:"error"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (c *DelegationClient) checkRedirectOrigin(redirect *url.URL, target, targetOrigin string) error {
	origin, valid := endpointOrigin(redirect.String(), false)
	_, trusted := c.trustedOrigins[origin]
	if valid && (origin == targetOrigin || trusted) {
		return nil
	}
	if !valid {
		origin = redirect.Scheme + "://" + redirect.Host
	}
	return &ConfigurationError{Message: fmt.Sprintf("redirect origin %s is not trusted for target %q", origin, target)}
}

func (c *DelegationClient) invoke(ctx context.Context, target, targetOrigin, endpoint, bearer string, msg Message) (Message, *Task, error) {
	body, err := json.Marshal(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      newUUID(),
		Method:  c.wire.sendMethod,
		Params:  messageParams{Message: c.wire.encodeMessage(msg)},
	})
	if err != nil {
		return Message{}, nil, &InvocationError{Message: "encoding request", Err: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return Message{}, nil, &InvocationError{Message: "building request", Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set(c.wire.versionHeader, c.wire.version)

	client := *c.httpClient
	checkRedirect := client.CheckRedirect
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if err := c.checkRedirectOrigin(next.URL, target, targetOrigin); err != nil {
			return err
		}
		if status := next.Response.StatusCode; status != http.StatusTemporaryRedirect && status != http.StatusPermanentRedirect {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		next.Header.Set("Authorization", "Bearer "+bearer)
		if checkRedirect != nil {
			if err := checkRedirect(next, via); err != nil {
				return err
			}
			return c.checkRedirectOrigin(next.URL, target, targetOrigin)
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		var refusal *ConfigurationError
		if errors.As(err, &refusal) {
			return Message{}, nil, refusal
		}
		return Message{}, nil, &InvocationError{Message: fmt.Sprintf("invoking %s", endpoint), Err: err}
	}
	defer resp.Body.Close()

	var responseBody io.Reader = resp.Body
	if c.peerLimit > 0 {
		responseBody, err = readPeerBody(resp, c.peerLimit, true)
		if err != nil {
			return Message{}, nil, &InvocationError{Message: "reading response", Err: err}
		}
	}

	if resp.StatusCode != http.StatusOK {
		return Message{}, nil, &InvocationError{Message: fmt.Sprintf("agent %s returned HTTP %d", endpoint, resp.StatusCode)}
	}

	var rpcResp jsonRPCResponse
	if err := json.NewDecoder(responseBody).Decode(&rpcResp); err != nil {
		return Message{}, nil, &InvocationError{Message: "decoding response", Err: err}
	}
	if rpcResp.Error != nil {
		return Message{}, nil, &InvocationError{Message: rpcResp.Error.Message, Code: rpcResp.Error.Code}
	}
	if len(rpcResp.Result) == 0 || string(rpcResp.Result) == "null" {
		return Message{}, nil, &InvocationError{Message: "agent response carried neither result nor error"}
	}

	respMsg, task, err := c.wire.decodeSendResult(rpcResp.Result)
	if err != nil {
		return Message{}, nil, &InvocationError{Message: "decoding response", Err: err}
	}
	if task != nil {
		return Message{}, task, nil
	}
	if respMsg.MessageID == "" && len(respMsg.Parts) == 0 {
		return Message{}, nil, &InvocationError{Message: "agent response carried neither a message nor a task"}
	}

	return respMsg, nil, nil
}
