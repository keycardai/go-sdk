package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/keycardai/go-sdk/internal/printed"
)

// RegistrationRequest is RFC 7591 §2 client metadata. Every field is optional; only the
// fields the caller sets are sent (the authorization server defaults the rest).
// AdditionalMetadata carries vendor or AS-specific keys and is merged into the request
// body, with the named fields below taking precedence on conflict.
type RegistrationRequest struct {
	ClientName              string
	RedirectURIs            []string
	GrantTypes              []string
	ResponseTypes           []string
	Scope                   string
	TokenEndpointAuthMethod string
	JWKSURI                 string
	JWKS                    map[string]any
	ClientURI               string
	LogoURI                 string
	TosURI                  string
	PolicyURI               string
	SoftwareID              string
	SoftwareVersion         string
	AdditionalMetadata      map[string]any
}

// RegistrationResponse is RFC 7591 §3.2.1. Raw preserves the full response body so
// AS-specific fields not modeled here remain accessible.
//
// String, GoString, and LogValue leave out ClientSecret and
// RegistrationAccessToken, and show the keys of Raw only.
type RegistrationResponse struct {
	ClientID                string
	ClientSecret            string
	ClientIDIssuedAt        int64
	ClientSecretExpiresAt   int64
	RegistrationAccessToken string
	RegistrationClientURI   string
	Raw                     map[string]any
}

func (r RegistrationResponse) printed() printed.Struct {
	return printed.Struct{Type: "oauth.RegistrationResponse", Fields: []printed.Field{
		{Name: "ClientID", Key: "client_id", Value: r.ClientID},
		{Name: "ClientIDIssuedAt", Key: "client_id_issued_at", Value: r.ClientIDIssuedAt},
		{Name: "ClientSecretExpiresAt", Key: "client_secret_expires_at", Value: r.ClientSecretExpiresAt},
		{Name: "RegistrationClientURI", Key: "registration_client_uri", Value: r.RegistrationClientURI},
		{Name: "Raw", Key: "raw", Value: printed.Keys(r.Raw)},
	}}
}

// String implements [fmt.Stringer].
func (r RegistrationResponse) String() string { return r.printed().String() }

// GoString implements [fmt.GoStringer].
func (r RegistrationResponse) GoString() string { return r.printed().GoString() }

// LogValue implements [slog.LogValuer].
func (r RegistrationResponse) LogValue() slog.Value { return r.printed().LogValue() }

// RegisterOption configures RegisterClient.
type RegisterOption func(*registrationConfig)

type registrationConfig struct {
	httpClient         *http.Client
	initialAccessToken string
	requestTimeout     time.Duration
}

// WithRegistrationHTTPClient sets the HTTP client used for discovery and registration.
func WithRegistrationHTTPClient(c *http.Client) RegisterOption {
	return func(cfg *registrationConfig) { cfg.httpClient = c }
}

// WithRegistrationRequestTimeout bounds each request this call makes to the authorization server when the
// caller's context has no deadline of its own. Default: 10 seconds.
func WithRegistrationRequestTimeout(d time.Duration) RegisterOption {
	return func(cfg *registrationConfig) { cfg.requestTimeout = d }
}

// WithInitialAccessToken authenticates the registration request with a Bearer initial
// access token (RFC 7591 §3.1), for authorization servers that require one.
func WithInitialAccessToken(token string) RegisterOption {
	return func(cfg *registrationConfig) { cfg.initialAccessToken = token }
}

// RegisterClient registers a new OAuth client at the issuer's registration endpoint
// (resolved by discovery) and returns the issued credentials (RFC 7591).
func RegisterClient(ctx context.Context, issuer string, req RegistrationRequest, opts ...RegisterOption) (*RegistrationResponse, error) {
	cfg := registrationConfig{httpClient: http.DefaultClient, requestTimeout: defaultFetchTimeout}
	for _, opt := range opts {
		opt(&cfg)
	}

	metadata, err := FetchAuthorizationServerMetadata(ctx, issuer, WithDiscoveryHTTPClient(cfg.httpClient))
	if err != nil {
		return nil, fmt.Errorf("discovering registration endpoint: %w", err)
	}
	if metadata.RegistrationEndpoint == "" {
		return nil, fmt.Errorf("authorization server %q does not advertise a registration_endpoint", issuer)
	}
	if err := checkEndpoint("registration_endpoint", metadata.RegistrationEndpoint); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(registrationBody(req))
	if err != nil {
		return nil, fmt.Errorf("encoding registration request: %w", err)
	}

	ctx, cancel := withDefaultTimeout(ctx, cfg.requestTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, metadata.RegistrationEndpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("creating registration request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if cfg.initialAccessToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+cfg.initialAccessToken)
	}

	resp, err := doAuthorizationRequest(cfg.httpClient, httpReq)
	if err != nil {
		return nil, fmt.Errorf("registration request failed: %w", err)
	}
	defer resp.Body.Close()

	// RFC 7591 §3.2.1 returns 201 Created; some servers return 200.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		if oauthErr := parseOAuthErrorResponse(resp); oauthErr != nil {
			return nil, oauthErr
		}
		return nil, &HTTPError{Message: "client registration failed", Status: resp.StatusCode}
	}

	data, err := readBoundedBody(resp.Body)
	if err != nil {
		if errors.Is(err, ErrResponseBodyTooLarge) {
			return nil, oversizedOAuthError(resp.StatusCode)
		}
		return nil, fmt.Errorf("reading registration response: %w", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decoding registration response: %w", err)
	}

	clientID, _ := raw["client_id"].(string)
	if clientID == "" {
		return nil, fmt.Errorf("registration response missing client_id")
	}

	result := &RegistrationResponse{ClientID: clientID, Raw: raw}
	if v, ok := raw["client_secret"].(string); ok {
		result.ClientSecret = v
	}
	if v, ok := raw["client_id_issued_at"].(float64); ok {
		result.ClientIDIssuedAt = int64(v)
	}
	if v, ok := raw["client_secret_expires_at"].(float64); ok {
		result.ClientSecretExpiresAt = int64(v)
	}
	if v, ok := raw["registration_access_token"].(string); ok {
		result.RegistrationAccessToken = v
	}
	if v, ok := raw["registration_client_uri"].(string); ok {
		result.RegistrationClientURI = v
	}
	return result, nil
}

// registrationBody merges AdditionalMetadata with the named fields, with the named
// fields winning on conflict, and omits fields the caller left unset (RFC-minimal).
func registrationBody(req RegistrationRequest) map[string]any {
	body := map[string]any{}
	for k, v := range req.AdditionalMetadata {
		body[k] = v
	}
	if req.ClientName != "" {
		body["client_name"] = req.ClientName
	}
	if len(req.RedirectURIs) > 0 {
		body["redirect_uris"] = req.RedirectURIs
	}
	if len(req.GrantTypes) > 0 {
		body["grant_types"] = req.GrantTypes
	}
	if len(req.ResponseTypes) > 0 {
		body["response_types"] = req.ResponseTypes
	}
	if req.Scope != "" {
		body["scope"] = req.Scope
	}
	if req.TokenEndpointAuthMethod != "" {
		body["token_endpoint_auth_method"] = req.TokenEndpointAuthMethod
	}
	if req.JWKSURI != "" {
		body["jwks_uri"] = req.JWKSURI
	}
	if req.JWKS != nil {
		body["jwks"] = req.JWKS
	}
	if req.ClientURI != "" {
		body["client_uri"] = req.ClientURI
	}
	if req.LogoURI != "" {
		body["logo_uri"] = req.LogoURI
	}
	if req.TosURI != "" {
		body["tos_uri"] = req.TosURI
	}
	if req.PolicyURI != "" {
		body["policy_uri"] = req.PolicyURI
	}
	if req.SoftwareID != "" {
		body["software_id"] = req.SoftwareID
	}
	if req.SoftwareVersion != "" {
		body["software_version"] = req.SoftwareVersion
	}
	return body
}
