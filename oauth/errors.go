package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// KeycardError is the marker interface implemented by every error this package
// returns. It lets callers discriminate Keycard SDK errors from other errors with
// errors.As(err, &kc) where kc is a KeycardError, and pairs with the concrete error
// types for errors.As to a specific error.
type KeycardError interface {
	error
	keycardError()
}

// ConfigurationError indicates invalid SDK configuration or operation inputs.
type ConfigurationError struct {
	Message string
}

func (e *ConfigurationError) Error() string {
	return e.Message
}

// HTTPError represents an HTTP-related error with a status code.
type HTTPError struct {
	Message string
	Status  int
}

func (e *HTTPError) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
	}
	return e.Message
}

// Retryable reports whether the HTTP status indicates a transient failure.
func (e *HTTPError) Retryable() bool {
	return e.Status == http.StatusTooManyRequests || (e.Status >= 500 && e.Status < 600)
}

// NetworkError indicates that an HTTP request or response failed in transit.
type NetworkError struct {
	Message string
	Err     error
}

func (e *NetworkError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}

func (e *NetworkError) Unwrap() error { return e.Err }

// Retryable reports whether the failure is a transient transport fault.
func (e *NetworkError) Retryable() bool {
	return !errors.Is(e.Err, context.Canceled) && retryableMetadataFailure(e.Err)
}

func (*NetworkError) keycardError() {}

// OAuthError represents an OAuth protocol error with an error code. Err carries the
// underlying cause, when there is one (e.g. a JSON decode failure behind an
// invalid_response), for errors.Is/errors.As.
type OAuthError struct {
	ErrorCode string
	Message   string
	ErrorURI  string
	// Status is the HTTP status code of the response that carried the error, or 0
	// when the error did not come from an HTTP response.
	Status int
	Err    error
	// ErrorDescription is the server's optional error_description.
	ErrorDescription *string
	// Reason is the server's optional machine-readable reason.
	Reason *string
}

func (e *OAuthError) Error() string {
	msg := e.Message
	if e.Err != nil {
		msg = msg + ": " + e.Err.Error()
	}
	if e.ErrorCode != "" {
		return fmt.Sprintf("oauth error %s: %s", e.ErrorCode, msg)
	}
	return msg
}

func (e *OAuthError) Unwrap() error { return e.Err }

// IsInsufficientAuthorization reports whether err wraps an OAuth authorization
// denial without a retryable HTTP status.
func IsInsufficientAuthorization(err error) bool {
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) || oauthErr == nil || oauthErr.ErrorCode != "insufficient_authorization" {
		return false
	}
	status := oauthErr.Status
	return status != http.StatusTooManyRequests && status < http.StatusInternalServerError
}

// Retryable reports whether repeating the request unchanged could succeed.
func (e *OAuthError) Retryable() bool {
	if e.Status == http.StatusTooManyRequests || e.Status >= http.StatusInternalServerError {
		return true
	}
	if errors.Is(e.Err, ErrResponseBodyTooLarge) {
		return e.Status >= http.StatusOK && e.Status < http.StatusMultipleChoices
	}
	switch e.ErrorCode {
	case "access_denied", "expired_token", "insufficient_authorization", "invalid_client":
		return false
	default:
		return true
	}
}

// InvalidTokenError indicates the token is invalid (expired, malformed, or bad signature).
type InvalidTokenError struct {
	Message  string
	ErrorURI string
	Err      error
}

func (e *InvalidTokenError) Unwrap() error { return e.Err }

func (e *InvalidTokenError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}

// ErrorCode returns the OAuth error code for this error.
func (e *InvalidTokenError) ErrorCode() string {
	return "invalid_token"
}

// InsufficientScopeError indicates the token lacks required scopes.
type InsufficientScopeError struct {
	Message  string
	ErrorURI string
}

func (e *InsufficientScopeError) Error() string {
	return e.Message
}

// ErrorCode returns the OAuth error code for this error.
func (e *InsufficientScopeError) ErrorCode() string {
	return "insufficient_scope"
}

func (*ConfigurationError) keycardError()     {}
func (*HTTPError) keycardError()              {}
func (*OAuthError) keycardError()             {}
func (*InvalidTokenError) keycardError()      {}
func (*InsufficientScopeError) keycardError() {}

// IssuerMismatchError indicates an authorization server's discovery document reported
// an issuer that does not match the requested issuer (RFC 8414 section 3.3).
type IssuerMismatchError struct {
	Message string
}

func (e *IssuerMismatchError) Error() string { return e.Message }
func (*IssuerMismatchError) keycardError()   {}

// InvalidMetadataError indicates an authorization server's discovery document could not
// be decoded. Err carries the JSON decode cause for errors.Is/errors.As.
type InvalidMetadataError struct {
	Message string
	Err     error
}

func (e *InvalidMetadataError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}
func (e *InvalidMetadataError) Unwrap() error { return e.Err }
func (*InvalidMetadataError) keycardError()   {}

// Retryable reports whether the metadata failure is transient.
func (e *InvalidMetadataError) Retryable() bool { return retryableMetadataFailure(e.Err) }

// JWKSDiscoveryError indicates the JWKS URI could not be resolved from the issuer's
// authorization server metadata. Err carries the underlying cause (e.g. a discovery
// fetch failure or an *IssuerMismatchError) for errors.Is/errors.As.
type JWKSDiscoveryError struct {
	Message string
	Err     error
}

func (e *JWKSDiscoveryError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}
func (e *JWKSDiscoveryError) Unwrap() error { return e.Err }
func (*JWKSDiscoveryError) keycardError()   {}

// Retryable reports whether the failure is transient.
func (e *JWKSDiscoveryError) Retryable() bool { return retryableMetadataFailure(e.Err) }

// JWKSUriValidationError indicates the discovered JWKS URI failed validation, such as
// not sharing an origin with the issuer.
type JWKSUriValidationError struct {
	Message string
}

func (e *JWKSUriValidationError) Error() string { return e.Message }
func (*JWKSUriValidationError) keycardError()   {}

// JWKSFetchError indicates the JWKS document could not be fetched or decoded. Err
// carries the underlying transport or decode cause (e.g. context.DeadlineExceeded) for
// errors.Is/errors.As.
type JWKSFetchError struct {
	Message string
	Err     error
}

func (e *JWKSFetchError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}
func (e *JWKSFetchError) Unwrap() error { return e.Err }
func (*JWKSFetchError) keycardError()   {}

// Retryable reports whether the failure is transient.
func (e *JWKSFetchError) Retryable() bool { return retryableMetadataFailure(e.Err) }

// JWKSKeyNotFoundError indicates no key matching the requested key ID was present in
// the issuer's JWKS.
type JWKSKeyNotFoundError struct {
	Message string
}

func (e *JWKSKeyNotFoundError) Error() string { return e.Message }
func (*JWKSKeyNotFoundError) keycardError()   {}

// UserInfoDiscoveryError indicates the UserInfo endpoint could not be resolved from the
// issuer's authorization server metadata. Err carries the underlying cause (e.g. a
// discovery fetch failure or an *IssuerMismatchError) for errors.Is/errors.As.
type UserInfoDiscoveryError struct {
	Message string
	Err     error
}

func (e *UserInfoDiscoveryError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}
func (e *UserInfoDiscoveryError) Unwrap() error { return e.Err }
func (*UserInfoDiscoveryError) keycardError()   {}

// UserInfoFetchError indicates the UserInfo request failed in transport, or its body
// could not be read. Err carries the underlying cause (e.g. context.DeadlineExceeded)
// for errors.Is/errors.As.
type UserInfoFetchError struct {
	Message string
	Err     error
}

func (e *UserInfoFetchError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}
func (e *UserInfoFetchError) Unwrap() error { return e.Err }
func (*UserInfoFetchError) keycardError()   {}

// parseOAuthErrorResponse parses an RFC 6749 section 5.2 error response from an
// authorization server. It returns nil without reading a 3xx response so the
// caller can return an *HTTPError. It returns an *OAuthError for an oversized
// body or JSON carrying an "error" field, or nil otherwise. It does not close resp.Body.
func parseOAuthErrorResponse(resp *http.Response) *OAuthError {
	if isRedirectStatus(resp.StatusCode) {
		return nil
	}
	data, err := readBoundedBody(resp.Body)
	if err != nil {
		if errors.Is(err, ErrResponseBodyTooLarge) {
			return oversizedOAuthError(resp.StatusCode)
		}
		return nil
	}
	return decodeOAuthError(data, resp.StatusCode)
}

func decodeOAuthError(data []byte, status int) *OAuthError {
	var body map[string]any
	if err := json.Unmarshal(data, &body); err != nil {
		return nil
	}
	code, ok := body["error"].(string)
	if !ok {
		return nil
	}
	oauthErr := &OAuthError{ErrorCode: code, Message: code, Status: status}
	if desc, ok := body["error_description"].(string); ok {
		oauthErr.Message = desc
		oauthErr.ErrorDescription = &desc
	}
	if reason, ok := body["reason"].(string); ok {
		oauthErr.Reason = &reason
	}
	if uri, ok := body["error_uri"].(string); ok {
		oauthErr.ErrorURI = uri
	}
	return oauthErr
}

// TokenEndpointDiscoveryError indicates the token endpoint could not be resolved from the
// issuer's authorization server metadata. Err carries the underlying cause (e.g. an
// *HTTPError, an *IssuerMismatchError, or the caller's context error) for
// errors.Is/errors.As; it is nil when the metadata simply omits token_endpoint.
type TokenEndpointDiscoveryError struct {
	Message string
	Err     error
}

func (e *TokenEndpointDiscoveryError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}
func (e *TokenEndpointDiscoveryError) Unwrap() error { return e.Err }
func (*TokenEndpointDiscoveryError) keycardError()   {}

// Retryable reports whether the failure is transient.
func (e *TokenEndpointDiscoveryError) Retryable() bool { return retryableMetadataFailure(e.Err) }
