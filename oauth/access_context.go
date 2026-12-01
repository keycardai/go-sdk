package oauth

import (
	"fmt"
	"log/slog"
	"maps"
	"sync"

	"github.com/keycardai/go-sdk/internal/printed"
)

// AccessContextStatus represents the overall status of a set of token exchanges.
type AccessContextStatus string

const (
	StatusSuccess      AccessContextStatus = "success"
	StatusPartialError AccessContextStatus = "partial_error"
	StatusError        AccessContextStatus = "error"
)

// ErrorDetail describes an error during token exchange.
type ErrorDetail struct {
	Message     string `json:"message"`
	Code        string `json:"code,omitempty"`
	Description string `json:"description,omitempty"`
	// Reason is the optional OAuth reason for this resource failure.
	Reason   *string `json:"reason,omitempty"`
	RawError string  `json:"raw_error,omitempty"`
}

// ResourceAccessError is returned when a resource's token is unavailable.
type ResourceAccessError struct {
	Message string
}

func (e *ResourceAccessError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "resource access error"
}

func (*ResourceAccessError) keycardError() {}

// AccessContext holds the results of token exchanges for multiple resources. It is a
// non-throwing result container: callers check status before accessing tokens.
//
// String, GoString, and LogValue show the resources that have a token, never the
// tokens.
//
// An AccessContext is safe for concurrent use.
type AccessContext struct {
	mu             sync.RWMutex
	tokens         map[string]*TokenResponse
	resourceErrors map[string]ErrorDetail
	globalError    *ErrorDetail
}

func (ac *AccessContext) printed() printed.Struct {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return printed.Struct{Type: "oauth.AccessContext", Fields: []printed.Field{
		{Name: "Resources", Key: "resources", Value: printed.Keys(ac.tokens)},
		{Name: "ResourceErrors", Key: "resource_errors", Value: maps.Clone(ac.resourceErrors)},
		{Name: "GlobalError", Key: "global_error", Value: ac.globalError},
	}}
}

// String implements [fmt.Stringer].
func (ac *AccessContext) String() string { return ac.printed().String() }

// GoString implements [fmt.GoStringer].
func (ac *AccessContext) GoString() string { return ac.printed().GoString() }

// LogValue implements [slog.LogValuer].
func (ac *AccessContext) LogValue() slog.Value {
	if ac == nil {
		return slog.AnyValue(nil)
	}
	return ac.printed().LogValue()
}

// NewAccessContext creates a new empty AccessContext.
func NewAccessContext() *AccessContext {
	return &AccessContext{
		tokens:         make(map[string]*TokenResponse),
		resourceErrors: make(map[string]ErrorDetail),
	}
}

// NewAccessContextWithTokens creates an AccessContext pre-seeded with tokens, keyed by
// resource. It mirrors the seed-token constructor in the Python and TypeScript SDKs.
func NewAccessContextWithTokens(tokens map[string]*TokenResponse) *AccessContext {
	ac := NewAccessContext()
	ac.SetBulkTokens(tokens)
	return ac
}

// SetToken sets a successful token for a resource (clears any error for that resource).
func (ac *AccessContext) SetToken(resource string, token *TokenResponse) {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ac.setTokenLocked(resource, token)
}

func (ac *AccessContext) setTokenLocked(resource string, token *TokenResponse) {
	ac.tokens[resource] = token
	delete(ac.resourceErrors, resource)
}

// SetBulkTokens sets multiple tokens at once.
func (ac *AccessContext) SetBulkTokens(tokens map[string]*TokenResponse) {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	for resource, token := range tokens {
		ac.tokens[resource] = token
	}
}

// SetResourceError sets an error for a specific resource (clears any token for that resource).
func (ac *AccessContext) SetResourceError(resource string, detail ErrorDetail) {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ac.setResourceErrorLocked(resource, detail)
}

func (ac *AccessContext) setResourceErrorLocked(resource string, detail ErrorDetail) {
	ac.resourceErrors[resource] = detail
	delete(ac.tokens, resource)
}

// SetError sets a global error.
func (ac *AccessContext) SetError(detail ErrorDetail) {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ac.globalError = &detail
}

// Merge folds another AccessContext into this one, for stacked grants. Tokens and
// resource errors from other are applied entry by entry (preserving the token-or-error
// invariant per resource); other's global error overwrites this one (last-wins, matching
// the TypeScript convention).
func (ac *AccessContext) Merge(other *AccessContext) {
	if other == nil || other == ac {
		return
	}
	// Merge holds one lock at a time, so a.Merge(b) and b.Merge(a) running
	// in parallel do not deadlock.
	other.mu.RLock()
	tokens, resourceErrors, globalError := maps.Clone(other.tokens), maps.Clone(other.resourceErrors), other.globalError
	other.mu.RUnlock()

	ac.mu.Lock()
	defer ac.mu.Unlock()
	for resource, token := range tokens {
		ac.setTokenLocked(resource, token)
	}
	for resource, detail := range resourceErrors {
		ac.setResourceErrorLocked(resource, detail)
	}
	if globalError != nil {
		ac.globalError = globalError
	}
}

// Access returns the token for the given resource, or a *ResourceAccessError if the
// resource has an error or no token.
func (ac *AccessContext) Access(resource string) (*TokenResponse, error) {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	if err := ac.globalAccessErrorLocked(); err != nil {
		return nil, err
	}
	if _, hasErr := ac.resourceErrors[resource]; hasErr {
		return nil, &ResourceAccessError{Message: ac.resourceErrors[resource].Message}
	}
	token, ok := ac.tokens[resource]
	if !ok {
		return nil, &ResourceAccessError{Message: fmt.Sprintf("no token for resource %q", resource)}
	}
	return token, nil
}

// globalAccessError returns the *ResourceAccessError for a global error, or
// nil when none is set.
func (ac *AccessContext) globalAccessError() error {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return ac.globalAccessErrorLocked()
}

func (ac *AccessContext) globalAccessErrorLocked() error {
	if ac.globalError == nil {
		return nil
	}
	return &ResourceAccessError{Message: ac.globalError.Message}
}

// Status returns the overall status of the context.
func (ac *AccessContext) Status() AccessContextStatus {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	if ac.globalError != nil {
		return StatusError
	}
	if len(ac.resourceErrors) > 0 {
		return StatusPartialError
	}
	return StatusSuccess
}

// HasErrors returns true if any errors occurred (global or per-resource).
func (ac *AccessContext) HasErrors() bool {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return ac.globalError != nil || len(ac.resourceErrors) > 0
}

// HasError returns true if a global error is set.
func (ac *AccessContext) HasError() bool {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return ac.globalError != nil
}

// HasResourceError returns true if the specific resource had an error.
func (ac *AccessContext) HasResourceError(resource string) bool {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	_, ok := ac.resourceErrors[resource]
	return ok
}

// GetError returns the global error, or nil.
func (ac *AccessContext) GetError() *ErrorDetail {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return ac.globalError
}

// GetResourceError returns the error for a specific resource, or nil.
func (ac *AccessContext) GetResourceError(resource string) *ErrorDetail {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	if detail, ok := ac.resourceErrors[resource]; ok {
		return &detail
	}
	return nil
}

// GetErrors returns all errors (global + per-resource).
func (ac *AccessContext) GetErrors() (resources map[string]ErrorDetail, globalError *ErrorDetail) {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	result := make(map[string]ErrorDetail, len(ac.resourceErrors))
	maps.Copy(result, ac.resourceErrors)
	return result, ac.globalError
}

// SuccessfulResources returns the list of resources with successful token exchanges.
func (ac *AccessContext) SuccessfulResources() []string {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	resources := make([]string, 0, len(ac.tokens))
	for r := range ac.tokens {
		resources = append(resources, r)
	}
	return resources
}

// FailedResources returns the list of resources with failed token exchanges.
func (ac *AccessContext) FailedResources() []string {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	resources := make([]string, 0, len(ac.resourceErrors))
	for r := range ac.resourceErrors {
		resources = append(resources, r)
	}
	return resources
}
