package oauth

import (
	"errors"
	"unicode/utf8"
)

// The Connect error codes the local Keycard agent answers IssueToken with, in
// the snake_case spelling Connect puts on the wire. The Is* predicates are the
// usual way to read them; the codes are exported so a caller can branch on one
// that has no predicate.
const (
	AgentCodePermissionDenied   = "permission_denied"
	AgentCodeResourceExhausted  = "resource_exhausted"
	AgentCodeFailedPrecondition = "failed_precondition"
	AgentCodeUnauthenticated    = "unauthenticated"
	AgentCodeNotFound           = "not_found"
	AgentCodeUnavailable        = "unavailable"
	AgentCodeInvalidArgument    = "invalid_argument"
	AgentCodeInternal           = "internal"
	AgentCodeUnknown            = "unknown"
)

// AgentError is a refusal from the local Keycard agent: a non-200 response
// carrying a Connect error. Code is the Connect error code, one of the
// AgentCode* constants or a code this package does not know yet. Message is the
// agent's explanation, which names the remedy where there is one. Error prints
// at most the first 64 bytes of Code and 1 KiB of Message; the fields themselves
// are kept whole, so the predicates match the code as received.
//
// Not every code has a predicate. invalid_argument, for instance, is what the
// agent answers when it has no org or zone to resolve [WithAgentAppID] against;
// internal is a fault in the agent, such as the authorization server returning
// no token; and unknown is an error the agent did not classify. Read Code for
// those.
type AgentError struct {
	Code    string
	Message string
}

// maxAgentErrorCodeBytes and maxAgentErrorMessageBytes bound what Error prints
// of the code and message the agent chose, since errors end up in logs. Every
// code the agent sends today is under 20 bytes.
const (
	maxAgentErrorCodeBytes    = 64
	maxAgentErrorMessageBytes = 1 << 10
)

func (e *AgentError) Error() string {
	return "keycard agent: " + truncateForError(e.Code, maxAgentErrorCodeBytes) + ": " +
		truncateForError(e.Message, maxAgentErrorMessageBytes)
}

// truncateForError cuts s to at most n bytes on a rune boundary and marks the
// cut.
func truncateForError(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "... (truncated)"
}

// Retryable reports whether repeating the request unchanged could succeed: true
// for resource_exhausted and unavailable, false for every other code.
func (e *AgentError) Retryable() bool {
	return e.Code == AgentCodeResourceExhausted || e.Code == AgentCodeUnavailable
}

// AgentResponseError indicates the agent answered 200 with a body that cannot be
// used: over 1 MiB, not JSON or not valid UTF-8, a token that is absent, empty,
// not a string, or contains a control character or U+FFFD, an expiresAt that
// does not parse, or scopes that are not an array of strings. It is distinct
// from AgentError, which is the agent refusing. Message never includes the
// token. Err carries the underlying decode or parse cause, when there is one,
// for errors.Is/errors.As.
type AgentResponseError struct {
	Message string
	Err     error
}

func (e *AgentResponseError) Error() string {
	if e.Err != nil {
		return "keycard agent: " + e.Message + ": " + e.Err.Error()
	}
	return "keycard agent: " + e.Message
}

func (e *AgentResponseError) Unwrap() error { return e.Err }

// Retryable reports false: the agent answered, and asking again gets the same
// answer.
func (*AgentResponseError) Retryable() bool { return false }

func (*AgentError) keycardError()         {}
func (*AgentResponseError) keycardError() {}

// IsDeclined reports whether err is, or wraps, an AgentError with code
// permission_denied: the human declined, the prompt expired or failed, the
// authorization server rejected the exchange, the agent holds no session for
// the requested org and zone, or the signed-in account cannot read the zone's
// applications to resolve [WithAgentAppID]. Do not retry automatically: the
// agent remembers approvals but not declines, so a retry puts the same prompt
// in front of the human again.
func IsDeclined(err error) bool { return agentCode(err) == AgentCodePermissionDenied }

// IsRateLimited reports whether err is, or wraps, an AgentError with code
// resource_exhausted: the agent is bounding how often it interrupts the human,
// or too many prompts are already waiting. Back off.
func IsRateLimited(err error) bool { return agentCode(err) == AgentCodeResourceExhausted }

// IsPrompterUnavailable reports whether err is, or wraps, an AgentError with
// code failed_precondition. Usually the host has no way to ask a human, and a
// caller with another credential falls back to it. The agent also answers
// failed_precondition when it cannot find its configured zone while resolving
// [WithAgentAppID]; [AgentError.Message] says which. Retrying will not help in
// either case.
func IsPrompterUnavailable(err error) bool { return agentCode(err) == AgentCodeFailedPrecondition }

// IsAuthorizationRequired reports whether err is, or wraps, an AgentError with
// code unauthenticated: the developer must sign in, authorize the resource
// interactively, or repair an unusable zone session or device key first.
// [AgentError.Message] names the command.
func IsAuthorizationRequired(err error) bool { return agentCode(err) == AgentCodeUnauthenticated }

// IsApplicationNotFound reports whether err is, or wraps, an AgentError with
// code not_found: the id passed to [WithAgentAppID] names no application in the
// zone, as found by the agent or by the authorization server.
func IsApplicationNotFound(err error) bool { return agentCode(err) == AgentCodeNotFound }

// IsUnavailable reports whether err is, or wraps, an AgentError with code
// unavailable: a service behind the agent could not be reached. Transient.
func IsUnavailable(err error) bool { return agentCode(err) == AgentCodeUnavailable }

func agentCode(err error) string {
	var e *AgentError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
