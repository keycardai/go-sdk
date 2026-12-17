## v0.53.0 (2026-12-16)
- feat(oauth): accept pre-discovered metadata in token clients (SDK-266) (#131)

## v0.52.2 (2026-12-16)
- fix(oauth): reject redirects before parsing OAuth responses (SDK-260) (#130)

## v0.52.1 (2026-12-16)
- fix(oauth): do not follow authorization server redirects (SDK-260) (#129)

## v0.52.0 (2026-12-16)

### BREAKING CHANGE

- fix(oauth)!: require HTTPS for authorization server URLs (SDK-260) (#127)

  HTTP authorization server issuers and endpoints must use localhost, 127.0.0.0/8, or ::1.

## v0.51.3 (2026-12-16)
- fix(oauth): keep an empty token_type as received (SDK-225) (#128)

## v0.51.2 (2026-12-15)
- fix(oauth, mcp): require HTTPS issuers for revocation and introspect before scope checks (#125)

## v0.51.1 (2026-12-12)
- fix(oauth): keep the HTTP status on authorization-code exchange errors (SDK-264) (#123)

## v0.51.0 (2026-12-10)
- feat(mcp): configure bearer signature algorithms (#121)

## v0.50.0 (2026-12-09)

### BREAKING CHANGE

- fix(oauth)!: remove the caller's Authorization on every redirect hop (ECO-589) (#118)

## v0.49.0 (2026-12-08)

### BREAKING CHANGE

- feat(oauth)!: verify ML-DSA access tokens (#117)

  OAuthKeyring.Key and JWKSOAuthKeyring.Key require the JWT algorithm after the key ID.

## v0.48.1 (2026-12-03)
- fix(oauth): skip JWKS entries the keyring cannot use (SDK-190) (#114)
- test(oauth): cover offline-access conformance (#113)
- ci(spiffe): release a sub-module on any breaking commit (#112)

## v0.48.0 (2026-12-02)

### BREAKING CHANGE

- build!: require Go 1.26 (#111)

  Go 1.26 or newer is required; Go 1.23 to 1.25 are no longer supported.

## v0.47.0 (2026-12-02)
- feat(oauth): send Keycard-API-Key and Keycard-Password credentials (#73)

## v0.46.0 (2026-12-02)
- ci: add Dependabot version updates for Go modules and actions (SDK-182) (#105)
- ci(spiffe): tag a pending SPIFFE release when the root has nothing to bump (#104)
- ci: treat a merge with nothing to release as success (#103)
- ci: build changelog entries from commit subjects (#102)

### BREAKING CHANGE

- feat(oauth)!: obtain resource tokens from the local Keycard agent (#65)

  TokenResponse.ExpiresIn is now *int. Callers that read
  it dereference after a nil check; callers that construct a
  TokenResponse take the address of a local.

## v0.45.3 (2026-11-27)


- fix(oauth): make the device timeout and JWKS concurrency tests deterministic (#101)
- Make TestWaitForToken_RequestTimeout, TestDeviceAuthorization_RequestTimeout and TestJWKSOAuthKeyring_ConcurrentMissesForDifferentKidsShareOneFetch deterministic under -race by replacing wall-clock sleeps and tight timeouts with synchronization.
- The synchronized JWKS test exposed a real race: a lookup could miss the cache, then start a second JWKS fetch after another lookup's fetch had already completed. The singleflight leader now rechecks the cache and reuses a set published since its miss, but only while that set is inside its refetch cooldown, so a lookup that is eligible to refetch (including with the cooldown disabled) still fetches a newly rotated key.

## v0.45.2 (2026-11-27)


- fix(oauth): test on Go 1.27 and fix the HTTP/2 stream reset retry classification (#100)
- * fix(oauth): recognize Go 1.27 HTTP/2 transport errors
- * ci: test on Go 1.27
- * docs: update the Go CI versions
- * docs(oauth): explain HTTP/2 error type locations
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## v0.45.1 (2026-11-27)


- fix(mcp): the token exchange client holds the provider's credential (SDK-173)
- Refs SDK-173

## v0.45.0 (2026-11-26)


- feat(mcp): token introspection in the bearer middleware (#98)
- Adds WithIntrospect and the application credential to the mcp bearer middleware and net/http integration per bearer-token-verification-middleware spec-version 8 (spec#101, ID-882).

## v0.44.0 (2026-11-26)


- feat(oauth): add token introspection (ID-881) (#97)
- Adds IntrospectToken per keycard-sdk-spec token-introspection v1 (spec#100).
- introspection_endpoint and introspection_endpoint_auth_methods_supported are typed fields on AuthorizationServerMetadata and are not in Extra.

## v0.43.0 (2026-11-26)


- feat(oauth): bind credentials to the client credentials grant (#89)
- * feat(oauth): bind credentials to the client credentials grant
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(oauth): reject a request client ID beside a configured credential
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <Larry-Osakwe@users.noreply.github.com>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.42.1 (2026-11-26)


- fix(oauth): attach KEYCARD_CLIENT_ID to a discovered web identity credential (#95)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## v0.42.0 (2026-11-26)


- fix(oauth)!: classify workload identity source retryability (#94)
- Custom token sources must return a WorkloadIdentityRuntimeError with Transient set to true for failures that should be retried.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## v0.41.1 (2026-11-26)


- fix(a2a): enforce trusted invocation redirect origins (#93)
- * fix(a2a): enforce trusted invocation redirect origins
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(a2a): follow trusted invocation redirects
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(a2a): preserve the request method on followed redirects
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## v0.41.0 (2026-11-26)


- feat(spiffe): SPIFFE JWT-SVID workload identity source (SDK-100) (#88)
- * feat(spiffe): SPIFFE JWT-SVID workload identity source (SDK-100)
- * docs: describe the spiffe module in AGENTS.md
- * fix(spiffe): reject a unix socket URI with a host
- * docs(spiffe): clarify install requirements
- * fix(spiffe): retry connection after agent startup
- * fix(oauth): classify workload identity retries at the source
- * fix(spiffe): require patched go-jose and gRPC
- * feat(oauth): let workload identity sources mark failures transient
- * ci: tag sub-modules as <dir>/vX.Y.Z from their own .cz.toml
- * fix(spiffe): mark agent and SVID failures transient and release as spiffe/vX.Y.Z
- * ci: count BREAKING-CHANGE footers in sub-module bumps
- * ci: require the colon on sub-module breaking footers
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <Larry-Osakwe@users.noreply.github.com>

## v0.40.0 (2026-11-26)


- feat(mcp): bind discovery and bearer auth to configured resources (SDK-14) (#90)
- * feat(oauth): support explicit audience opt-out (SDK-14)
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * feat(mcp): bind discovery and bearer auth to configured resources (SDK-14)
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * test(mcp): cite spec rows in the Spec row comment form
- * fix(mcp): ignore default ports when selecting zone metadata by host
- * fix(mcp): reject uppercase zone IDs and keep WithIssuer without a binding issuer
- * fix(mcp): prefer exact metadata authority over default port aliases
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(mcp): reject duplicate metadata authorities across schemes
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <Larry-Osakwe@users.noreply.github.com>

## v0.39.1 (2026-11-26)


- fix(oauth, mcp, a2a): leave tokens, client secrets, and keys out of printed values (#67)
- * fix(oauth): leave secrets out of printed ClientAuthentication and DeviceAuthorization
- ClientAuthentication and DeviceAuthorization implement fmt.Stringer,
fmt.GoStringer, and slog.LogValuer.
- ClientAuthentication prints the header and form field names, sorted.
It does not print their values, which hold the client secret or a
client assertion.
- DeviceAuthorization prints every field except DeviceCode. A public
client redeems a device code with client_id alone (RFC 8628 section
3.4). encoding/json still writes device_code, so a persisted
authorization can poll.
- ECO-528
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix: leave tokens, client secrets, and keys out of printed values
- Every SDK type that holds a secret implements fmt.Stringer,
fmt.GoStringer, and slog.LogValuer. The secrets are access, refresh,
and ID tokens, subject and actor tokens, client secrets and
assertions, device codes, authorization codes, PKCE verifiers, and
private keys.
- internal/printed builds the printed form from a list of the fields a
type shows. A field not on the list is not printed. Interface fields
such as a credential or keyring print their type only. encoding/json
is unchanged, so persisted tokens keep their values.
- Covers oauth request and response types, credentials, clients,
keyrings, AccessContext, mcp OAuthTokens, InMemoryTokenStore,
AuthInfo, AuthProvider, and JSONWebTokenSigner, and a2a
DelegationClient.
- ECO-528
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * test(oauth): JSON keeps the tokens and device code that printed forms leave out
- Covers keycard-sdk-spec row 23 of token-exchange.md and row 34 of
device-authorization.md.
- ECO-528
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): leave client assertions out of printed ClientCredentialsRequest and ImpersonateRequest
- * fix(oauth, mcp): leave the token out of a printed RevokeTokenRequest and show AuthInfo's Aud and Act
- TokenExchangeClient also shows the types of its credential and actor token source, as other clients show their credential's type.
- * test: check printed forms list every field or mark it secret, and cite the spec rows
- Adds print rows for ClientCredentialsRequest, ImpersonateRequest, RevokeTokenRequest, discovered credentials, and a token exchange client with an actor token source. AccessContext's want includes ErrorDetail.Reason.
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.39.0 (2026-11-26)


- feat(a2a)!: require trusted delegation endpoint origins (#91)
- DelegationClient.Invoke refuses a card invocation endpoint on another origin with a ConfigurationError before the token exchange, unless the origin is listed with WithTrustedEndpointOrigins (keycard-sdk-spec#155, SDK-103).
- BREAKING CHANGE(a2a): delegation to an agent whose card names a JSON-RPC endpoint on a different origin now fails. Allow gateway origins with WithTrustedEndpointOrigins.

## v0.38.0 (2026-11-26)


- feat(a2a): bound decoded peer replies (#86)
- * feat(a2a): bound decoded peer replies
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * docs(a2a): note that a supplied ServiceDiscovery keeps its own peer limit
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.37.0 (2026-11-26)


- feat(oauth): actor token source on the token exchange client (SDK-99) (#87)
- * feat(oauth): actor token source on the token exchange client (SDK-99)
- * fix(oauth): treat actor token source rate limits as retryable
- * fix(oauth): bound actor lookups and isolate source errors
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## v0.36.0 (2026-11-26)


- feat(oauth): discover the application credential from the environment (SDK-6) (#85)
- Implements keycardai/keycard-sdk-spec credential-discovery.md v2
- Refs SDK-6
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.35.0 (2026-11-26)


- feat(oauth): token revocation (ID-881) (#84)
- Adds oauth.RevokeToken (RFC 7009) per keycard-sdk-spec token-revocation.md, plus NetworkError.
- revocation_endpoint and revocation_endpoint_auth_methods_supported are now typed fields on AuthorizationServerMetadata, so they are no longer in AuthorizationServerMetadata.Extra.

## v0.34.1 (2026-11-25)


- fix(oauth): treat an oversized 2xx metadata response as retryable (#83)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.34.0 (2026-11-25)


- feat(oauth): pace retries for cached metadata fetches (#82)
- * fix(oauth): pace retries for cached metadata fetches
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): distinguish transport failures and protect metadata pacing
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): pace HTTP/2 resets and accept zero-padded asctime dates
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * test(oauth): cite pacing spec rows one per line and cover oversized 429
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.33.1 (2026-11-25)


- fix(oauth): cap decoded authorization-server responses at 1 MiB (#81)
- * fix(oauth): cap decoded authorization-server responses at 1 MiB
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): return KeycardError on oversized challenge metadata
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): document oversized error responses and test their retry rules
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.33.0 (2026-11-25)


- feat(oauth): add WorkloadIdentityCredential.ClientID() getter (SDK-146) (#80)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.32.0 (2026-11-25)


- fix(oauth)!: reject request client IDs with Basic token exchange (#79)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.31.0 (2026-11-25)


- feat(oauth): accept an assertion credential for token exchange (#78)
- * fix(oauth): prepare missing token exchange assertions
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(oauth): require exchange credentials for the resolved issuer
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.30.1 (2026-11-25)


- fix(oauth): reject explicitly empty verifier audiences (#77)
- * fix(oauth): reject explicitly empty verifier audiences
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * docs(oauth): note the empty audience error on NewJWTVerifier
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.30.0 (2026-11-25)


- feat(mcp): expose verified audience and actor claims (#76)
- * feat(mcp): expose verified audience and actor claims
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * test(mcp): cite bearer caller spec rows
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * test(mcp): cite spec rows on the table cases
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.29.0 (2026-11-25)


- feat(oauth): preserve authorization server error reasons (#75)
- * fix(oauth): preserve authorization server error reasons
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * test(oauth): cite spec rows one per line
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.28.0 (2026-11-25)


- feat(oauth): support ordered resources in authorize URLs (#74)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ci: workflows default to a read-only token (#70)
- Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.27.1 (2026-11-22)


- fix(oauth): WorkloadIdentityCredential requires a client id before an interactive grant (#69)
- The authorization code, refresh and device grants need a v2 token
credential, which the zone resolves by client_id. WorkloadIdentityCredential
gets CheckClientAuthentication, and clientAuthenticator calls it, so
ExchangeAuthorizationCode, Authenticate, AuthenticateFromChallenge,
RefreshAuthorization and NewDeviceAuthorizationClient return a
ConfigurationError before any request, discovery and the resource
metadata fetch included, when no client id is set. Token exchange and
ClientAuthentication itself do not check.
- Workload Identity spec-version 4 (rows 4d, 4e), Authorization Code with
PKCE spec-version 8 (row 34), Device Authorization spec-version 5 (row 34).
- Refs SDK-122
- Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## v0.27.0 (2026-11-22)


- fix(oauth)!: require an issuer allow-list before sending client auth to a challenge-resolved issuer (#68)
- * fix(oauth): require WithAllowedIssuers before sending client auth to a challenge-resolved issuer
- AuthenticateFromChallenge takes the issuer from the protected resource's
metadata. With ClientSecret or Credential set it now requires
WithAllowedIssuers and checks the resolved issuer against it before any
request to that issuer. SDK-120.
- * fix(oauth): use a multi-zone ClientSecret's zone issuers as the challenge allow-list
- When WithAllowedIssuers is unset and Credential is a multi-zone
*ClientSecretCredential, AuthenticateFromChallenge checks the resolved
issuer against the credential's zones. An explicit WithAllowedIssuers
wins. SDK-120.
- ---------
- Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.26.0 (2026-11-18)


- feat(oauth): poll until done for the device grant (#63)
- * feat(oauth): poll until done for the device grant
- WaitForToken polls until the person approves or denies the request,
following RFC 8628 section 3.5. It waits the interval before each poll,
including the first. On authorization_pending it polls again, and on
slow_down it adds 5 seconds to the interval for this poll and every
later one.
- A network error, a request timeout, a 5xx, or a 429 stops the loop with
a *DevicePollError. Its Interval is the wait the loop would have used
next, doubled after a network error or a timeout. Its Err is the
original failure. To resume, call WaitForToken again with
WithStartInterval(Interval). Any other failure comes back as is.
- When the next poll would start after ExpiresAt, WaitForToken returns an
expired_token *OAuthError without waiting or sending that poll.
- WaitForToken resolves the metadata once, before the first wait. A
failure while reading the response body is a network error. A gzip body
that does not decompress is a malformed response, not a network error.
- Adds examples/device-authorization.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * test(oauth): label poll until done tests with spec rows 31 to 33
- The two TestWaitForToken cases with a body that does not decompress
cover rows 31 and 32 of keycard-sdk-spec #108, and the cancellation case
when the wait ends covers row 33.
- WithDeviceRequestTimeout says why it applies under a later caller
deadline: a deadline on WaitForToken bounds the whole wait, not each
poll. Base gives Go's other request timeouts the opposite rule.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(oauth): device authorization request and single poll (#62)
- * feat(oauth): device authorization request and single poll
- Adds the device side of the RFC 8628 device authorization grant.
RequestDeviceAuthorization asks the zone for a device code and a user
code, and returns a DeviceAuthorization whose ExpiresAt comes from the
injected DeviceClock. PollToken polls the token endpoint once.
- Both authenticate with a credential's client authentication, or as a
public client with client_id in the body.
- The client caches the discovered metadata. If device_authorization_endpoint
or token_endpoint is missing or is not an http or https URL, the result
is a ConfigurationError, cached for the negative TTL like other
deterministic discovery failures. A failed fetch is a
DeviceAuthorizationDiscoveryError.
- WithDeviceRequestTimeout bounds discovery, the device authorization
request, and each poll, also under a later caller deadline. It must be
positive.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * docs(oauth): a metadata field with a typed field is not in Extra
- device_authorization_endpoint is now a typed field, so it is no longer
in AuthorizationServerMetadata.Extra.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * test(oauth): label device tests with spec rows 30 to 32
- TestRequestDeviceAuthorization_BadMetadata covers row 30, and the two
TestPollToken_Response cases with a body that does not decompress cover
rows 31 and 32 of keycard-sdk-spec #108.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(oauth): add RefreshAuthorization (#61)
- * feat(oauth): add RefreshAuthorization
- RefreshAuthorization redeems a refresh token at the token endpoint
(RFC 6749 section 6). It authenticates as a public client with
client_id in the body, as a confidential client with HTTP Basic, or with
a credential's client authentication. It sends one resource per entry
and a space-joined scope, and never sends subject_token_type. A device
uses it to get a token for one of the resources it was granted.
- Configuration errors come back before discovery or any request.
- The shared token response parser says "token response" in its errors,
because refresh and the device grant use it too.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): typed invalid_response from RefreshAuthorization
- A 2xx refresh response that is not a valid token response is now an
*OAuthError with code invalid_response, with the parse error as Err.
The device poll returns the same error. Base classifies a malformed
response by this code.
- TestBasicAuth_Grants covers refresh, so every grant that sends a raw
client ID and secret is checked for the percent-encoded Basic header.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): error on a nil client authentication result
- A ClientAuthenticator that returns no result and no error now gets an
error before the request is sent, instead of a nil-pointer panic in the
caller. The interface doc says a nil error means the result is not nil.
- TestRefreshAuthorization_ClientAuthenticationFails covers a credential
that returns an error and one that returns no result. Neither sends a
token request.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): client authentication replaces fields the grant set
- addClientAuthentication sets each header and form field from the
credential, replacing any value the grant already set. A field is no
longer sent twice when a grant sets client_id before client
authentication runs. TypeScript uses params.set for the same reason.
- TestAddClientAuthentication covers new fields, a replaced form field, a
replaced header, and a field with several values.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(oauth): one client authentication path for every grant
- The code exchange from #66 now uses clientAuthenticator and
addClientAuthentication, the same helpers as refresh and the device
grant. requireClientAuthenticator is gone. A credential that returns no
result and no error now fails the exchange before the request is sent,
instead of sending it without client authentication.
- addClientAuthentication returns the credential's error as is, as the
code exchange already did. Spec row 27 of device authorization and the
WaitForToken doc say the same. The RefreshAuthorization doc now says
"as is" instead of "wrapped".
- TestExchangeAuthorizationCode_CredentialReturnsNoResult covers the nil
result. TestRefreshAuthorization_ClientAuthenticationFails checks that
the credential's error is the same value, not only that it matches with
errors.Is.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

## v0.25.0 (2026-11-18)


- feat(oauth): workload identity client_id on client credentials and code exchange (#66)
- * Workload Identity: pass client_id and support auth code grants
- * Add client id validation

## v0.24.0 (2026-11-17)


- feat(oauth): client authentication on credentials (#60)
- ClientAuthenticator returns the headers and form fields that
authenticate one request to the zone. It is a separate interface from
ApplicationCredential, so credentials implemented outside this package
still compile.
- ClientSecretCredential returns an HTTP Basic header for the zone named
by the issuer. A multi-zone credential fails for a zone it has no
credentials for. WebIdentityCredential signs a new client_assertion
with aud set to the endpoint, and requires WithClientID.
WorkloadIdentityCredential returns the platform token as
client_assertion, and client_id when configured.
- Refresh with a credential and the device authorization grant use it.
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- fix(oauth): percent-encode the client ID and secret in HTTP Basic (#59)
- RFC 6749 section 2.3.1 requires the client ID and secret to be encoded
before they go into the HTTP Basic credential. The authorization code,
client credentials, and token exchange grants encode each half with
url.QueryEscape and write a space as %20.
- Keycard zones percent-decode each half and keep + as is. A client ID
with a colon reaches the zone intact.
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

## v0.23.6 (2026-11-06)


- fix(oauth): throttle JWKS refetches for unknown key ids, and time out zone requests by default (#56)
- JWKSOAuthKeyring keeps the last key set per jwks_uri for the key TTL, looks a kid up there before fetching, refetches for a missing kid at most once per WithJWKSRefetchCooldown (default 30s, 0 fetches per miss), runs the singleflight per jwks_uri so distinct kids share one fetch, and drops the set in Invalidate. Every client wraps a context with no deadline in a default 10s timeout (WithCCRequestTimeout, WithTokenExchangeRequestTimeout, WithAuthCodeRequestTimeout, WithAuthenticateRequestTimeout, WithDiscoveryRequestTimeout, WithRegistrationRequestTimeout, WithUserInfoRequestTimeout); http.Client.Timeout is untouched so a caller's longer deadline wins, and errors.Is(err, context.DeadlineExceeded) holds. Follows typescript-sdk #309 and #310. SDK-93.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.23.5 (2026-10-14)


- fix: name the copyright holder correctly and state trademark usage (#55)
- * fix: name the copyright holder correctly in LICENSE
- The MIT notice did not name Keycard Labs, Inc. correctly. Across the public
repositories the holder was written four different ways, including a
lowercase "inc." and, in one repository, a different entity altogether.
- Under MIT the copyright notice is the licence's only condition: it "shall be
included in all copies or substantial portions of the Software". The holder's
name is therefore the substance of the grant, not decoration, so it is worth
being exact and consistent about.
- The notice now reads "Copyright (c) 2026 Keycard Labs, Inc.", matching the
Apache-2.0 repositories. No other line changes and the permission and warranty
text is untouched, so the terms are the same as before.
- Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
- * docs: state trademark usage and point the README at it
- The open source licence covers the copyright in the software and grants no
rights in the Keycard name or logo. Nothing in these repositories said so.
- TRADEMARKS.md states what the licence does not grant, what use is permitted
without asking, and what a fork has to change. It is the same text the
Apache-2.0 repositories carry, and it is licence-independent: trademark
rights are unaffected by the choice of MIT or Apache-2.0.
- The README now points at it alongside LICENSE. Three of these repositories
did not mention their licence in the README at all.
- Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5 <noreply@anthropic.com>

## v0.23.4 (2026-10-12)


- fix(mcp, oauth): RequireBearerAuth answers 503 when the zone's signing keys can't be fetched (SDK-20) (#54)
- JWTVerifier.Verify keeps a key-resolution failure as the cause of its InvalidTokenError instead of flattening it into the message. RequireBearerAuth checks that cause with errors.As and answers 503 {"error":"temporarily_unavailable"} with no challenge for JWKSFetchError, JWKSDiscoveryError, InvalidMetadataError, and HTTPError. A kid absent from a JWKS that loaded stays 401 invalid_token.

## v0.23.3 (2026-09-23)


- fix(oauth): reject control characters in access tokens (#52)

## v0.23.2 (2026-09-17)


- fix(oauth): warn once when a JWT verifier is built without an audience (SDK-4) (#50)
- NewJWTVerifier logs one warning through the default slog logger when no
WithAudiences option is applied, naming the option to set. Behavior with
audiences configured is unchanged; no signature change.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.23.1 (2026-09-16)


- fix(mcp): stop rewriting the proxied authorization_endpoint (SDK-3) (#49)
- AuthMetadataHandler's AS-metadata proxy appended resource=<origin> to the
upstream authorization_endpoint, a shim for MCP clients on the 2025-03-26
authorization spec. The upstream document is now returned unmodified, per
keycard-sdk-spec oauth-metadata-endpoints spec-version 2.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## v0.23.0 (2026-09-08)


- feat(mcp, oauth): per-tool scope helpers and ephemeral-port loopback callbacks
- ECO-341. All MCP tools share one HTTP route, so route-level WithRequiredScopes can only express scopes every tool needs. MissingToolScopes and RequireToolScopes check per-tool requirements inside the handler, mirroring TypeScript's toolScopes helpers, returning the existing oauth.InsufficientScopeError with the missing scopes named. The docs state the real wire behavior per library (a handler error becomes a tool or JSON-RPC error, never a 403 challenge) and how to bridge the official SDK's stateful mode via ContextWithAuthInfo from req.Extra.TokenInfo.
- Authenticate now supports EphemeralCallbackPort (-1): the listener binds before the redirect URI is built, so the URI carries the OS-assigned port, per RFC 8252 section 7.3. CallbackPort 0 still means the 8765 default. The loopback tests use the ephemeral port, ending the suite failing whenever something on the machine holds 8765 (which disrupted the #43 review run).

## v0.22.0 (2026-09-07)


- feat(a2a): speak A2A protocol 1.0 by default
- ECO-161 Go leg, after typescript-sdk #173. DelegationClient sends 1.0-generation requests by default (SendMessage, A2A-Version: 1.0, ROLE_USER roles, untagged text parts) instead of the hand-built 0.3 envelope, so invoking a keycardai-a2a (Python) agent no longer returns MethodNotFound. WithProtocolVersion now selects the whole wire generation: ProtocolVersion03 sends a real 0.3 envelope and decodes 0.3 responses back to the same caller-facing types, and any other value is a ConfigurationError instead of being sent verbatim. Result carries Message or Task, since a 1.0 agent may answer SendMessage with a task. The card reader understands supportedInterfaces and prefers the JSONRPC interface matching the client's version.
- BREAKING CHANGE(a2a): RoleUser and RoleAgent constant values changed to the 1.0 spellings, Part no longer carries Kind, Result gains Task with one-of semantics, and 0.3-generation interop requires WithProtocolVersion(ProtocolVersion03).

## v0.21.0 (2026-09-05)


- feat: avoid caching transient metadata errors, limit others
- Implements keycard-sdk-spec #56, metadata failures are not sticky. Token-endpoint discovery on the exchange and client-credentials clients moves from a sync.Once that memoized the first outcome forever (including a cancelled first caller's context error) to a shared resolver: success cached for discovery_ttl (1 hour default), deterministic failures (4xx except 429, issuer mismatch, malformed metadata, missing token_endpoint) remembered for at most negative_ttl (1 minute default, capped by discovery_ttl, 0 disables), transient failures never cached. The shared fetch runs detached from any single caller's cancellation with an internal timeout bound. The JWKS keyring's discovery and key fetches gain the same no-poison property. New typed errors TokenEndpointDiscoveryError and InvalidMetadataError carry their causes for errors.Is/As. Discovered during a transient load failure that permanently wedged an agent until restart.

## v0.20.0 (2026-09-05)


- feat(mcp): expose SubProfile and KeycardAppID on AuthInfo
- AuthInfo carries the two Keycard identity claims beside the existing Subject and Issuer, populated from the verified claims' Extra map like the resource claim. Implements the field set from keycard-sdk-spec specs/server-bearer-auth/bearer-token-verification-middleware.md (unit row 4), ruby-sdk #24 as the conforming reference. Both claims are zero-value strings on tokens from other issuers and never fail verification. Completes the Go half: Subject and Issuer already existed.

## v0.19.0 (2026-09-01)


- feat(oauth): typed OIDC discovery fields and a UserInfo call (#44)
- * feat(oauth): typed OIDC discovery fields and a UserInfo call
- Adds the OIDC discovery fields to AuthorizationServerMetadata and FetchUserInfo, which sends the access token to the discovered userinfo_endpoint and returns the claims document.
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * docs: colons for em dashes across the README
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry-Osakwe <larryosak@gmail.com>
- ci: read the SDK release app id from a variable (#40)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
- ci: use the SDK release app for version bumps (#39)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## v0.18.1 (2026-07-28)


- fix(mcp): example audience binding, CI matrix refresh, x/sync bump (#37)
- * fix(mcp): bind the hello-world-server example verifier to its resource audience
- Without oauth.WithAudiences, the front-door example accepts any token
the zone minted for any resource server as long as scopes match.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * ci: test the go.mod floor and current stable instead of two EOL versions
- The 1.22 leg auto-upgraded via GOTOOLCHAIN and silently tested 1.23
twice; the matrix now covers the declared 1.23 floor and 1.25.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * build: bump golang.org/x/sync to v0.16.0
- Newest release that keeps the go 1.23 directive; v0.17.0+ requires
go 1.24+ and bumping the module floor is a separate decision.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * docs(mcp): warn that SERVER_URL must match the request-derived resource origin
- The metadata handler advertises requestScheme://host as the resource
while the audience check enforces the static SERVER_URL; they agree
only when the env var equals the origin clients reach, and a proxy
that drops X-Forwarded-Proto downgrades the advertised scheme.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Fable 5 <noreply@anthropic.com>

## v0.18.0 (2026-07-21)


- feat(mcp): Go MCP integration (context exports, official + mark3labs examples) (#36)
- * feat(mcp): export AuthInfoFromContext and AccessContextFromContext
- MCP framework tool handlers receive a context derived from the inbound
HTTP request, not the *http.Request itself, so the FromRequest accessors
were unreachable from them. The new context accessors expose the same
values; the FromRequest variants now delegate to them.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * feat(mcp): example serving MCP with the official modelcontextprotocol/go-sdk
- A ~25 line adapter feeds the Keycard verifier into the official SDK's
auth.TokenVerifier seam. Verification runs per HTTP request, AuthInfo
rides to tool handlers in TokenInfo.Extra via req.Extra.TokenInfo, and
setting UserID activates the transport's session-hijack binding. The
example lives in its own module so the root module stays free of MCP
framework dependencies.
- The test asserts AuthInfo freshness across a token rotation within one
session, and that a different user's token is rejected on that session.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * feat(mcp): example serving MCP with mark3labs/mcp-go
- Keycard's RequireBearerAuth wraps the mark3labs streamable server
directly. mark3labs derives each tool handler's context from the
inbound HTTP request, so handlers read the caller's auth with
AuthInfoFromContext and it is always the auth for the call in flight.
Own module, keeping MCP framework dependencies out of the root module.
- The test asserts AuthInfo freshness across a token rotation within one
session and that rejected tokens never reach the handler.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * docs: README section on serving MCP with the official go-sdk and mark3labs
- Documents the stateful-context freeze in the official SDK's streamable
transport (session context, not request context, reaches tool handlers)
and the per-call auth.TokenVerifier seam that closes it, plus the
stateless variant. Shows the mark3labs pairing where the handler
context is per-request and AuthInfoFromContext is enough.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * ci: build and test the MCP framework example modules
- The example modules are excluded from the root module's ./... patterns,
so a dedicated matrix job runs build/vet/test in each, on the Go
version each module's go.mod declares. This is where the AuthInfo
freshness integration test against the official go-sdk runs.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * fix(mcp): bind example verifiers to their resource audience
- The MCP examples and README snippets now pass oauth.WithAudiences with
the /mcp resource the metadata handler advertises, so a copy-paste
deployment rejects tokens the zone minted for other resource servers.
The official example's hijack test also asserts the 403 Forbidden
rejection reason instead of any error.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * fix(mcp): advertise resource_metadata in the official example's 401 challenge
- The official SDK's RequireBearerToken only emits resource_metadata in
the WWW-Authenticate header when ResourceMetadataURL is set, and without
it an MCP client that gets a 401 has no pointer to the protected
resource metadata and cannot discover the authorization server.
Keycard's own middleware derives this automatically, which is why the
mark3labs example needs nothing.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * test(mcp): assert the mark3labs 401 challenge advertises resource metadata
- Mirrors the official example's challenge test so CI guards both halves
of the parity claim: Keycard's middleware derives the path-inserted
pointer from the request with no configuration. Also documents the
MCP_SERVER_URL alignment assumption in the official example, since the
challenge pointer and audience derive from the env var while the served
PRM document derives its resource from the request host.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Fable 5 <noreply@anthropic.com>

## v0.17.0 (2026-07-16)


- feat(oauth): move application credentials into the oauth package (#34)
- * feat(oauth): move application credentials into the oauth package
- Moves the credential surface (ApplicationCredential, ClientAuth,
PrepareOptions, MultiZoneCredential, ClientSecret, WebIdentity with its
private key management, WorkloadIdentity with its token sources, and
the credential error types) from mcp into oauth, matching where the
credentials live in keycardai-oauth (Python) and @keycardai/oauth (TS).
- The mcp package re-exports everything as deprecated aliases with
unchanged signatures, so existing imports compile and behave
identically; the pre-existing mcp tests run against the aliases as the
back-compat proof. Tests that reach package internals move to oauth.
WebIdentityCredential gains a ClientID accessor, which AuthProvider
uses instead of the now-cross-package private field. JSONWebTokenSigner
stays in mcp (it depends on the middleware's AuthInfo).
- Part of the Go restructure: the protocol-agnostic-sdk KEP's two-repo
split is superseded by the go-sdk monorepo; this is the package move.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * fix(mcp): point the WebIdentity client-id error at oauth.WithClientID
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * refactor(oauth): keycardError markers on credential errors; keep deprecated EKS surface in mcp
- The moved credential error types now implement the package's
KeycardError marker interface. The deprecated EKS constructor, options,
and error aliases stay in mcp, implemented over oauth's exported
FileTokenSource API, so the oauth package carries no deprecated
surface.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Fable 5 <noreply@anthropic.com>

## v0.16.0 (2026-07-15)


- feat(mcp): WorkloadIdentity credential with pluggable identity token sources (#31)
- * feat(mcp): add WorkloadIdentity credential with pluggable subject token sources
- One generic WorkloadIdentityCredential owns the exchange contract
(jwt-bearer client assertion, no Basic auth, fresh fetch per exchange,
no caching). A one-method SubjectTokenSource interface is the only
per-platform code: FileTokenSource (EKS, AKS, Kubernetes projected
tokens), GCPMetadataTokenSource (GKE, GCE, Cloud Run), and
SubjectTokenFunc for custom fetches.
- NewEKSWorkloadIdentity and its option types become deprecated aliases
over FileTokenSource with unchanged signatures and EKS-only env
discovery. EKS error types become deprecated aliases of the new
WorkloadIdentity{Configuration,Runtime}Error, which carry a Source
identifier and preserve causes via Err and Unwrap.
- Implements the workload-identity spec (keycard-sdk-spec#39). ECO-109.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * feat(mcp): add FlyTokenSource; address review findings
- Adds FlyTokenSource (POST /v1/tokens/oidc over the /.fly/api Unix
socket, audience in the JSON body), completing the spec's v1 source
set now that the standalone Fly credential PR is closed.
- Review fixes: README documents WorkloadIdentity and deprecates
EKSWorkloadIdentity; WithGCPHTTPClient dropped (unspecced surface);
source identifier constants exported for error branching; the custom
source doc describes when the identifier applies; NewWorkloadIdentity
rejects a nil SubjectTokenFunc at construction.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * feat(mcp): accept an optional client id on WorkloadIdentity
- Adds WithWorkloadClientID and a ClientID field on TokenExchangeRequest,
sent as the client_id form parameter alongside the client assertion.
Token-federation application credentials are resolved by this ID;
legacy token credentials are resolved by the assertion's subject and
do not need it. Tracks KEP 108.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * refactor(mcp): rename SubjectTokenSource to IdentityTokenSource
- The source returns the platform-issued OIDC identity token, which the
credential attaches as the client assertion. Naming it a subject token
collided with TokenExchangeRequest.SubjectToken, which carries the
inbound user token on the RFC 8693 exchange.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Fable 5 <noreply@anthropic.com>

## v0.15.0 (2026-07-15)


- feat(policy): content-addressed policy bundle package (#35)
- * feat(policy): add policy bundle package with tar+gzip codec
- Adds github.com/keycardai/go-sdk/policy — a pure format layer for
Keycard policy bundles (Cedar schema + policy set + manifest). Includes
a deterministic tar+gzip codec, decompression-bomb protection, and a
JCS-canonical manifest digest (RFC 8785) for content-addressed ETags.
- Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>
- * feat(policy): VFS-backed bundle API — MediaType, LoadBundle, Unload, Validate
- Adds a fully VFS-backed bundle API to the policy package: type MediaType, DecodeBundle, Bundle.Encode, LoadBundle (fs.FS), Bundle.Unload (WriteFS), Bundle.Validate (cedar-go), in-memory VFS, OsDirFS, error sentinels, and testdata golden directory. Bumps go to 1.23.0 and adds cedar-go v1.5.2 and gowebpki/jcs v1.0.1 as direct deps.
- Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>
- * refactor(policy): add Bundle.Digest and share buildManifest across codec paths
- Bundle.Digest computes the attestable identity from a bundle's actual Schema
and Policies bytes (recomputing SHAs), rather than trusting the SHAs a caller
pre-populated on the manifest — the same identity Encode would produce. This
lets consumers that hold a Bundle (e.g. svc-pdp building a response bundle)
stop replicating the package's content hashing just to feed Manifest.Digest.
- Also extract the shared manifest construction (buildManifest) and the policy-ref
sort (sortPolicyRefs), which Encode, Unload, Digest, Decode, and LoadBundle
previously duplicated inline.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * feat(policy): add Bundle.PolicySet to parse policies into a cedar-go PolicySet
- Exposes the bundle's policies as a parsed, evaluable cedar-go PolicySet, so
consumers (e.g. a CLI evaluating a fetched bundle) don't reimplement the
concatenate-and-parse step. This is the first cedar-go type in the package's
public API — a deliberate choice to make the policy package the home for
bundle-to-Cedar operations.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * docs(policy): update package doc for the current API surface
- Fix the dangling reference to the now-unexported TarGZipCodec and document the
MediaType codec selection, LoadBundle/Unload filesystem expansion, Bundle.Digest
attestation, and the cedar-go-backed Validate/PolicySet operations.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Sonnet 4.6 <noreply@anthropic.com>

## v0.14.1 (2026-07-13)


- fix: mark v0.14.0 as retracted (#33)
- v0.14.0 was reverted (#32) because the policy bundle package was
removed. Retract the tag so consumers are warned not to use it.
- Co-authored-by: Claude Sonnet 4.6 <noreply@anthropic.com>

## v0.14.0 (2026-07-13)


- revert: undo policy bundle package and credentials-go 0.14.0 bump (#32)
- Reverts:
- feat(policy): add policy bundle package with tar+gzip codec (14b9500)
- bump: credentials-go 0.13.1 → 0.14.0 (11f125c)
- Co-authored-by: Claude Sonnet 4.6 <noreply@anthropic.com>
- feat(policy): add policy bundle package with tar+gzip codec
- Adds github.com/keycardai/go-sdk/policy — a pure format layer for
Keycard policy bundles (Cedar schema + policy set + manifest). Includes
a deterministic tar+gzip codec, decompression-bomb protection, and a
JCS-canonical manifest digest (RFC 8785) for content-addressed ETags.
- Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>

## v0.13.1 (2026-07-08)


- fix: allow for non-actor impersonation (#29)
- * fix: allow for non-actor impersonation
- * fix: remove actor_token

## v0.13.0 (2026-06-30)


- feat(mcp)!: tighten WebIdentity assertion + storage; add seed AccessContext (ECO-94) (#27)
- * feat(mcp)!: tighten WebIdentity assertion + storage; add seed AccessContext (ECO-94)
- Closes the last two ECO-94 items.
- WebIdentity:
- Add WithClientID: the assertion's iss/sub are the registered OAuth client id, with a
  request-time resource_client_id override. Drop the key-id fallback for iss and the
  iss fallback for aud, per RFC 7523; PrepareTokenExchangeRequest now returns a
  WebIdentityConfigurationError when the client id or token endpoint is missing.
- Default key storage is now ./server_keys, falling back to the legacy ./mcp_keys when
  it exists, matching Python/TS.
- Add WithAudienceConfig to override the assertion audience.
- AccessContext:
- Add NewAccessContextWithTokens, the seed-token constructor present in Python/TS.
- BREAKING CHANGE: a WebIdentity credential now requires a client id (WithClientID or a
request-time resource_client_id) and a token endpoint; it no longer falls back to the
local key id. The default key storage directory is ./server_keys (with ./mcp_keys as a
legacy fallback).
- Aligns with the WebIdentity spec contract (iss=sub=client_id, aud=token_endpoint); where
Python and TS differ on client-id sourcing, this follows the TS model (optional
construction-time client id, request-time override).
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix(mcp): reject a WebIdentity credential without a client id at provider construction
- Addresses the #27 review: the bundled AuthProvider never supplies resource_client_id, so
a WebIdentity credential built without WithClientID would fail every exchange with a
runtime config error. NewAuthProvider now rejects it at construction (matching the
fail-loud principle from #23), and WithClientID's doc states it is required for the
provider flow.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.12.0 (2026-06-30)


- feat(mcp)!: move AccessContext to oauth and add the Grant decorator (ECO-94) (#26)
- * feat(mcp)!: move AccessContext to oauth and add the Grant decorator (ECO-94)
- Moves AccessContext, AccessContextStatus, ErrorDetail, and ResourceAccessError
from mcp to the oauth package (oauth/access_context.go), so the oauth client
surface can return them without importing mcp. The mcp package re-exports all of
them as type aliases, so existing mcp.AccessContext usage keeps compiling.
Matches the Python/TS layout, where AccessContext lives in oauth. Adds
AccessContext.Merge for stacked grants.
- Adds grant-decorator options to AuthProvider.Grant:
- WithUserIdentifier(func(*http.Request) (string, error)): impersonate the
  resolved user (RFC 8693 substitute-user, via oauth.Impersonate) per resource
  instead of exchanging the caller's token; a resolver error fails closed.
- WithRequestScopes(...): scopes requested for each resource's token.
Stacked Grant middlewares now merge into a single AccessContext on the request.
- BREAKING CHANGE: AuthProvider.Grant's signature is now
Grant(resources []string, opts ...GrantOption) (was Grant(resources ...string)),
to carry the options. The two examples are updated.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix(mcp): steer impersonation to the verified subject and align grant merge with TS
- Addresses the #26 review:
- Expose AuthInfo.Subject (the verified sub claim) and steer WithUserIdentifier's
  doc and example to it, so the impersonation subject is derived from the verified
  token, not unverified request data (otherwise an impersonation footgun).
- AccessContext.Merge is now last-wins on the global error, matching the TypeScript
  convention for stacked grants.
- Document that WithRequestScopes is flat: caller scopes win over the credential's,
  and stacking single-resource grants gives per-resource scopes.
- Assert requestScopes reach the impersonation exchange; add AccessContext.Merge tests.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * feat(mcp): support per-resource request scopes (WithRequestScopesByResource)
- Adds WithRequestScopesByResource(map[string][]string) so a single multi-resource
Grant can request different scopes per resource, with WithRequestScopes as the
fallback for resources absent from the map. Closes the per-resource half of the
TypeScript requestScopes surface (string | string[] | Record<resource, scopes>)
rather than leaving it to the stack-single-resource-grants workaround.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- feat(mcp): serve public JWKS at /.well-known/jwks.json (ECO-94) (#25)
- * feat(mcp): serve public JWKS at /.well-known/jwks.json (ECO-94)
- Add a WithPublicJWKS metadata option that serves a JWKS document (e.g. from
WebIdentityCredential.PublicJWKS()) at /.well-known/jwks.json with CORS headers,
so an authorization server can fetch the resource's public keys to verify its
private_key_jwt client assertions. The route is only registered when the option
is set. Completes the oauth-metadata-endpoints item of ECO-94.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix(mcp): advertise jwks_uri in protected-resource metadata
- When WithPublicJWKS is set, the protected-resource metadata now also advertises
the JWKS location via the RFC 9728 jwks_uri field (origin + /.well-known/jwks.json),
so the one option both serves and advertises the JWKS, matching how Python couples
them. Addresses the #25 review.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.11.0 (2026-06-30)


- feat(mcp)!: validate application credential construction and type EKS runtime errors (ECO-94) (#23)
- * feat(mcp)!: validate application credential construction and type EKS runtime errors (ECO-94)
- NewClientSecret and NewMultiZoneClientSecret now return an error and reject
an empty client_id, client_secret, an empty zone map, or a zone entry missing
its issuer or credentials. They surface ClientSecretConfigurationError instead
of building a credential that fails opaquely during token exchange.
- EKSWorkloadIdentityCredential.PrepareTokenExchangeRequest returns the new
EKSWorkloadIdentityRuntimeError when the token file cannot be read or is empty
at request time, distinct from the construction-time
EKSWorkloadIdentityConfigurationError (e.g. the file is rotated away after the
credential is built).
- BREAKING CHANGE: NewClientSecret and NewMultiZoneClientSecret now return
(*ClientSecretCredential, error). Callers must handle the returned error.
- WebIdentity construction tightening (client_id + token_endpoint requirement,
storage-dir default change, audience_config) is left to a follow-up.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix(mcp): preserve the read cause in EKS workload-identity errors
- EKSWorkloadIdentityRuntimeError and EKSWorkloadIdentityConfigurationError now
carry an Err field and Unwrap(), storing the os.ReadFile cause instead of
formatting it away with %v. This restores errors.Is(err, os.ErrNotExist) and
errors.Is(err, os.ErrPermission) on a failed token read, which distinguishes a
missing/unmounted token path from a mounted-but-unreadable one. Matches the
Err/Unwrap() convention adopted in the oauth and a2a error types.
- Also document that NewClientSecret uses its inputs verbatim, and assert the
config-vs-runtime error split (and the unwrapped os.ErrNotExist) in the tests.
- Addresses the #23 review.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.10.1 (2026-06-30)


- fix: advertise path-inserted protected-resource metadata and default authorization_servers (ACC-591) (#21)
- * fix: advertise path-inserted protected-resource metadata and default authorization_servers
- RFC 9728 path insertion was not applied on the advertising side: the bearer
challenge and the Protected Resource Metadata both resolved the resource to the
bare origin. A server that binds its token audience to a sub-path endpoint
(e.g. https://host/mcp, the common case) therefore rejected every token, because
the client requested a token for resource=origin, which never matched.
- - middleware: protectedResourceMetadataURL appends the request path, so a resource
  at /mcp advertises .well-known/oauth-protected-resource/mcp.
- metadata: AuthMetadataHandler also serves the path-inserted PRM route and resolves
  `resource` to the origin plus the path after the well-known prefix.
- metadata: emit `authorization_servers: [issuer]` by default. It was omitted unless
  the request carried MCP-Protocol-Version: 2025-03-26, and then set to the origin
  instead of the issuer.
- Fixes ACC-591. Part of ECO-94 (oauth-metadata-endpoints).
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix: address review on path-inserted PRM
- - normalize a trailing slash on the resolved resource so the path-inserted form
  ".../oauth-protected-resource/" maps to the origin, matching an origin-bound
  audience exactly (parity with Python's _create_resource_url rstrip)
- register the path-inserted route as a subtree (".../oauth-protected-resource/")
  rather than a named-but-unused {resourcePath...} wildcard; the handler derives
  the resource from r.URL.Path for both routes
- add tests for the two newly-covered branches: authorization_servers omitted when
  no issuer is configured, the trailing-slash resource normalization, and the
  root-path bare challenge
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix(mcp): document that an issuer is effectively required for AuthMetadataHandler
- Without WithIssuer the protected-resource metadata advertises no
authorization_servers and the authorization-server proxy route is not
registered, so clients cannot discover the authorization server. Note this on
the handler. Addresses #21 review.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.10.0 (2026-06-30)


- feat(a2a): add agent-to-agent delegation client (ECO-95) (#24)
- * feat(a2a): add agent-to-agent delegation client (ECO-95)
- Adds the a2a package implementing Keycard's agent-to-agent delegation
contract: discover a target agent's card, exchange the inbound user token
for one scoped to the target (RFC 8693, authenticated with the calling
agent's own credential), and invoke the target's JSON-RPC endpoint with the
exchanged token. The user remains the subject at each hop; the authorization
server records the calling agent in the token's act chain. This mirrors the
Python (keycardai-a2a) and TypeScript (@keycardai/a2a) delegation surface.
- - ServiceDiscovery: agent-card discovery at /.well-known/agent-card.json
  with a TTL cache (default 15 minutes) and on-demand refresh; validates that
  the card carries a name.
- DelegationClient.Invoke: discover, exchange, invoke. Surfaces discovery,
  exchange (OAuth), and JSON-RPC invocation failures as distinct error types,
  and does not invoke the target when the exchange fails.
- Conformance tests for the spec's five Testing cases, a runnable example
  (examples/a2a), and a go test-verified godoc example.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix(a2a): per-call invoke timeout, route discovery via the client, reject empty results
- Addresses the #24 review:
- WithInvokeTimeout bounds a whole Invoke (discovery, exchange, invocation) via the
  context, independent of any HTTP client timeout, so it still applies when a caller
  supplies an http.Client with no Timeout. Restores parity with the TS per-invoke timeout.
- A caller-supplied WithHTTPClient now also governs agent-card discovery unless an
  explicit ServiceDiscovery is provided.
- ServiceDiscovery deduplicates concurrent first-time lookups with singleflight, matching
  the oauth keyring.
- A JSON-RPC result carrying no message is now an InvocationError rather than a silent
  empty success.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.9.0 (2026-06-30)


- feat: oauth conformance polish - discovery/token-exchange/jwks/error-model (ECO-94) (#22)
- * feat: oauth conformance polish (discovery, token-exchange, jwks, error model)
- Aligns the oauth package with the spec divergence tables (ECO-94):
- - discovery: validate the response issuer matches the requested issuer
  (RFC 8414 section 3.3, trailing slash ignored) via a typed IssuerMismatchError,
  and preserve unknown fields on AuthorizationServerMetadata.Extra.
- token-exchange: add TokenResponse.IDToken; default token_type to "Bearer"
  (RFC 6750). Client-credentials and authorization-code inherit via the shared
  deserializeTokenResponse.
- jwks keyring: bound the key cache (WithMaxKeyCacheSize, default 256) with
  overflow eviction; return typed JWKSDiscoveryError / JWKSUriValidationError /
  JWKSFetchError / JWKSKeyNotFoundError instead of generic errors.
- error model: add the KeycardError marker interface (errors.As discrimination)
  and a single parseOAuthErrorResponse helper, replacing the RFC 6749 error
  parsing duplicated across token-exchange, client-credentials, authorization-code,
  and registration.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix(oauth): preserve error cause in JWKS errors and trim issuer on both sides
- JWKSDiscoveryError and JWKSFetchError now carry the underlying cause via an
Err field and Unwrap(), instead of formatting it away with %v. This restores
errors.Is (e.g. context.DeadlineExceeded on a JWKS fetch timeout) and
errors.As to a nested *IssuerMismatchError through the keyring to discovery
path, matching the typed-error model the rest of this PR builds.
- Also trim the trailing slash on both sides of the discovery issuer comparison
so it no longer depends on the top-of-function normalization, and add a
reflection test guarding knownASMetadataFields against drift from the struct's
json tags.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * refactor(oauth): align jwt.go struct tags via gofmt
- Pre-existing gofmt drift in JWTClaims struct-tag alignment, cleaned up so the
oauth package is gofmt-clean.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.8.0 (2026-06-29)


- feat!: add multi-zone support to the auth provider (ECO-93) (#17)
- * feat!: add multi-zone support to the auth provider
- Implements the multi-zone-support spec: one AuthProvider instance can
serve many Keycard zones, routing each request by the token's issuer.
- - NewMultiZoneClientSecret(map[issuer]ClientAuth): a self-describing,
  zone-keyed credential. ApplicationCredential.Auth now takes the zone
  issuer and resolves per-zone credentials (assertion-based credentials
  ignore it; an unknown zone returns nil, fail-closed).
- AuthProvider detects multi-zone from the credential and keeps a
  per-zone TokenExchangeClient, so discovery/client caches are
  zone-scoped. Grant routes the exchange to AuthInfo.Issuer;
  ExchangeTokensForZone selects a zone explicitly. An unresolved or
  unconfigured zone fails closed with a global AccessContext error.
- Inbound: AuthInfo gains Issuer (the verified iss);
  NewMultiZoneTokenVerifier trusts several zones and resolves each
  token's key from its own zone's JWKS (the Phase 1 multi-issuer
  verifier already isolates keys per issuer).
- Zone resolution is the verified token's iss; the spec calls the
resolution layer an intended per-framework idiom, so a pluggable
request-based resolver can be added later if a customer needs one.
- Tests cover the spec's six unit cases: per-zone credential resolution,
issuer-routed exchange, no cross-zone leakage, fail-closed on
unresolved/unknown zones, and an end-to-end Grant routed by the token
issuer.
- BREAKING CHANGE: ApplicationCredential.Auth() becomes
Auth(issuer string). Custom credential implementations must update the
method signature.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * refactor: address multi-zone review on the auth provider
- - Collapse the separate `zones` set and `clients` cache into one zone-keyed
  map: a key's presence marks a configured zone, its value is the lazily
  created client (nil until first use).
- Fix clientForZone returning the nil placeholder on first use (it now treats
  present-but-nil as "create"), the bug surfaced by the combined map.
- resolveZone takes the mutex for its membership read, since clients is now
  mutated under the lock by clientForZone.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * refactor: do not mint a client for an unconfigured zone
- clientForZone created a token-exchange client even when the zone was absent from
the map (not configured). It now returns nil for an unknown zone and only builds
a client for a configured one (present, created lazily on first use). The exchange
flow already resolves the zone first; it now also fails closed if the client is nil.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.7.0 (2026-06-29)


- ci: match scoped commits in the cz changelog pattern (#20)
- The customize changelog_pattern lacked a scope group, so a scoped subject such
as "feat(oauth): ..." did not match. bump.py gates on `cz changelog --dry-run`,
which therefore reported no unreleased changes and skipped the release: the
impersonation feat (#12) merged but never cut a version. Add the optional
(\(.+\))? scope group so scoped conventional commits are recognized.
- Verified with cz against current main: `cz changelog --dry-run` now lists the
unreleased feat(oauth) commit, and `cz bump --dry-run` reports
0.6.0 -> 0.7.0 (MINOR). Unscoped commits still match; chore still does not.
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- feat(oauth): implement user impersonation via substitute-user token exchange (ECO-92) (#12)
- * feat(oauth): implement user impersonation via substitute-user token exchange
- Add TokenExchangeClient.Impersonate per
specs/delegated-access/impersonation.md. Mints the actor token from the
client's application credential via a client_credentials grant, then
performs an RFC 8693 exchange with an unsigned substitute-user subject
token carrying the target user identifier.
- - ImpersonateRequest: UserIdentifier (req), Resource (opt), Scopes (opt)
- buildSubstituteUserToken + SubstituteUserTokenType vendor URN
- Tests cover the spec unit-test table
- * docs(oauth): add runnable impersonation example
- Adds a background-agent example demonstrating user impersonation via
token exchange (oauth.TokenExchangeClient.Impersonate), matching the
Impersonation spec. Configured via environment variables; run with
`go run ./examples/impersonation`.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix(oauth): require resource for impersonation and reuse the client-credentials grant
- Two follow-ups to align Impersonate with the spec and reduce duplication:
- - Require ImpersonateRequest.Resource. The impersonation spec marks resource
  as required (unit-test row 4: "resource omitted -> client-side validation
  error"); validate it before any network call, alongside UserIdentifier.
- Mint the actor token by reusing the existing ClientCredentialsClient instead
  of a hand-rolled client_credentials POST. TokenExchangeClient now lazily
  builds and caches a ClientCredentialsClient sharing its issuer, credentials,
  and HTTP client, so the grant logic and its error handling live in one place
  and the actor-token endpoint is discovered once.
- Tests updated: the two OAuth-error cases now pass a resource so they reach the
exchange, and the former resource-optional test is replaced by one asserting
local rejection when resource is missing.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
Co-authored-by: Larry-Osakwe <larryosak@gmail.com>

## v0.6.0 (2026-06-29)


- feat: add dynamic client registration (#16)
- Implements the dynamic-client-registration spec (RFC 7591) in the oauth
package. Go previously parsed registration_endpoint during discovery but
had no call that posted to it.
- - RegisterClient(ctx, issuer, req, opts...) discovers the registration
  endpoint and POSTs the client metadata as JSON.
- RegistrationRequest models the RFC 7591 §2 metadata (all optional,
  RFC-minimal: only set fields are sent) with an AdditionalMetadata bag
  merged into the body; named fields win on conflict.
- RegistrationResponse parses client_id (required), client_secret,
  issuance/expiry timestamps, and the registration management
  token/URI, preserving the full raw body for AS-specific fields.
- WithInitialAccessToken authenticates the request with a Bearer initial
  access token (RFC 7591 §3.1); a structured 4xx error body surfaces as
  a typed *OAuthError, otherwise as an *HTTPError.
- Tests cover body merging (named over vendor keys, RFC-minimal omission),
response parsing, the missing-client_id error, the typed OAuth error,
and the initial-access-token header.
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.5.0 (2026-06-29)


- feat: add authorization-code-with-PKCE flow (ECO-90) (#15)
- * feat: add authorization-code-with-PKCE flow
- Implements the authorization-code-pkce spec in the oauth package, the
user-facing login primitive the Go SDK was missing entirely.
- - PKCE primitives: GenerateCodeVerifier (128-char, RFC 7636 §4.1),
  GenerateCodeChallenge (S256 / plain), GeneratePKCEPair.
- Building blocks: BuildAuthorizeURL and ExchangeAuthorizationCode
  (public client sends client_id in the body; confidential client uses
  HTTP Basic and omits it), reusing discovery and the shared token
  response shape.
- High-level Authenticate / AuthenticateFromChallenge: generate a PKCE
  pair and CSRF state, open the browser, run an RFC 8252 loopback server
  (default port 8765, 300s timeout), validate state, and exchange the
  code. ResolveIssuerFromChallenge resolves the issuer from an RFC 9728
  WWW-Authenticate challenge. Browser launch uses exec.Command (no
  shell) and is overridable for tests.
- Tests cover the PKCE primitives (incl. the RFC 7636 known-answer
vector), the authorize-URL builder, public/confidential code exchange,
OAuth error responses, the full loopback flow in-process via an injected
browser opener, CSRF state-mismatch rejection, and challenge-driven
issuer resolution.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * fix: ignore non-GET requests to the loopback callback
- The loopback callback handler processed any HTTP method, so a stray
non-GET request (an OPTIONS probe, a scanner) with no query would fall
through to the missing-code branch and push an error to the one-shot
result channel, aborting the login before the real GET redirect arrived.
Guard the method: non-GET now returns 405 and is ignored, so only the
browser's GET redirect completes the flow.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- * test: add runnable Example functions for PKCE primitives
- ExampleGenerateCodeChallenge and ExampleBuildAuthorizeURL are Go testable
examples: `go test` runs them and verifies their output, so the PKCE
primitives are proven-to-run in CI without needing a live zone. They
also render as usage docs on pkg.go.dev.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.4.0 (2026-06-24)


- ci: push version bumps with the GH_REPO_ACCESS app token
- The "Merge to Main" bump job pushed the version-bump commit with the
default GITHUB_TOKEN, which cannot push to main: the org ruleset
requires changes via PR, so the push is rejected (GH013) and the job
fails on every releasable merge (e.g. #13, #14).
- Switch to the GH_REPO_ACCESS GitHub App token via
actions/create-github-app-token@v2, fed into checkout — the same token
python-sdk and typescript-sdk use to push releases. bump.py already sets
its own git identity, so only the token wiring changes.
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- test: prove bearer middleware enforces issuer and audience binding
- Drives real signed JWTs through RequireBearerAuth with a hardened
verifier, covering the bearer-token-verification-middleware conformance
cases: a valid token populates client_id / scopes / resource / expiry;
an untrusted issuer and a token issued for a different audience are
rejected with 401 invalid_token; a non-bearer scheme returns 401; and a
nil verifier panics at construction (an auth boundary with no verifier
is a programming error caught at startup, not a runtime condition).
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>
- feat!: enforce RFC 9068 claims and issuer/audience allowlists in JWT verifier
- Aligns the Go JWT verifier with the jwt-signing-and-verification spec
contract. The verify surface is fail-closed: algorithm and issuer are
checked against allowlists before any key resolution or network I/O, so
a token carrying an attacker-controlled iss cannot drive key lookup to
an untrusted endpoint.
- - NewJWTVerifier requires a trusted-issuer allowlist and returns a
  ConfigurationError on empty issuers or an unsupported algorithm.
- Adds WithAudiences and WithAlgorithms (default ["RS256"], "none"
  always rejected) alongside WithVerifierLeeway.
- Verify enforces the full RFC 9068 §2.2 required-claim set
  (iss, sub, aud, exp, iat, client_id), a present kid, and audience
  intersection when audiences are configured, matching Python and TS.
- The mcp bearer surface follows the spec's intended Go idiom of a
verifier-first middleware:
- - RequireBearerAuth takes the verifier as a required positional
  argument; trusted issuers and audience live on the verifier, not the
  middleware, so there is no second "issuer" concept and no internal
  construction that could fail silently.
- NewJWTOAuthTokenVerifier threads the issuer allowlist and forwards the
  oauth verifier options; NewZoneTokenVerifier is the single-zone
  convenience that builds the JWKS keyring for you.
- BREAKING CHANGE: NewJWTVerifier(keyring) becomes
NewJWTVerifier(keyring, issuers, opts...) (*JWTVerifier, error);
NewJWTOAuthTokenVerifier(keyring) becomes
NewJWTOAuthTokenVerifier(keyring, issuers, opts...) (*JWTOAuthTokenVerifier, error);
and RequireBearerAuth(opts...) becomes RequireBearerAuth(verifier, opts...)
(the WithVerifier option is removed).
- Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>

## v0.3.0 (2026-04-26)


- feat: add ClientCredentialsClient for autonomous workload access
- Add oauth.ClientCredentialsClient alongside TokenExchangeClient to
support RFC 6749 Section 4.4 client_credentials grants. This enables
workloads to authenticate directly (e.g., via OIDC workload identity)
and retrieve Vault-managed credentials without a subject_token.
- Follows the same patterns as TokenExchangeClient:
- Lazy metadata discovery via sync.Once
- Functional option configuration
- Shared deserializeTokenResponse for response parsing
- OAuthError for structured error handling
- Co-Authored-By: Claude Opus 4.6 (1M context) <noreply@anthropic.com>

## v0.2.0 (2026-04-01)


- ci: add commitizen for automated version bumping
- Set up commitizen for automatic version management with conventional
commits. On merge to main, detect unreleased changes and auto-bump
version with changelog generation and v-prefixed tags.
- - Add .cz.toml config with v${version} tag format
- Add scripts/bump.py for version bumping with push retry logic
- Add main.yml workflow for auto-bump on merge
- Add commit validation to CI for pull requests
- Co-Authored-By: Claude Opus 4.6 (1M context) <noreply@anthropic.com>
- feat!: detailed error reporting for token exchange failures
- Port structured error reporting from Python SDK (keycardai/python-sdk#80).
- OAuth layer:
- Token exchange HTTP errors now return *OAuthError with ErrorCode,
  Message (error_description), and ErrorURI instead of fmt.Errorf
- Added test for non-JSON error responses
- MCP layer:
- ErrorDetail: rename Error field to Message, add Code and Description
  fields for structured OAuth error info
- GetErrors() named return: resourceErrors → resources
- ExchangeTokens uses errors.As to extract OAuthError fields into
  ErrorDetail, or RawError from generic errors
- BREAKING CHANGE: ErrorDetail.Error renamed to ErrorDetail.Message
(JSON key: "error" → "message"), new Code/Description fields added
- Refs: AGE-58
- Co-Authored-By: Claude Opus 4.6 (1M context) <noreply@anthropic.com>
