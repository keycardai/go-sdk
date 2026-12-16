# Keycard Go SDK

[![GoDoc](https://pkg.go.dev/badge/github.com/keycardai/go-sdk.svg)](https://pkg.go.dev/github.com/keycardai/go-sdk)

Go SDK for [Keycard](https://keycard.cloud): OAuth 2.0 and MCP authentication.

## Installation

Go 1.26 or newer is required. CI tests on Go 1.26 and 1.27.

```bash
go get github.com/keycardai/go-sdk
```

Import the sub-package you need:

```go
import "github.com/keycardai/go-sdk/oauth"  // Pure OAuth 2.0 primitives
import "github.com/keycardai/go-sdk/mcp"    // MCP-specific OAuth integration
import "github.com/keycardai/go-sdk/a2a"    // Agent-to-agent delegation
```

## Packages

### `oauth`: Pure OAuth 2.0 Primitives

No MCP dependency. Use standalone for JWT operations, JWKS key discovery, token exchange, and OAuth metadata discovery.

- **JWT signing/verification**: `JWTSigner`, `JWTVerifier`
- **JWKS keyring**: `JWKSOAuthKeyring` caches discovered URIs and key sets, resolves keys by issuer, key ID, and algorithm, and deduplicates concurrent fetches.
- **Token exchange**: `TokenExchangeClient` (RFC 8693)
- **Client credentials grant**: `ClientCredentialsClient` (RFC 6749) accepts `WithCCCredential` or the `WithCCBasicAuth` shorthand
- **Discovery**: `FetchAuthorizationServerMetadata` (RFC 8414), including OIDC UserInfo and end-session endpoints, the device authorization endpoint (RFC 8628), and the revocation endpoint and its supported client authentication methods (RFC 7009). Use `RevocationEndpoint` and `RevocationEndpointAuthMethodsSupported` on `AuthorizationServerMetadata`; their corresponding JSON keys are not in `Extra`.
- **Device authorization grant**: `DeviceAuthorizationClient` (RFC 8628) for processes with no browser; see [`examples/device-authorization`](examples/device-authorization)
- **Refresh**: `RefreshAuthorization` redeems a refresh token as a public client, a confidential client, or with a credential, optionally narrowed to some resources or scopes
- **Revocation**: `RevokeToken` sends a token to the issuer's advertised revocation endpoint (RFC 7009). Revoking a Keycard refresh token revokes its session.
- **Introspection**: `IntrospectToken` checks a token at the issuer's advertised endpoint (RFC 7662) with a confidential client credential. The result reports whether the token is active and includes its claims when active. Discovery exposes `IntrospectionEndpoint` and `IntrospectionEndpointAuthMethodsSupported` on `AuthorizationServerMetadata`.
- **UserInfo**: `FetchUserInfo` for the signed-in user's identity claims (OIDC Core 1.0 §5.3)
- **Application credentials**: `ClientSecret`, `WebIdentity` (RFC 7523), `WorkloadIdentity` (platform OIDC tokens via pluggable sources); multi-zone via `NewMultiZoneClientSecret`. Each implements `ClientAuthenticator` for requests other than token exchange.
- **Local agent tokens**: `AgentTokenSource` obtains a token for a resource from the Keycard agent on the same machine (`keycard run` or `keycard agent start`), with no application credential; `ResourceTransport` and `NewResourceClient` attach it to each request to the resource's origin. See `examples/local-agent-token-source`.

Authorization server issuers and endpoints must use HTTPS. HTTP is allowed for
`localhost`, IPv4 addresses in `127.0.0.0/8`, and IPv6 loopback `::1`.
An insecure issuer or endpoint returns an `*oauth.ConfigurationError` before
the SDK sends a request to it or opens it in the browser.

JWT verification defaults to `RS256`. Use `oauth.WithAlgorithms` to opt in to
`ES256`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`. ML-DSA verification uses
Go's native implementation, available in Go 1.27 or later except when built
against the frozen FIPS 140-3 Go Cryptographic Module v1.0.0. On an unsupported
build, allowing an ML-DSA algorithm returns an `*oauth.ConfigurationError` when
constructing the verifier.

Custom `oauth.OAuthKeyring` implementations receive the JWT header algorithm in
`Key(ctx, issuer, kid, alg)` and must return the native public key for that algorithm.

### `mcp`: MCP OAuth Integration

Builds on `oauth` to provide server-side and client-side MCP authentication.

- **Bearer auth middleware**: `ResourceBinding.BearerAuth` (standard `net/http` middleware), bound to a configured resource identifier
- **Token exchange orchestration**: `AuthProvider`, `AccessContext`; the `Grant` decorator with `WithUserIdentifier` (impersonation) and `WithRequestScopes`
- **Metadata endpoints**: `ResourceBinding.MetadataHandler` (`.well-known` endpoints, including `WithPublicJWKS`)

Application credentials moved to the `oauth` package; `mcp` re-exports them as deprecated aliases, so existing imports keep working.

### `a2a`: Agent-to-Agent Delegation

One agent calling another on the user's behalf: discover the target agent's card, exchange the user's token for one scoped to the target (RFC 8693), and invoke its JSON-RPC endpoint. Speaks A2A protocol 1.0 by default (`SendMessage`, `A2A-Version: 1.0`); pass `a2a.WithProtocolVersion(a2a.ProtocolVersion03)` to reach an agent still on the 0.3 generation.

- **Delegation**: `DelegationClient`, `ServiceDiscovery`

Delegation only accepts invocation endpoints on the target's origin by default.
Use `a2a.WithTrustedEndpointOrigins` for trusted gateways on another origin.
An untrusted endpoint returns a non-retryable `a2a.ConfigurationError` before
token exchange.

Default HTTP clients limit decoded peer replies to 64 MiB. Use
`a2a.WithMaxPeerResponseBytes` for delegation or
`a2a.WithDiscoveryMaxPeerResponseBytes` for standalone discovery. Overflow
returns a typed `a2a.ResponseBodyTooLargeError` in the error chain. Neither
option changes the 1 MiB token-exchange limit or caps a supplied HTTP client.

### `spiffe`: SPIFFE JWT-SVID Workload Identity

The optional module is installable with `go get github.com/keycardai/go-sdk/spiffe`.
It is released separately with `spiffe/vX.Y.Z` tags and depends on the core SDK
release that provides `WorkloadIdentityRuntimeError.Transient`.
It uses the official go-spiffe library and keeps gRPC out of the core SDK.

```go
import (
    "github.com/keycardai/go-sdk/oauth"
    "github.com/keycardai/go-sdk/spiffe"
)

// The audience matches the credential's configured audience (the zone URL by default).
source, err := spiffe.NewSpiffeJwtSvidSource("https://your-zone.keycard.cloud")
if err != nil {
    return err
}
defer source.Close()
credential, err := oauth.NewWorkloadIdentity(source, oauth.WithWorkloadClientID("your-credential-id"))
```

The source connects on the first fetch, using the Unix socket in
`SPIFFE_ENDPOINT_SOCKET` or the address passed to `spiffe.WithSocketPath`.
Set `spiffe.WithSpiffeID` if the workload has multiple identities. Without it,
the source uses the first JWT-SVID returned by the agent. The connection
timeout defaults to 10 seconds and `spiffe.WithInitTimeout` overrides it.
Each fetch asks the agent for a JWT-SVID and returns the compact token unchanged.

If [spiffe-helper](https://github.com/spiffe/spiffe-helper) already writes the
JWT-SVID to a file, the existing `oauth.FileTokenSource` works with no new code
or dependency on this module.

## Quick Start

### Protect an endpoint with bearer auth

```go
mux := http.NewServeMux()

binding, err := mcp.NewResourceBinding("https://your-zone.keycard.cloud",
    mcp.WithResourceIdentifier("https://api.example.com/api/hello"))
if err != nil {
    log.Fatal(err)
}
mux.Handle("/.well-known/", binding.MetadataHandler(
    mcp.WithScopesSupported([]string{"mcp:tools"}),
))

requireBearer, err := binding.BearerAuth(mcp.WithRequiredScopes("mcp:tools"))
if err != nil {
    log.Fatal(err)
}
protected := requireBearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    info := mcp.AuthInfoFromRequest(r)
    fmt.Fprintf(w, "Hello, %s!", info.ClientID)
}))

mux.Handle("GET /api/hello", protected)
```

The exact identifier drives the token audience, metadata document and challenge.
See [resource binding modes and routing](mcp/README.md#resource-binding) for
mounted handlers, multi-zone servers and verifier-only modes.

### Delegated access via token exchange

```go
cred, _ := oauth.NewClientSecret(clientID, clientSecret)
authProvider, _ := mcp.NewAuthProvider(
    mcp.WithZoneURL("https://your-zone.keycard.cloud"),
    mcp.WithApplicationCredential(cred),
)

verifier, _ := mcp.NewZoneTokenVerifier("https://your-zone.keycard.cloud",
    oauth.WithAudiences("https://api.example.com"))

handler := mcp.RequireBearerAuth(
    verifier,
    mcp.WithRequiredScopes("mcp:tools"),
)(authProvider.Grant([]string{"https://api.github.com"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    ac := mcp.AccessContextFromRequest(r)

    // The client sends the token granted for https://api.github.com.
    req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://api.github.com/user", nil)
    if err != nil {
        http.Error(w, err.Error(), http.StatusInternalServerError)
        return
    }
    resp, err := ac.HTTPClient().Do(req)
    if err != nil {
        http.Error(w, err.Error(), http.StatusBadGateway)
        return
    }
    defer resp.Body.Close()
    // ...
})))
```

The zone returns a `Bearer`, `Basic`, `Keycard-API-Key` or `Keycard-Password`
token, depending on the resource. `ac.HTTPClient()` returns an `http.Client`
that finds the granted resource each request URL falls under, and sends that
resource's token where its token type and method say: in an `Authorization`
header, another header, a query parameter or a cookie. A request that is not
under a granted resource goes out without a credential. The client returns an error,
and does not send the request, when the exchange for the resource failed or
the token type is unknown. It refuses a redirect to another origin from a
request that has a credential.

To send through your own `http.RoundTripper`, pass
`oauth.WithBaseTransport(base)` to `ac.HTTPClient`.
`oauth.NewTokenPresentation` returns the headers, query parameters and cookies
for one token without sending anything.

### Standalone token exchange (without middleware)

```go
cred, _ := oauth.NewClientSecret(clientID, clientSecret)
authProvider, _ := mcp.NewAuthProvider(
    mcp.WithZoneURL("https://your-zone.keycard.cloud"),
    mcp.WithApplicationCredential(cred),
)

ac := authProvider.ExchangeTokens(ctx, userBearerToken, "https://api.github.com")
if ac.HasErrors() {
    log.Printf("Exchange failed: %v", ac.GetError())
}

req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
if err != nil {
    return err
}
resp, err := ac.HTTPClient().Do(req)
if err != nil {
    return err
}
defer resp.Body.Close()
```

### Using WebIdentity (private_key_jwt)

```go
webIdentity := oauth.NewWebIdentity(
    oauth.WithClientID("your-client-id"), // required: the assertion's iss/sub
    oauth.WithServerName("my-mcp-server"),
    oauth.WithStorageDir("./server_keys"),
)

authProvider, _ := mcp.NewAuthProvider(
    mcp.WithZoneURL("https://your-zone.keycard.cloud"),
    mcp.WithApplicationCredential(webIdentity),
)
```

## Serving MCP

`RequireBearerAuth` is plain `net/http` middleware and the SDK depends on no MCP framework, so it composes with any framework's HTTP handler. The two common pairings:

### With the official `modelcontextprotocol/go-sdk`

The official SDK's streamable transport freezes the context a stateful session was created with: tool handlers receive the session's context, not the current request's, so auth stored on the request context is only ever the auth from the `initialize` call and goes stale as the client rotates tokens. Feed the Keycard verifier into the official SDK's own `auth.TokenVerifier` seam instead: verification runs on every HTTP request and the result rides to each call in `req.Extra.TokenInfo`:

```go
import (
    "github.com/modelcontextprotocol/go-sdk/auth"
    mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

    keycard "github.com/keycardai/go-sdk/mcp"
    "github.com/keycardai/go-sdk/oauth"
)

// Adapt the Keycard verifier to the official SDK's auth.TokenVerifier seam.
func keycardTokenVerifier(v keycard.TokenVerifier) auth.TokenVerifier {
    return func(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
        info, err := v.VerifyAccessToken(ctx, token)
        if err != nil {
            return nil, fmt.Errorf("%w: %w", auth.ErrInvalidToken, err)
        }
        return &auth.TokenInfo{
            Scopes:     info.Scopes,
            Expiration: time.Unix(info.ExpiresAt, 0),
            // UserID activates the transport's session-hijack binding: every
            // request on a session must present a token for the same user.
            UserID: info.Subject,
            Extra:  map[string]any{"keycard": info},
        }, nil
    }
}

// WithAudiences binds accepted tokens to this resource server; without it,
// any token the zone minted for another resource server also passes.
verifier, _ := keycard.NewZoneTokenVerifier("https://your-zone.keycard.cloud",
    oauth.WithAudiences("https://mcp.example.com/mcp"))

handler := mcpsdk.NewStreamableHTTPHandler(func(*http.Request) *mcpsdk.Server { return server }, nil)
// ResourceMetadataURL puts resource_metadata in the 401 challenge (RFC 9728),
// which is how MCP clients discover the authorization server. Keycard's own
// RequireBearerAuth derives it automatically; this middleware needs it set.
mux.Handle("/mcp", auth.RequireBearerToken(keycardTokenVerifier(verifier), &auth.RequireBearerTokenOptions{
    Scopes:              []string{"mcp:tools"},
    ResourceMetadataURL: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
})(handler))
```

Tool handlers read the auth for the call in flight from the request, never from their context:

```go
func whoami(ctx context.Context, req *mcpsdk.CallToolRequest, _ any) (*mcpsdk.CallToolResult, whoamiOutput, error) {
    info, _ := req.Extra.TokenInfo.Extra["keycard"].(*keycard.AuthInfo)
    // ...
}
```

With `StreamableHTTPOptions{Stateless: true}` each request gets a fresh session and context, so the freeze does not apply: but the `TokenVerifier` seam works identically in both modes and is the recommended wiring for both. Full example: [`examples/mcp-server-official`](examples/mcp-server-official).

### With `mark3labs/mcp-go`

mark3labs derives each tool handler's context from the inbound HTTP request on every call, so Keycard's middleware is the auth layer directly and handlers read auth from their own context:

```go
import (
    "github.com/mark3labs/mcp-go/mcp"
    "github.com/mark3labs/mcp-go/server"

    keycard "github.com/keycardai/go-sdk/mcp"
    "github.com/keycardai/go-sdk/oauth"
)

verifier, _ := keycard.NewZoneTokenVerifier("https://your-zone.keycard.cloud",
    oauth.WithAudiences("https://mcp.example.com/mcp"))

streamable := server.NewStreamableHTTPServer(mcpServer)
mux.Handle("/mcp", keycard.RequireBearerAuth(
    verifier,
    keycard.WithRequiredScopes("mcp:tools"),
)(streamable))

func whoami(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
    info := keycard.AuthInfoFromContext(ctx) // always the auth for this call
    // ...
}
```

Full example: [`examples/mcp-server-mark3labs`](examples/mcp-server-mark3labs).

`WithRequiredScopes` covers scopes every tool on the route needs. For scopes a single tool needs, call `keycard.RequireToolScopes(ctx, "files:write")` or `keycard.MissingToolScopes(ctx, ...)` inside the handler; see [`mcp/README.md`](mcp/README.md#route-level-and-per-tool-scopes) for how each library surfaces the resulting error.

Both examples live in their own Go modules; the root module stays free of MCP framework dependencies.

## Credential Types

| Type               | Auth Method                      | Use Case                                                 |
| ------------------ | -------------------------------- | -------------------------------------------------------- |
| `ClientSecret`     | HTTP Basic Auth                  | Simple deployments with client_id/secret                 |
| `WebIdentity`      | `private_key_jwt` (RFC 7523)     | Zero-secret deployments, auto-generates RSA keys         |
| `WorkloadIdentity` | Platform OIDC token (jwt-bearer) | EKS, AKS, GKE, Cloud Run, Fly Machines, custom sources   |

`WorkloadIdentity` takes a pluggable token source: `FileTokenSource` (projected token files: EKS, AKS, any Kubernetes projected service-account token), `GCPMetadataTokenSource` (GKE, GCE, Cloud Run), `FlyTokenSource` (Fly Machines), or any `IdentityTokenFunc`:

For a v2 token credential, pass its public ID with `WithWorkloadClientID`; it is sent as the `client_id` form parameter alongside the assertion on every grant. Omit it for a deprecated v1 credential. With a client ID, the credential is a keyless confidential client: pass it as `Credential` to `ExchangeAuthorizationCode` or `Authenticate`, with the same ID as `Authenticate`'s `ClientID`.

```go
source, _ := oauth.NewFileTokenSource() // discovers the projected token file from env
credential, _ := oauth.NewWorkloadIdentity(source)
```

`EKSWorkloadIdentity` is deprecated: it is an alias for `WorkloadIdentity` with a `FileTokenSource` limited to EKS env-var discovery. Existing code keeps working; new code should use `NewWorkloadIdentity`.

## Error Handling

The SDK uses Go-idiomatic error types. Use `errors.As` to check specific error types:

```go
token, err := ac.Access("https://api.github.com")
if err != nil {
    var rae *mcp.ResourceAccessError
    if errors.As(err, &rae) {
        // Resource token unavailable
    }
}
```

The `AccessContext` is a non-throwing result container: it never panics. Check status before accessing tokens:

```go
ac := authProvider.ExchangeTokens(ctx, userToken, "res1", "res2")

switch ac.Status() {
case mcp.StatusSuccess:
    // All resources exchanged successfully
case mcp.StatusPartialError:
    // Some resources failed: check individually
case mcp.StatusError:
    // Global error: no resources available
}
```

## Publishing

Go modules are published by pushing git tags:

```bash
git tag v0.1.0
git push origin v0.1.0
```

[pkg.go.dev](https://pkg.go.dev) indexes automatically. To trigger manually:

```bash
GOPROXY=proxy.golang.org go list -m github.com/keycardai/go-sdk@v0.1.0
```

## License

MIT — see [LICENSE](./LICENSE). The Keycard name and logo are trademarks;
[TRADEMARKS.md](./TRADEMARKS.md) states how they may be used.
