// Package oauth provides pure OAuth 2.0 primitives for the Keycard SDK.
//
// This package has no MCP dependency and can be used standalone. It provides:
//
//   - JWT signing and verification ([JWTSigner], [JWTVerifier])
//   - JWKS key discovery and algorithm-bound key resolution ([JWKSOAuthKeyring])
//   - RFC 8693 token exchange ([TokenExchangeClient])
//   - RFC 8628 device authorization grant ([DeviceAuthorizationClient])
//   - Refresh token redemption ([RefreshAuthorization])
//   - RFC 7009 token revocation ([RevokeToken])
//   - RFC 7662 token introspection ([IntrospectToken])
//   - OAuth authorization server metadata discovery ([FetchAuthorizationServerMetadata])
//   - Application credentials ([ClientSecretCredential], [WebIdentityCredential],
//     [WorkloadIdentityCredential] with pluggable [IdentityTokenSource] implementations)
//   - Resource tokens from the local Keycard agent with no application credential
//     ([AgentTokenSource], [ResourceTransport])
//   - Custom error types for OAuth error handling
package oauth
