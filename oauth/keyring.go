package oauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/keycardai/go-sdk/internal/printed"
)

// OAuthKeyring resolves public keys by issuer, key ID, and JWT algorithm.
// Return the key for alg as a native crypto public key.
type OAuthKeyring interface {
	Key(ctx context.Context, issuer, kid, alg string) (crypto.PublicKey, error)
}

// IdentifiableKey pairs a private key with its metadata.
//
// String, GoString, and LogValue show Key's type only.
type IdentifiableKey struct {
	Key    crypto.PrivateKey
	Issuer string
	KID    string
}

func (k IdentifiableKey) printed() printed.Struct {
	return printed.Struct{Type: "oauth.IdentifiableKey", Fields: []printed.Field{
		{Name: "Key", Key: "key", Value: printed.TypeName(k.Key)},
		{Name: "Issuer", Key: "issuer", Value: k.Issuer},
		{Name: "KID", Key: "kid", Value: k.KID},
	}}
}

// String implements [fmt.Stringer].
func (k IdentifiableKey) String() string { return k.printed().String() }

// GoString implements [fmt.GoStringer].
func (k IdentifiableKey) GoString() string { return k.printed().GoString() }

// LogValue implements [slog.LogValuer].
func (k IdentifiableKey) LogValue() slog.Value { return k.printed().LogValue() }

// PrivateKeyring provides private keys for JWT signing.
type PrivateKeyring interface {
	Key(ctx context.Context, usage string) (IdentifiableKey, error)
}

// PEMPrivateKeyring implements PrivateKeyring using a PEM-encoded private key.
//
// String, GoString, and LogValue show the issuer and key ID, never the key.
type PEMPrivateKeyring struct {
	key    crypto.PrivateKey
	issuer string
	kid    string
}

func (k *PEMPrivateKeyring) printed() printed.Struct {
	return printed.Struct{Type: "oauth.PEMPrivateKeyring", Fields: []printed.Field{
		{Name: "Issuer", Key: "issuer", Value: k.issuer},
		{Name: "KID", Key: "kid", Value: k.kid},
	}}
}

// String implements [fmt.Stringer].
func (k *PEMPrivateKeyring) String() string { return k.printed().String() }

// GoString implements [fmt.GoStringer].
func (k *PEMPrivateKeyring) GoString() string { return k.printed().GoString() }

// LogValue implements [slog.LogValuer].
func (k *PEMPrivateKeyring) LogValue() slog.Value {
	if k == nil {
		return slog.AnyValue(nil)
	}
	return k.printed().LogValue()
}

// NewPEMPrivateKeyring creates a PrivateKeyring from a PEM-encoded private key.
func NewPEMPrivateKeyring(pemData []byte, issuer, kid string) (*PEMPrivateKeyring, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Try PKCS1 for RSA keys
		rsaKey, rsaErr := x509.ParsePKCS1PrivateKey(block.Bytes)
		if rsaErr != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}
		key = rsaKey
	}

	return &PEMPrivateKeyring{key: key, issuer: issuer, kid: kid}, nil
}

// Key returns the private key for the given usage.
func (r *PEMPrivateKeyring) Key(_ context.Context, _ string) (IdentifiableKey, error) {
	return IdentifiableKey{Key: r.key, Issuer: r.issuer, KID: r.kid}, nil
}

// JWKSOAuthKeyringOption configures a JWKSOAuthKeyring.
type JWKSOAuthKeyringOption func(*jwksKeyringConfig)

type jwksKeyringConfig struct {
	keyTTL          time.Duration
	discoveryTTL    time.Duration
	fetchTimeout    time.Duration
	refetchCooldown time.Duration
	maxKeyCache     int
	httpClient      *http.Client
}

// DefaultJWKSRefetchCooldown is the shortest interval between two JWKS fetches for
// one jwks_uri caused by a kid the cached key set does not hold.
const DefaultJWKSRefetchCooldown = 30 * time.Second

// WithKeyTTL sets the TTL for cached public keys. Default: 5 minutes.
func WithKeyTTL(d time.Duration) JWKSOAuthKeyringOption {
	return func(cfg *jwksKeyringConfig) { cfg.keyTTL = d }
}

// WithDiscoveryTTL sets the TTL for cached discovery (issuer → jwks_uri) mappings. Default: 1 hour.
func WithDiscoveryTTL(d time.Duration) JWKSOAuthKeyringOption {
	return func(cfg *jwksKeyringConfig) { cfg.discoveryTTL = d }
}

// WithFetchTimeout sets the timeout for both discovery and JWKS fetch requests. Default: 10 seconds.
func WithFetchTimeout(d time.Duration) JWKSOAuthKeyringOption {
	return func(cfg *jwksKeyringConfig) { cfg.fetchTimeout = d }
}

// WithJWKSRefetchCooldown sets how long the keyring waits before fetching the JWKS
// again for a kid its cached key set does not hold. The checks before the key lookup
// read the unsigned token, so a forged token can name any kid; without a cooldown
// each one costs a fetch from the zone. A key that rotated in is found once the
// cooldown has passed. Zero fetches on every miss. Default: 30 seconds.
func WithJWKSRefetchCooldown(d time.Duration) JWKSOAuthKeyringOption {
	return func(cfg *jwksKeyringConfig) { cfg.refetchCooldown = d }
}

// WithKeyringHTTPClient sets the HTTP client used for JWKS fetches.
func WithKeyringHTTPClient(c *http.Client) JWKSOAuthKeyringOption {
	return func(cfg *jwksKeyringConfig) { cfg.httpClient = c }
}

// WithMaxKeyCacheSize bounds the number of cached public keys. When the cache grows
// past this size an entry is evicted on the next insert (eviction order is unspecified).
// A value <= 0 disables the bound. Default: 256.
func WithMaxKeyCacheSize(n int) JWKSOAuthKeyringOption {
	return func(cfg *jwksKeyringConfig) { cfg.maxKeyCache = n }
}

type cacheEntry[T any] struct {
	value     T
	expiresAt time.Time
}

// jwksSetEntry is the last key set fetched from one jwks_uri.
type jwksSetEntry struct {
	keys      jwksKeys
	fetchedAt time.Time
	expiresAt time.Time
}

type verificationKeyID struct {
	issuer, kid, alg string
}

// JWKSOAuthKeyring implements OAuthKeyring with caches for discovered URIs,
// fetched key sets, and public keys resolved by issuer, kid, and algorithm.
//
// Concurrent requests for the same jwks_uri share one fetch, which runs detached
// from any single caller's cancellation.
type JWKSOAuthKeyring struct {
	cfg jwksKeyringConfig
	now func() time.Time

	mu             sync.Mutex
	generation     uint64
	discoveryCache map[string]cacheEntry[string]
	keyCache       map[verificationKeyID]cacheEntry[crypto.PublicKey]
	jwksCache      map[string]*jwksSetEntry // jwks_uri -> last fetched key set
	discoveryRetry map[string]metadataRetry
	jwksRetry      map[string]metadataRetry

	discoveryGroup singleflight.Group
	jwksGroup      singleflight.Group // keyed by jwks_uri
}

// NewJWKSOAuthKeyring creates a new JWKSOAuthKeyring with optional configuration.
func NewJWKSOAuthKeyring(opts ...JWKSOAuthKeyringOption) *JWKSOAuthKeyring {
	cfg := jwksKeyringConfig{
		keyTTL:          5 * time.Minute,
		discoveryTTL:    1 * time.Hour,
		fetchTimeout:    10 * time.Second,
		refetchCooldown: DefaultJWKSRefetchCooldown,
		maxKeyCache:     256,
		httpClient:      http.DefaultClient,
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	return &JWKSOAuthKeyring{
		cfg:            cfg,
		now:            time.Now,
		discoveryCache: make(map[string]cacheEntry[string]),
		keyCache:       make(map[verificationKeyID]cacheEntry[crypto.PublicKey]),
		jwksCache:      make(map[string]*jwksSetEntry),
		discoveryRetry: make(map[string]metadataRetry),
		jwksRetry:      make(map[string]metadataRetry),
	}
}

// Key resolves a public key by issuer, key ID, and JWT algorithm.
func (k *JWKSOAuthKeyring) Key(ctx context.Context, issuer, kid, alg string) (crypto.PublicKey, error) {
	id := verificationKeyID{issuer, kid, alg}
	k.mu.Lock()
	started := k.generation
	key, found := getCached(k.keyCache, id, k.now())
	k.mu.Unlock()
	if found {
		return key, nil
	}

	// Resolve JWKS URI
	jwksURI, err := k.resolveJWKSURI(ctx, issuer, started)
	if err != nil {
		return nil, err
	}

	// Resolve key
	return k.resolveKey(ctx, jwksURI, id, started)
}

// Invalidate removes cached entries for the given issuer and key ID across all algorithms.
func (k *JWKSOAuthKeyring) Invalidate(issuer, kid string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.generation++
	for id := range k.keyCache {
		if id.issuer == issuer && id.kid == kid {
			delete(k.keyCache, id)
		}
	}
	if uri, ok := k.discoveryCache[issuer]; ok {
		delete(k.jwksCache, uri.value)
		delete(k.jwksRetry, uri.value)
	}
	delete(k.discoveryCache, issuer)
	delete(k.discoveryRetry, issuer)
}

func (k *JWKSOAuthKeyring) resolveJWKSURI(ctx context.Context, issuer string, started uint64) (string, error) {
	// Check discovery cache
	if uri, ok := k.cachedDiscoveryURI(issuer); ok {
		return uri, nil
	}

	result, err := sharedFetch(ctx, &k.discoveryGroup, fmt.Sprintf("%d:%s", started, issuer), k.cfg.fetchTimeout, func(fetchCtx context.Context) (any, error) {
		if uri, ok := k.cachedDiscoveryURI(issuer); ok {
			return uri, nil
		}
		if err := k.retryFailure(k.discoveryRetry, issuer); err != nil {
			return nil, err
		}
		metadata, err := FetchAuthorizationServerMetadata(fetchCtx, issuer,
			WithDiscoveryHTTPClient(k.cfg.httpClient), cachedDiscovery)
		if err != nil {
			return nil, k.recordRetry(k.discoveryRetry, issuer, &JWKSDiscoveryError{
				Message: fmt.Sprintf("discovering JWKS URI for %q", issuer), Err: err,
			}, started)
		}

		if metadata.JWKSURI == "" {
			return nil, &JWKSDiscoveryError{Message: fmt.Sprintf("no JWKS URI available for %q", issuer)}
		}
		if err := checkEndpoint("jwks_uri", metadata.JWKSURI); err != nil {
			return nil, err
		}

		if err := assertSameOrigin(issuer, metadata.JWKSURI); err != nil {
			return nil, err
		}

		k.mu.Lock()
		if k.generation == started {
			delete(k.discoveryRetry, issuer)
			k.discoveryCache[issuer] = cacheEntry[string]{
				value:     metadata.JWKSURI,
				expiresAt: k.now().Add(k.cfg.discoveryTTL),
			}
		}
		k.mu.Unlock()

		return metadata.JWKSURI, nil
	})
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return "", &JWKSDiscoveryError{Message: fmt.Sprintf("discovering JWKS URI for %q", issuer), Err: err}
		}
		return "", err
	}

	return result.(string), nil
}

func (k *JWKSOAuthKeyring) resolveKey(ctx context.Context, jwksURI string, id verificationKeyID, started uint64) (crypto.PublicKey, error) {
	k.mu.Lock()
	set := k.jwksCache[jwksURI]
	if set != nil && !k.now().Before(set.expiresAt) {
		delete(k.jwksCache, jwksURI)
		set = nil
	}
	k.mu.Unlock()
	if set.reusable(id.kid, k.now(), k.cfg.refetchCooldown) {
		return k.selectAndCache(set.keys, id, started)
	}

	result, err := sharedFetch(ctx, &k.jwksGroup, fmt.Sprintf("%d:%s", started, jwksURI), k.cfg.fetchTimeout, func(fetchCtx context.Context) (any, error) {
		// Another caller may have finished fetching after we checked the cache
		// but before we entered singleflight.
		k.mu.Lock()
		latest := k.jwksCache[jwksURI]
		sameGeneration := k.generation == started
		k.mu.Unlock()
		if latest != set && sameGeneration && latest.reusable(id.kid, k.now(), k.cfg.refetchCooldown) {
			return latest.keys, nil
		}

		if err := k.retryFailure(k.jwksRetry, jwksURI); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, jwksURI, nil)
		if err != nil {
			return nil, fmt.Errorf("creating JWKS request: %w", err)
		}

		resp, err := doAuthorizationRequest(k.cfg.httpClient, req)
		if err != nil {
			return nil, k.recordRetry(k.jwksRetry, jwksURI, &JWKSFetchError{
				Message: fmt.Sprintf("fetching JWKS from %q", jwksURI), Err: err,
			}, started)
		}
		defer resp.Body.Close()

		data, err := readMetadataBody(resp)
		if resp.StatusCode != http.StatusOK && !errors.Is(err, ErrResponseBodyTooLarge) {
			status := &metadataHTTPError{
				HTTPError:  &HTTPError{Status: resp.StatusCode},
				retryAfter: resp.Header.Get("Retry-After"),
			}
			return nil, k.recordRetry(k.jwksRetry, jwksURI, &JWKSFetchError{
				Message: fmt.Sprintf("JWKS endpoint %q returned HTTP %d", jwksURI, resp.StatusCode), Err: status,
			}, started)
		}

		if err != nil {
			return nil, k.recordRetry(k.jwksRetry, jwksURI, &JWKSFetchError{
				Message: fmt.Sprintf("reading JWKS from %q", jwksURI), Err: err,
			}, started)
		}

		keys, err := decodeJWKS(data)
		if err != nil {
			return nil, &JWKSFetchError{
				Message: fmt.Sprintf("decoding JWKS from %q", jwksURI), Err: err,
			}
		}

		now := k.now()
		k.mu.Lock()
		if k.generation == started {
			delete(k.jwksRetry, jwksURI)
			k.jwksCache[jwksURI] = &jwksSetEntry{keys: keys, fetchedAt: now, expiresAt: now.Add(k.cfg.keyTTL)}
		}
		k.mu.Unlock()
		return keys, nil
	})
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil, &JWKSFetchError{Message: fmt.Sprintf("fetching JWKS from %q", jwksURI), Err: err}
		}
		return nil, err
	}

	return k.selectAndCache(result.(jwksKeys), id, started)
}

func (set *jwksSetEntry) reusable(kid string, now time.Time, cooldown time.Duration) bool {
	if set == nil || !now.Before(set.expiresAt) {
		return false
	}
	_, present := set.keys[kid]
	return present || now.Sub(set.fetchedAt) < cooldown
}

func (k *JWKSOAuthKeyring) retryFailure(states map[string]metadataRetry, key string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return states[key].failure(k.now())
}

const maxMetadataRetryEntries = 128

func (k *JWKSOAuthKeyring) recordRetry(states map[string]metadataRetry, key string, err error, started uint64) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.generation != started {
		return err
	}
	state := states[key].record(k.now(), err)
	if state.err != nil {
		states[key] = state
		if len(states) > maxMetadataRetryEntries {
			var oldest string
			var recordedAt time.Time
			for other, entry := range states {
				if other != key && (oldest == "" || entry.recordedAt.Before(recordedAt)) {
					oldest, recordedAt = other, entry.recordedAt
				}
			}
			delete(states, oldest)
		}
	}
	return err
}

func (k *JWKSOAuthKeyring) selectAndCache(keys jwksKeys, id verificationKeyID, started uint64) (crypto.PublicKey, error) {
	jwk := keys[id.kid][id.alg]
	if jwk == nil {
		return nil, &JWKSKeyNotFoundError{Message: fmt.Sprintf("key %q not found for issuer %q with algorithm %q", id.kid, id.issuer, id.alg)}
	}
	pubKey, err := importJWK(jwk)
	if err != nil {
		return nil, fmt.Errorf("importing cached JWK %q: %w", id.kid, err)
	}

	k.mu.Lock()
	if k.generation != started {
		k.mu.Unlock()
		return pubKey, nil
	}
	k.keyCache[id] = cacheEntry[crypto.PublicKey]{
		value:     pubKey,
		expiresAt: k.now().Add(k.cfg.keyTTL),
	}
	// Bound the key cache: once over the configured size, evict entries other than
	// the one just inserted. Eviction order is unspecified (the spec permits this).
	for k.cfg.maxKeyCache > 0 && len(k.keyCache) > k.cfg.maxKeyCache {
		evicted := false
		for old := range k.keyCache {
			if old != id {
				delete(k.keyCache, old)
				evicted = true
				break
			}
		}
		if !evicted {
			break
		}
	}
	k.mu.Unlock()
	return pubKey, nil
}

func (k *JWKSOAuthKeyring) cachedDiscoveryURI(issuer string) (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return getCached(k.discoveryCache, issuer, k.now())
}

func getCached[K comparable, V any](cache map[K]cacheEntry[V], key K, now time.Time) (V, bool) {
	entry, ok := cache[key]
	if !ok || !now.Before(entry.expiresAt) {
		delete(cache, key)
		var zero V
		return zero, false
	}
	return entry.value, true
}

// assertSameOrigin validates that the JWKS URI has the same origin as the issuer.
func assertSameOrigin(issuer, jwksURI string) error {
	issuerURL, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("parsing issuer URL: %w", err)
	}
	jwksURL, err := url.Parse(jwksURI)
	if err != nil {
		return fmt.Errorf("parsing JWKS URI: %w", err)
	}

	issuerOrigin := issuerURL.Scheme + "://" + issuerURL.Host
	jwksOrigin := jwksURL.Scheme + "://" + jwksURL.Host

	if issuerOrigin != jwksOrigin {
		return &JWKSUriValidationError{Message: fmt.Sprintf("JWKS URI origin %q does not match issuer origin %q for %q", jwksOrigin, issuerOrigin, issuer)}
	}
	return nil
}

// jwksKeys indexes validated JWKs by kid and algorithm. Only the bounded key
// cache retains imported public-key objects.
// A nil inner map records a kid with no usable keys.
type jwksKeys map[string]map[string]*jwkJSON

func decodeJWKS(data []byte) (jwksKeys, error) {
	var set *struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}
	if set == nil {
		return nil, fmt.Errorf("JWKS must be an object")
	}
	keys := make(jwksKeys, len(set.Keys))
	for _, raw := range set.Keys {
		var key *jwkJSON
		err := json.Unmarshal(raw, &key)
		if key == nil || key.KID == "" {
			continue
		}
		if _, present := keys[key.KID]; !present {
			keys[key.KID] = nil
		}
		if err != nil {
			continue
		}
		pub, err := importJWK(key)
		if err != nil {
			continue
		}
		alg := publicKeyAlgorithm(pub)
		if keys[key.KID][alg] == nil {
			if keys[key.KID] == nil {
				keys[key.KID] = make(map[string]*jwkJSON)
			}
			keys[key.KID][alg] = key
		}
	}
	return keys, nil
}

type jwkJSON struct {
	Kty string           `json:"kty"`
	Alg *json.RawMessage `json:"alg,omitempty"`
	Use string           `json:"use,omitempty"`
	KID string           `json:"kid,omitempty"`

	// RSA fields
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	// EC fields
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`

	// AKP fields
	Pub  string           `json:"pub,omitempty"`
	Priv *json.RawMessage `json:"priv,omitempty"`
}

func importJWK(jwk *jwkJSON) (crypto.PublicKey, error) {
	if jwk.Use != "" && jwk.Use != "sig" {
		return nil, fmt.Errorf("unsupported key use %q", jwk.Use)
	}
	var alg string
	if jwk.Alg != nil {
		if err := json.Unmarshal(*jwk.Alg, &alg); err != nil || verificationMethod(alg) == nil {
			return nil, fmt.Errorf("unsupported key algorithm %s", *jwk.Alg)
		}
	}
	var pub crypto.PublicKey
	var err error
	switch jwk.Kty {
	case "RSA":
		pub, err = importRSAJWK(jwk)
	case "EC":
		pub, err = importECJWK(jwk)
	case "AKP":
		if alg == "" || jwk.Priv != nil {
			return nil, fmt.Errorf("AKP public key requires alg and forbids priv")
		}
		raw, decodeErr := Base64URLDecode(jwk.Pub)
		if decodeErr != nil || Base64URLEncode(raw) != jwk.Pub {
			return nil, fmt.Errorf("invalid AKP public key encoding")
		}
		pub, err = importMLDSAKey(alg, raw)
	default:
		return nil, fmt.Errorf("unsupported key type %q", jwk.Kty)
	}
	if err != nil {
		return nil, err
	}
	if actual := publicKeyAlgorithm(pub); actual == "" || alg != "" && alg != actual {
		return nil, fmt.Errorf("key type or curve does not match a supported algorithm")
	}
	return pub, nil
}

func importRSAJWK(jwk *jwkJSON) (crypto.PublicKey, error) {
	if jwk.N == "" || jwk.E == "" {
		return nil, fmt.Errorf("RSA key missing n or e")
	}
	nBytes, err := Base64URLDecode(jwk.N)
	if err != nil {
		return nil, fmt.Errorf("decoding RSA modulus: %w", err)
	}
	eBytes, err := Base64URLDecode(jwk.E)
	if err != nil {
		return nil, fmt.Errorf("decoding RSA exponent: %w", err)
	}

	n := new(big.Int).SetBytes(nBytes)
	if n.Sign() <= 0 {
		return nil, fmt.Errorf("invalid RSA modulus")
	}
	e := new(big.Int).SetBytes(eBytes)
	if e.BitLen() > 31 || e.Int64() < 2 {
		return nil, fmt.Errorf("invalid RSA exponent")
	}

	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

func importECJWK(jwk *jwkJSON) (crypto.PublicKey, error) {
	xBytes, err := Base64URLDecode(jwk.X)
	if err != nil {
		return nil, fmt.Errorf("decoding EC x coordinate: %w", err)
	}
	yBytes, err := Base64URLDecode(jwk.Y)
	if err != nil {
		return nil, fmt.Errorf("decoding EC y coordinate: %w", err)
	}

	if jwk.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported EC curve %q", jwk.Crv)
	}

	curve := elliptic.P256()
	size := (curve.Params().BitSize + 7) / 8
	if len(xBytes) != size || len(yBytes) != size {
		return nil, fmt.Errorf("invalid EC coordinate size")
	}
	point := make([]byte, 1+2*size)
	point[0] = 4
	copy(point[1:], xBytes)
	copy(point[1+size:], yBytes)
	return ecdsa.ParseUncompressedPublicKey(curve, point)
}
