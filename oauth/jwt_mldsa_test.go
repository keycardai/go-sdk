package oauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type mlDSAVector struct {
	JWK            map[string]any `json:"jwk"`
	RFCJWS         string         `json:"rfc_jws"`
	TokenSignature string         `json:"access_token_signature"`
}

type mlDSAFixtures struct {
	Claims json.RawMessage `json:"claims"`
	Clock  int64           `json:"clock"`
	Issuer string          `json:"trusted_issuer"`
	Aud    string          `json:"audience"`
	ML44   mlDSAVector     `json:"ML-DSA-44"`
	ML65   mlDSAVector     `json:"ML-DSA-65"`
	ML87   mlDSAVector     `json:"ML-DSA-87"`
}

func loadMLDSAFixtures(t *testing.T) mlDSAFixtures {
	t.Helper()
	// Public fixtures from keycard-sdk-spec specs/jwt-jwks/vectors/ml-dsa.json.
	raw, err := os.ReadFile("testdata/ml-dsa.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures mlDSAFixtures
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	return fixtures
}

func (f mlDSAFixtures) verifier(t *testing.T, keyring OAuthKeyring, opts ...JWTVerifierOption) *JWTVerifier {
	t.Helper()
	v := newVerifier(t, keyring, []string{f.Issuer}, append(opts, WithAudiences(f.Aud))...)
	v.now = func() time.Time { return time.Unix(f.Clock, 0) }
	return v
}

func (f mlDSAFixtures) token(t *testing.T, vector mlDSAVector) string {
	t.Helper()
	var claims bytes.Buffer
	if err := json.Compact(&claims, f.Claims); err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(vector.RFCJWS, ".")
	return header + "." + Base64URLEncode(claims.Bytes()) + "." + vector.TokenSignature
}

func requireMLDSA(t *testing.T) {
	t.Helper()
	if mlDSAMethod("ML-DSA-44") == nil {
		t.Skip("native ML-DSA is unavailable in this Go build")
	}
}

type verificationTestKeyring func(ctx context.Context, issuer, kid, alg string) (crypto.PublicKey, error)

func (f verificationTestKeyring) Key(ctx context.Context, issuer, kid, alg string) (crypto.PublicKey, error) {
	return f(ctx, issuer, kid, alg)
}

// Spec jwt-signing-and-verification rows 17a, 17b, 17c, and jwks-caching row 24:
// each AKP key verifies the RFC JWS and the associated access token.
func TestJWTVerifier_MLDSAVectors(t *testing.T) {
	requireMLDSA(t)
	f := loadMLDSAFixtures(t)
	for _, tc := range []struct {
		row, alg string
		vector   mlDSAVector
	}{
		{"17a", "ML-DSA-44", f.ML44},
		{"17b", "ML-DSA-65", f.ML65},
		{"17c", "ML-DSA-87", f.ML87},
	} {
		t.Run(tc.row+"/"+tc.alg, func(t *testing.T) {
			srv, _ := mixedKeyZone(t, tc.vector.JWK)
			k := NewJWKSOAuthKeyring(WithKeyringHTTPClient(srv.Client()))
			kid := tc.vector.JWK["kid"].(string)
			key, err := k.Key(t.Context(), srv.URL, kid, tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			if got := publicKeyAlgorithm(key); got != tc.alg {
				t.Fatalf("key algorithm = %q, want %q", got, tc.alg)
			}
			end := strings.LastIndexByte(tc.vector.RFCJWS, '.')
			sig, err := Base64URLDecode(tc.vector.RFCJWS[end+1:])
			if err != nil {
				t.Fatal(err)
			}
			if err := mlDSAMethod(tc.alg).Verify(tc.vector.RFCJWS[:end], sig, key); err != nil {
				t.Fatalf("RFC JWS verification: %v", err)
			}
			ring := verificationTestKeyring(func(_ context.Context, issuer, gotKid, alg string) (crypto.PublicKey, error) {
				if issuer != f.Issuer || gotKid != kid || alg != tc.alg {
					t.Fatalf("lookup = (%q, %q, %q), want (%q, %q, %q)", issuer, gotKid, alg, f.Issuer, kid, tc.alg)
				}
				return key, nil
			})
			v := f.verifier(t, ring, WithAlgorithms(tc.alg))
			claims, err := v.Verify(t.Context(), f.token(t, tc.vector))
			if err != nil {
				t.Fatal(err)
			}
			if claims.Subject != "subject" || claims.Issuer != f.Issuer || claims.ClientID != "client" {
				t.Fatalf("unexpected claims: %+v", claims)
			}
		})
	}
}

// Spec jwt-signing-and-verification rows 18 and 19: a corrupted signature and
// a returned key for a different allowed algorithm both fail closed.
func TestJWTVerifier_MLDSARejectsBadSignatureAndMismatchedKey(t *testing.T) {
	requireMLDSA(t)
	f := loadMLDSAFixtures(t)
	sig, err := Base64URLDecode(f.ML65.TokenSignature)
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x80
	tampered := f.ML65
	tampered.TokenSignature = Base64URLEncode(sig)
	srv, _ := mixedKeyZone(t, f.ML44.JWK, f.ML65.JWK)
	k := NewJWKSOAuthKeyring(WithKeyringHTTPClient(srv.Client()))
	for _, tc := range []struct {
		row   string
		token mlDSAVector
		key   mlDSAVector
		zero  bool
	}{
		{"18", tampered, f.ML65, false},
		{"19", f.ML65, f.ML44, false},
		{"zero-key", f.ML65, f.ML65, true},
	} {
		t.Run(tc.row, func(t *testing.T) {
			key, err := k.Key(t.Context(), srv.URL, tc.key.JWK["kid"].(string), tc.key.JWK["alg"].(string))
			if err != nil {
				t.Fatal(err)
			}
			if tc.zero {
				key = reflect.New(reflect.TypeOf(key).Elem()).Interface()
			}
			v := f.verifier(t, &staticTestKeyring{publicKey: key}, WithAlgorithms("ML-DSA-65", "ML-DSA-44"))
			_, err = v.Verify(t.Context(), f.token(t, tc.token))
			var invalid *InvalidTokenError
			if !errors.As(err, &invalid) {
				t.Fatalf("want *InvalidTokenError, got %v", err)
			}
			if tc.row == "19" && invalid.Message != "JWT algorithm does not match the verification key" {
				t.Fatalf("want key algorithm rejection, got %v", invalid)
			}
		})
	}
}

// Spec jwt-signing-and-verification row 20: the RS256 default rejects ML-DSA before key lookup.
func TestJWTVerifier_MLDSADisallowedByDefault(t *testing.T) {
	f := loadMLDSAFixtures(t)
	keyring := &spyKeyring{}
	v := f.verifier(t, keyring)
	_, err := v.Verify(t.Context(), f.token(t, f.ML65))
	var invalid *InvalidTokenError
	if !errors.As(err, &invalid) || keyring.called {
		t.Fatalf("want invalid token before lookup, got err=%v, lookup=%t", err, keyring.called)
	}
}

func TestJWTVerifier_MLDSAUnsupportedBuild(t *testing.T) {
	if mlDSAMethod("ML-DSA-44") != nil {
		t.Skip("native ML-DSA is available in this Go build")
	}
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		_, err := NewJWTVerifier(&spyKeyring{}, []string{testIssuer}, WithAlgorithms("RS256", alg))
		var cfg *ConfigurationError
		if !errors.As(err, &cfg) || !strings.Contains(cfg.Message, alg) {
			t.Errorf("%s: want unsupported algorithm configuration error, got %v", alg, err)
		}
	}
}

// Spec jwt-signing-and-verification row 21: an opt-in ES256 verifier accepts a P-256 key.
func TestJWTVerifier_ES256WithJWKS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, _ := sharedAlgorithmKeyring(t, testIssuer, map[string]any{
		"kty": "EC", "kid": "test-key-1", "crv": "P-256",
		"x": Base64URLEncode(key.X.FillBytes(make([]byte, 32))),
		"y": Base64URLEncode(key.Y.FillBytes(make([]byte, 32))),
	})
	signer := NewJWTSigner(&testPrivateKeyring{key: key, issuer: testIssuer})
	token, err := signer.Sign(t.Context(), validClaims())
	if err != nil {
		t.Fatal(err)
	}
	v := newVerifier(t, ring, []string{testIssuer}, WithAlgorithms("ES256"), WithAllowAnyAudience())
	claims, err := v.Verify(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-123" || claims.Issuer != testIssuer {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

// Spec jwks-caching row 23b: an RSA and an AKP key sharing a kid resolve independently
// for a verifier with both algorithms, even after a default verifier primes the key ring.
func TestJWKSOAuthKeyring_SharedKidAndAlgorithmAllowlists(t *testing.T) {
	requireMLDSA(t)
	f := loadMLDSAFixtures(t)
	kid := f.ML44.JWK["kid"].(string)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ring, fetches := sharedAlgorithmKeyring(t, f.Issuer, f.ML44.JWK, map[string]any{
		"kty": "RSA", "kid": kid,
		"n": Base64URLEncode(key.N.Bytes()),
		"e": Base64URLEncode(big.NewInt(int64(key.E)).Bytes()),
	})
	now := time.Unix(f.Clock, 0)
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": f.Issuer, "sub": "subject", "aud": f.Aud, "client_id": "client",
		"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(),
	})
	token.Header["kid"] = kid
	rsaToken, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	mlToken := f.token(t, f.ML44)
	defaultVerifier := f.verifier(t, ring)
	both := f.verifier(t, ring, WithAlgorithms("RS256", "ML-DSA-44"))
	for _, tc := range []struct {
		verifier *JWTVerifier
		token    string
	}{
		{defaultVerifier, rsaToken}, {both, mlToken}, {both, rsaToken},
	} {
		if _, err := tc.verifier.Verify(t.Context(), tc.token); err != nil {
			t.Fatal(err)
		}
	}
	var invalid *InvalidTokenError
	if _, err := defaultVerifier.Verify(t.Context(), mlToken); !errors.As(err, &invalid) {
		t.Fatalf("want default verifier to reject ML-DSA after cache hit, got %v", err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("want one JWKS fetch, got %d", got)
	}
}

func sharedAlgorithmKeyring(t *testing.T, issuer string, keys ...map[string]any) (*JWKSOAuthKeyring, *atomic.Int32) {
	t.Helper()
	metadata, err := json.Marshal(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/jwks"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	var fetches atomic.Int32
	client := &http.Client{Transport: metadataTestTransport(func(req *http.Request) (*http.Response, error) {
		var response []byte
		switch req.URL.String() {
		case issuer + "/.well-known/oauth-authorization-server":
			response = metadata
		case issuer + "/jwks":
			fetches.Add(1)
			response = body
		default:
			return nil, fmt.Errorf("unexpected request: %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(response)), Request: req}, nil
	})}
	return NewJWKSOAuthKeyring(WithKeyringHTTPClient(client), WithJWKSRefetchCooldown(0)), &fetches
}

// Spec jwks-caching rows 23c and 23d: a known kid with an incompatible declared
// algorithm or curve returns key-not-found, without refreshing a fresh set.
func TestJWKSOAuthKeyring_KnownKidWithoutCompatibleKey(t *testing.T) {
	t.Run("23c", func(t *testing.T) {
		requireMLDSA(t)
		f := loadMLDSAFixtures(t)
		k, fetches := sharedAlgorithmKeyring(t, f.Issuer, f.ML44.JWK)
		kid := f.ML44.JWK["kid"].(string)
		if _, err := k.Key(t.Context(), f.Issuer, kid, "ML-DSA-44"); err != nil {
			t.Fatal(err)
		}
		assertNoJWKSKey(t, k, f.Issuer, kid, "ML-DSA-65")
		if got := fetches.Load(); got != 1 {
			t.Fatalf("want one JWKS fetch, got %d", got)
		}
	})
	t.Run("23d", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		srv, _, fetches := keyTypesZone(t, nil, map[string]any{
			"kty": "EC", "kid": "k2", "crv": "P-384",
			"x": Base64URLEncode(key.X.FillBytes(make([]byte, 48))),
			"y": Base64URLEncode(key.Y.FillBytes(make([]byte, 48))),
		})
		k := NewJWKSOAuthKeyring(WithKeyringHTTPClient(srv.Client()), WithJWKSRefetchCooldown(0))
		for range 2 {
			assertNoJWKSKey(t, k, srv.URL, "k2", "ES256")
		}
		if got := fetches.Load(); got != 1 {
			t.Fatalf("want one JWKS fetch, got %d", got)
		}
	})
}

// Spec jwks-caching rows 25 and 26: invalid AKP entries are skipped and RSA still resolves.
func TestJWKSOAuthKeyring_SkipsInvalidAKP(t *testing.T) {
	requireMLDSA(t)
	f := loadMLDSAFixtures(t)
	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"25/malformed-pub", "pub", "*"},
		{"26/unsupported-alg", "alg", "ML-DSA-unsupported"},
		{"short-pub", "pub", "AA"},
		{"missing-alg", "alg", nil},
		{"private-field", "priv", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jwk := maps.Clone(f.ML65.JWK)
			if tc.value == nil {
				delete(jwk, tc.field)
			} else {
				jwk[tc.field] = tc.value
			}
			srv, key := mixedKeyZone(t, jwk)
			k := NewJWKSOAuthKeyring(WithKeyringHTTPClient(srv.Client()))
			assertNoJWKSKey(t, k, srv.URL, jwk["kid"].(string), "ML-DSA-65")
			got, err := k.Key(t.Context(), srv.URL, "k1", "RS256")
			if err != nil {
				t.Fatal(err)
			}
			assertRSAKey(t, got, key)
		})
	}
}

func TestJWKSOAuthKeyring_AKPWithNullFields(t *testing.T) {
	requireMLDSA(t)
	f := loadMLDSAFixtures(t)
	withNullPriv := maps.Clone(f.ML65.JWK)
	withNullPriv["priv"] = nil
	withNullAlg := maps.Clone(f.ML65.JWK)
	withNullAlg["kid"] = "akp-null-alg"
	withNullAlg["alg"] = nil
	srv, _ := mixedKeyZone(t, withNullPriv, withNullAlg)
	k := NewJWKSOAuthKeyring(WithKeyringHTTPClient(srv.Client()))
	got, err := k.Key(t.Context(), srv.URL, withNullPriv["kid"].(string), "ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	if alg := publicKeyAlgorithm(got); alg != "ML-DSA-65" {
		t.Fatalf("key algorithm = %q, want ML-DSA-65", alg)
	}
	assertNoJWKSKey(t, k, srv.URL, "akp-null-alg", "ML-DSA-65")
}

func assertNoJWKSKey(t *testing.T, keyring OAuthKeyring, issuer, kid, alg string) {
	t.Helper()
	_, err := keyring.Key(t.Context(), issuer, kid, alg)
	var missing *JWKSKeyNotFoundError
	var fetch *JWKSFetchError
	if !errors.As(err, &missing) || errors.As(err, &fetch) {
		t.Fatalf("want *JWKSKeyNotFoundError, got %v", err)
	}
}
