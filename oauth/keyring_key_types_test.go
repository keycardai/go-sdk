package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
)

// SDK-190, spec jwks-caching rows 21 to 23: a key set can hold entries the SDK
// can't use (an ML-DSA "AKP" key, an unregistered kty, an OKP key, an RSA entry
// missing n). Those entries are skipped when the set is read; they never fail the
// fetch, and a kid that names only a skipped entry is key-not-found.

// mixedKeyZone serves discovery and a JWKS holding an RSA key under kid k1
// followed by extra, unusable entries.
func mixedKeyZone(t *testing.T, extra ...map[string]any) (*httptest.Server, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := []map[string]any{{
		"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
		"n": Base64URLEncode(key.PublicKey.N.Bytes()),
		"e": Base64URLEncode(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}}
	keys = append(keys, extra...)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "jwks_uri": srv.URL + "/.well-known/jwks.json"})
		case "/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, key
}

// akpKey is an ML-DSA-44 public key entry (RFC 9964). The pub bytes are filler:
// the SDK reads only kty and kid before skipping it.
var akpKey = map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "kid": "k2", "use": "sig",
	"pub": Base64URLEncode(make([]byte, 1312))}

func assertRSAKey(t *testing.T, got any, want *rsa.PrivateKey) {
	t.Helper()
	rsaKey, ok := got.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("want *rsa.PublicKey, got %T", got)
	}
	if rsaKey.N.Cmp(want.PublicKey.N) != 0 || rsaKey.E != want.PublicKey.E {
		t.Fatal("RSA key mismatch")
	}
}

// Spec jwks-caching row 21: an AKP key next to the RSA key does not fail the
// fetch, and k1 resolves to the RSA key.
func TestJWKSOAuthKeyring_AKPKeyInSetDoesNotFailFetch(t *testing.T) {
	srv, key := mixedKeyZone(t, akpKey)
	k := NewJWKSOAuthKeyring(WithKeyringHTTPClient(srv.Client()))
	got, err := k.Key(context.Background(), srv.URL, "k1")
	if err != nil {
		t.Fatalf("want the RSA key for k1, got %v", err)
	}
	assertRSAKey(t, got, key)
}

// Spec jwks-caching row 22: a kid naming only the AKP key is key-not-found, not
// a fetch error.
func TestJWKSOAuthKeyring_KidNamingAKPKeyIsKeyNotFound(t *testing.T) {
	srv, _ := mixedKeyZone(t, akpKey)
	k := NewJWKSOAuthKeyring(WithKeyringHTTPClient(srv.Client()))
	_, err := k.Key(context.Background(), srv.URL, "k2")
	var notFound *JWKSKeyNotFoundError
	if !errors.As(err, &notFound) {
		t.Fatalf("want JWKSKeyNotFoundError, got %T: %v", err, err)
	}
	var fetchErr *JWKSFetchError
	if errors.As(err, &fetchErr) {
		t.Fatalf("want no JWKSFetchError, got %v", err)
	}
}

// Spec jwks-caching row 23: an unregistered kty, an OKP key, and an RSA entry
// missing n are skipped; k1 resolves to the RSA key.
func TestJWKSOAuthKeyring_UnusableEntriesAreSkipped(t *testing.T) {
	srv, key := mixedKeyZone(t,
		map[string]any{"kty": "XYZ", "kid": "k3", "foo": "bar"},
		map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "k4", "x": Base64URLEncode(make([]byte, 32))},
		map[string]any{"kty": "RSA", "kid": "k5", "e": "AQAB"},
	)
	k := NewJWKSOAuthKeyring(WithKeyringHTTPClient(srv.Client()))
	got, err := k.Key(context.Background(), srv.URL, "k1")
	if err != nil {
		t.Fatalf("want the RSA key for k1, got %v", err)
	}
	assertRSAKey(t, got, key)
	for _, kid := range []string{"k3", "k4", "k5"} {
		var notFound *JWKSKeyNotFoundError
		if _, err := k.Key(context.Background(), srv.URL, kid); !errors.As(err, &notFound) {
			t.Errorf("kid %s: want JWKSKeyNotFoundError, got %T: %v", kid, err, err)
		}
	}
}
