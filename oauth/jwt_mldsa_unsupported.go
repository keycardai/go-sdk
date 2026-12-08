//go:build !go1.27

package oauth

import (
	"crypto"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

func mlDSAMethod(string) jwt.SigningMethod { return nil }

func mlDSAKeyAlgorithm(crypto.PublicKey) string { return "" }

func importMLDSAKey(alg string, _ []byte) (crypto.PublicKey, error) {
	return nil, &ConfigurationError{Message: fmt.Sprintf("unsupported JWT algorithm %q", alg)}
}
