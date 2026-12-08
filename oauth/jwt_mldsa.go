//go:build go1.27

package oauth

import (
	"crypto"
	"crypto/fips140"
	"crypto/mldsa"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

type mlDSAVerificationMethod struct {
	alg    string
	params mldsa.Parameters
}

var mlDSAMethods = map[string]mlDSAVerificationMethod{
	"ML-DSA-44": {"ML-DSA-44", mldsa.MLDSA44()},
	"ML-DSA-65": {"ML-DSA-65", mldsa.MLDSA65()},
	"ML-DSA-87": {"ML-DSA-87", mldsa.MLDSA87()},
}

func init() {
	registerMLDSAMethods()
}

func registerMLDSAMethods() {
	for alg, method := range mlDSAMethods {
		if jwt.GetSigningMethod(alg) == nil {
			jwt.RegisterSigningMethod(alg, func() jwt.SigningMethod { return method })
		}
	}
}

func mlDSAMethod(alg string) jwt.SigningMethod {
	if method, ok := mlDSAMethods[alg]; ok && fips140.Version() != "v1.0.0" {
		return method
	}
	return nil
}

func mlDSAKeyAlgorithm(key crypto.PublicKey) string {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || pub == nil || *pub == (mldsa.PublicKey{}) {
		return ""
	}
	params := pub.Parameters()
	for alg, method := range mlDSAMethods {
		if params == method.params {
			return alg
		}
	}
	return ""
}

func importMLDSAKey(alg string, pub []byte) (crypto.PublicKey, error) {
	method, ok := mlDSAMethods[alg]
	if !ok {
		return nil, &ConfigurationError{Message: fmt.Sprintf("unsupported JWT algorithm %q", alg)}
	}
	return mldsa.NewPublicKey(method.params, pub)
}

func (m mlDSAVerificationMethod) Alg() string { return m.alg }

func (m mlDSAVerificationMethod) Verify(input string, signature []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || mlDSAKeyAlgorithm(pub) != m.alg {
		return jwt.ErrInvalidKey
	}
	return mldsa.Verify(pub, []byte(input), signature, nil)
}

func (m mlDSAVerificationMethod) Sign(string, any) ([]byte, error) {
	return nil, &ConfigurationError{Message: fmt.Sprintf("JWT signing with %q is unsupported", m.alg)}
}
