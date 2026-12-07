//go:build go1.27

package oauth

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

type rejectingMLDSAMethod struct{ jwt.SigningMethod }

func (rejectingMLDSAMethod) Verify(string, []byte, any) error {
	return jwt.ErrSignatureInvalid
}

func TestJWTVerifier_PreservesRegisteredMLDSAMethodButUsesSDKMethod(t *testing.T) {
	requireMLDSA(t)
	const alg = "ML-DSA-65"
	original := jwt.GetSigningMethod(alg)
	t.Cleanup(func() {
		jwt.RegisterSigningMethod(alg, func() jwt.SigningMethod { return original })
	})
	custom := &rejectingMLDSAMethod{SigningMethod: mlDSAMethod(alg)}
	jwt.RegisterSigningMethod(alg, func() jwt.SigningMethod { return custom })
	registerMLDSAMethods()
	if got := jwt.GetSigningMethod(alg); got != custom {
		t.Fatalf("registered signing method = %T, want application method", got)
	}

	f := loadMLDSAFixtures(t)
	k, _ := sharedAlgorithmKeyring(t, f.Issuer, f.ML65.JWK)
	v := f.verifier(t, k, WithAlgorithms(alg))
	if _, err := v.Verify(t.Context(), f.token(t, f.ML65)); err != nil {
		t.Fatalf("SDK verification with an application method registered: %v", err)
	}
}
