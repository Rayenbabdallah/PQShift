// Package jose signs and encrypts with go-jose and names algorithms with jwx.
package jose

import (
	jose "github.com/go-jose/go-jose/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
)

// Sign creates an ES256 JWS signer.
func Sign(key any) (jose.Signer, error) {
	return jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil) // want PQ-JOSE-ALG
}

// Encrypt wraps the content key with RSA-OAEP.
func Encrypt(pub any) (jose.Encrypter, error) {
	return jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.RSA_OAEP, Key: pub}, nil) // want PQ-JOSE-KEYALG
}

// Symmetric uses HMAC and AES key wrap, which are not flagged.
func Symmetric(secret []byte) (jose.Signer, error) {
	_ = jose.Recipient{Algorithm: jose.A128KW, Key: secret}
	return jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: secret}, nil)
}

// Algorithms lists what a jwx verifier accepts.
var Algorithms = []jwa.SignatureAlgorithm{
	jwa.PS256,  // want PQ-JOSE-ALG
	jwa.ES256K, // want PQ-JOSE-ALG
	jwa.HS256,
}

// KeyWrap is a jwx JWE key algorithm.
var KeyWrap = jwa.RSA_OAEP_256 // want PQ-JOSE-KEYALG
