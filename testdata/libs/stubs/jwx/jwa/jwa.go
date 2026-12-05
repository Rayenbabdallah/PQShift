// Package jwa is a minimal stand-in for github.com/lestrrat-go/jwx/v2/jwa.
package jwa

type SignatureAlgorithm string
type KeyEncryptionAlgorithm string

const (
	HS256        SignatureAlgorithm     = "HS256"
	PS256        SignatureAlgorithm     = "PS256"
	ES256K       SignatureAlgorithm     = "ES256K"
	RSA_OAEP_256 KeyEncryptionAlgorithm = "RSA-OAEP-256"
)
