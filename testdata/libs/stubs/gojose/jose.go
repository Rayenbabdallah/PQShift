// Package jose is a minimal stand-in for github.com/go-jose/go-jose/v4.
package jose

type SignatureAlgorithm string
type KeyAlgorithm string
type ContentEncryption string

const (
	HS256    = SignatureAlgorithm("HS256")
	RS256    = SignatureAlgorithm("RS256")
	ES256    = SignatureAlgorithm("ES256")
	EdDSA    = SignatureAlgorithm("EdDSA")
	RSA_OAEP = KeyAlgorithm("RSA-OAEP")
	ECDH_ES  = KeyAlgorithm("ECDH-ES")
	A128KW   = KeyAlgorithm("A128KW")
	A256GCM  = ContentEncryption("A256GCM")
)

type SigningKey struct {
	Algorithm SignatureAlgorithm
	Key       any
}
type Recipient struct {
	Algorithm KeyAlgorithm
	Key       any
}
type Signer interface{}
type Encrypter interface{}

func NewSigner(sig SigningKey, opts any) (Signer, error) { return nil, nil }
func NewEncrypter(enc ContentEncryption, rcpt Recipient, opts any) (Encrypter, error) {
	return nil, nil
}
