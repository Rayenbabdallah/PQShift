// Package envelope stores ciphertexts of several algorithms in one generic
// field, as file formats with typed stanzas do. The analysis is not
// object-sensitive, so the RSA ciphertext reaches every read of Body; checks
// the RSA ciphertext could never pass today must not be reported.
package envelope

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
)

// Stanza is one recipient's wrapped key.
type Stanza struct {
	Type string
	Body []byte
}

// WrapRSA wraps a file key to an RSA recipient.
func WrapRSA(pub *rsa.PublicKey, fileKey []byte) (*Stanza, error) {
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, fileKey, nil)
	if err != nil {
		return nil, err
	}
	return &Stanza{Type: "rsa", Body: ct}, nil
}

// UnwrapSymmetric handles a stanza type whose body is always 32 bytes; RSA
// ciphertexts never take this path.
func UnwrapSymmetric(s *Stanza) ([]byte, error) {
	if len(s.Body) != 32 {
		return nil, errors.New("bad body")
	}
	return s.Body, nil
}

// Short rejects bodies over 64 bytes, which no RSA ciphertext fits either.
func Short(s *Stanza) error {
	if len(s.Body) > 64 {
		return errors.New("body too long")
	}
	return nil
}
