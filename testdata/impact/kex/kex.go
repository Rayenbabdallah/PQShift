// Package kex uses X25519 shares and RSA key wrapping with classical size assumptions.
package kex

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	"example.com/impact/store"
)

// Register creates a device record from a fresh X25519 key.
func Register() (*store.Device, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	return store.NewDevice(pub, hex.EncodeToString(pub)), nil
}

// Hello prefixes a payload with our public share.
func Hello(priv *ecdh.PrivateKey, payload []byte) ([]byte, []byte) {
	msg := append(priv.PublicKey().Bytes(), payload...)
	return Split(msg)
}

// Split separates a 32-byte share from the payload that follows it.
func Split(msg []byte) (share, rest []byte) {
	return msg[:32], msg[32:] // sink PQ-IMPACT-SLICE PQ-IMPACT-OFFSET
}

// Wrap encrypts a data key to an RSA public key.
func Wrap(pub *rsa.PublicKey, key []byte) (*store.Secret, error) {
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	if err != nil {
		return nil, err
	}
	return &store.Secret{
		Wrapped: base64.StdEncoding.EncodeToString(ct), // sink PQ-IMPACT-COLUMN
		Note:    hex.EncodeToString(ct),
	}, nil
}
