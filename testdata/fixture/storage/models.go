// Package storage holds key material whose size the impact analysis will trace.
package storage

import "crypto/rsa"

// Account stores a public key.
type Account struct {
	ID     int64
	PubKey *rsa.PublicKey // want PQ-RSA
}
