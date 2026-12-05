// Package clean uses only primitives that need no migration. It must produce no findings.
package clean

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
)

// MAC computes HMAC-SHA-256.
func MAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// Digest computes SHA-512.
func Digest(b []byte) [64]byte { return sha512.Sum512(b) }
