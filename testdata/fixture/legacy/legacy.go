// Package legacy exercises weak classical primitives.
package legacy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
)

// Checksums uses MD5, SHA-1 and SHA-224.
func Checksums(b []byte) ([16]byte, [20]byte, [28]byte) {
	return md5.Sum(b), sha1.Sum(b), sha256.Sum224(b) // want PQ-WEAK-HASH PQ-WEAK-HASH PQ-WEAK-HASH
}

// TripleDES uses 3DES.
func TripleDES(key []byte) (cipher.Block, error) {
	return des.NewTripleDESCipher(key) // want PQ-WEAK-CIPHER
}

// AESGCM is acceptable post-quantum and not flagged.
func AESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ETag hashes content for HTTP caching; the directive records why MD5 is fine here.
func ETag(b []byte) [16]byte {
	//pqshift:ignore PQ-WEAK-HASH -- HTTP cache key, not a security boundary
	return md5.Sum(b)
}
