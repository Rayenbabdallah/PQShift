// Package safe holds size assumptions that remain valid after migration.
// The analysis must report nothing here.
package safe

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/sha256"
)

// SessionKey fixes the shared secret at 32 bytes, which ML-KEM keeps.
func SessionKey(priv *ecdh.PrivateKey, peer *ecdh.PublicKey) ([32]byte, error) {
	secret, err := priv.ECDH(peer)
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(secret), nil
}

// Digest is a hash, not a public-key object.
func Digest(b []byte) [32]byte {
	h := sha256.Sum256(b)
	return [32]byte(h[:])
}

// Roomy has space for any ML-DSA-65 signature and only checks a minimum.
func Roomy(priv ed25519.PrivateKey, msg []byte) []byte {
	sig := ed25519.Sign(priv, msg)
	if len(sig) < 64 {
		return nil
	}
	buf := make([]byte, 4096)
	n := copy(buf, sig)
	return buf[:n]
}

// AlreadyPQ uses ML-KEM sizes, which need no migration.
func AlreadyPQ() ([1184]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return [1184]byte{}, err
	}
	return [1184]byte(dk.EncapsulationKey().Bytes()), nil
}

// Emptiness checks and two-byte big-endian length fields are not size assumptions.
func Frame16(priv ed25519.PrivateKey, msg []byte) []byte {
	sig := ed25519.Sign(priv, msg)
	if len(sig) == 0 {
		return nil
	}
	out := make([]byte, 2, 2+len(sig))
	out[0] = byte(len(sig) >> 8)
	out[1] = byte(len(sig))
	return append(out, sig...)
}

// Fixed64 keeps a v1 wire format on purpose; the directive silences the impact.
func Fixed64(priv ed25519.PrivateKey, msg []byte) [64]byte {
	sig := ed25519.Sign(priv, msg)
	return [64]byte(sig) //pqshift:ignore PQ-IMPACT-ARRAY -- v1 protocol, replaced by v2
}
