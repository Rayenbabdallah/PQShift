// Package sign exercises signature detection.
package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
)

// RSA signs with RSA-PSS.
func RSA(msg []byte) ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072) // want PQ-RSA-KEYGEN
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(msg)
	return rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], nil) // want PQ-RSA-SIGN
}

// LegacyRSA uses SHA-1 with PKCS #1 v1.5: quantum-vulnerable and classically weak.
func LegacyRSA(key *rsa.PrivateKey, digest []byte) ([]byte, error) { // want PQ-RSA
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, digest) // want PQ-RSA-SIGN PQ-WEAK-HASH
}

// ECDSA signs with P-256.
func ECDSA(digest []byte) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want PQ-ECDSA-KEYGEN PQ-ECC
	if err != nil {
		return nil, err
	}
	return ecdsa.SignASN1(rand.Reader, key, digest) // want PQ-ECDSA-SIGN
}

// Ed25519 signs with EdDSA.
func Ed25519(msg []byte) []byte {
	_, priv, _ := ed25519.GenerateKey(rand.Reader) // want PQ-EDDSA-KEYGEN
	return ed25519.Sign(priv, msg)                 // want PQ-EDDSA-SIGN
}

// MLDSA generates a post-quantum signing key.
func MLDSA() error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65()) // want PQ-MLDSA
	if err != nil {
		return err
	}
	_ = key
	return nil
}

// SelfSigned issues a certificate signed by an ECDSA key.
func SelfSigned(key *ecdsa.PrivateKey, tmpl *x509.Certificate) ([]byte, error) { // want PQ-ECDSA
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key) // want PQ-X509-SIGN
}

// SigBuf sizes a buffer; a size constant is inventory, like a type.
func SigBuf() []byte {
	return make([]byte, ed25519.SignatureSize) // want PQ-EDDSA
}

// CA sets the subject key identifier the RFC 5280 way: SHA-1 as an identifier.
func CA(spki []byte, tmpl *x509.Certificate) {
	skid := sha1.Sum(spki) // want PQ-WEAK-HASH
	tmpl.SubjectKeyId = skid[:]
}
