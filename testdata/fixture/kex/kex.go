// Package kex exercises key-establishment detection.
package kex

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
)

// Classical performs ECDH: exposed to harvest-now-decrypt-later.
func Classical(peer *ecdh.PublicKey) ([]byte, error) { // want PQ-ECDH
	priv, err := ecdh.P256().GenerateKey(rand.Reader) // want PQ-ECDH-KEYGEN
	if err != nil {
		return nil, err
	}
	return priv.ECDH(peer) // want PQ-ECDH-EXCHANGE
}

// Modern uses hybrid HPKE and ML-KEM-768.
func Modern() error {
	_ = hpke.MLKEM768X25519()         // want PQ-HPKE-HYBRID
	dk, err := mlkem.GenerateKey768() // want PQ-MLKEM
	if err != nil {
		return err
	}
	_ = dk.EncapsulationKey() // want PQ-MLKEM
	return nil
}

// LegacyHPKE uses a classical DH-based KEM.
func LegacyHPKE() hpke.KEM {
	return hpke.DHKEM(ecdh.X25519()) // want PQ-HPKE-DHKEM PQ-ECDH-CURVE
}
