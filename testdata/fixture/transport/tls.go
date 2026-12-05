// Package transport exercises TLS configuration checks.
package transport

import (
	"crypto/tls"
	"net/http"
)

// Legacy pins classical groups and caps the protocol at TLS 1.2.
func Legacy() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},      // want PQ-TLS-CURVES
		MaxVersion:       tls.VersionTLS12,                              // want PQ-TLS-MAXVERSION
		CipherSuites:     []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}, // want PQ-TLS-RSA-KEX
	}
}

// Modern enables the hybrid group.
func Modern() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, // want PQ-TLS-HYBRID
	}
}

// Dynamic sets groups from a variable, which needs data-flow analysis to judge.
func Dynamic(groups []tls.CurveID) *tls.Config {
	cfg := &tls.Config{}
	cfg.CurvePreferences = groups // want PQ-TLS-CURVES-DYNAMIC
	return cfg
}

// Client relies on Go's TLS defaults, which depend on the go directive.
func Client() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{}}}
}
