// Package edge holds the shapes pqshift fix has to rewrite.
package edge

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/tls"
)

// MultiLine lists groups one per line.
func MultiLine() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{
			tls.CurveP384,
			tls.CurveP256,
		},
		CipherSuites: []uint16{
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		},
	}
}

// Assigned sets fields one by one, with a numeric version.
func Assigned(cfg *tls.Config) {
	cfg.MaxVersion = 0x0303
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP521}
	cfg.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}
}

// Mixed keeps the suites that are not static RSA, on one line.
func Mixed() *tls.Config {
	return &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}
}

// SealKEM is the only user of crypto/ecdh in this file once it is rewritten.
func SealKEM() hpke.KEM {
	return hpke.DHKEM(ecdh.P256())
}

// suiteNames maps configuration names to suites; fix leaves lookup tables alone.
var suiteNames = map[string]uint16{
	"TLS_RSA_WITH_AES_128_GCM_SHA256": tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
}
