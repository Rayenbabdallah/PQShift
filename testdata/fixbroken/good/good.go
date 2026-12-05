// Package good type-checks, so fix rewrites it.
package good

import "crypto/tls"

// Config prefers classical groups only.
func Config() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
}
