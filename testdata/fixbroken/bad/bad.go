// Package bad does not type-check (generated code is missing), so fix leaves it alone.
package bad

import "crypto/tls"

// Config prefers classical groups only.
func Config() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
}

// Assets is defined by a generated file that is not present.
var Assets = generatedAssets
