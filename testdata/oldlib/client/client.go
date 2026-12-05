// Package client is a library package that uses TLS.
package client

import "crypto/tls"

// Config returns the client TLS configuration.
func Config() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }
