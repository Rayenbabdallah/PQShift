package edge

import (
	"crypto/ecdh"
	"crypto/hpke"
)

// P521KEM has no hybrid counterpart.
func P521KEM() hpke.KEM {
	return hpke.DHKEM(ecdh.P521())
}
