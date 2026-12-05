// Package dns is a minimal stand-in for github.com/miekg/dns.
package dns

import "crypto"

// DNSSEC algorithm numbers.
const (
	RSASHA256       uint8 = 8
	ECDSAP256SHA256 uint8 = 13
	ED25519         uint8 = 15
)

type RR interface{}

type DNSKEY struct {
	Algorithm uint8
	PublicKey string
}

func (k *DNSKEY) Generate(bits int) (crypto.PrivateKey, error) { return nil, nil }

type RRSIG struct{ Algorithm uint8 }

func (rr *RRSIG) Sign(k crypto.Signer, rrset []RR) error { return nil }
func (rr *RRSIG) Verify(k *DNSKEY, rrset []RR) error     { return nil }
