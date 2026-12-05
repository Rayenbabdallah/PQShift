// Package zone exercises DNSSEC detection through github.com/miekg/dns.
package zone

import (
	"crypto"

	"github.com/miekg/dns"
)

// Sign creates a zone key and signs an RRset with it.
func Sign(rrset []dns.RR) (*dns.RRSIG, error) {
	key := &dns.DNSKEY{Algorithm: dns.ECDSAP256SHA256} // want PQ-DNSSEC-ALG
	priv, err := key.Generate(256)                     // want PQ-DNSSEC-KEY
	if err != nil {
		return nil, err
	}
	sig := &dns.RRSIG{Algorithm: key.Algorithm}
	return sig, sig.Sign(priv.(crypto.Signer), rrset) // want PQ-DNSSEC-SIGN
}

// Check validates a signature.
func Check(sig *dns.RRSIG, key *dns.DNSKEY, rrset []dns.RR) error {
	return sig.Verify(key, rrset) // want PQ-DNSSEC-VERIFY
}
