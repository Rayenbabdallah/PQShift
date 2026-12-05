package impact

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// SigTarget is a post-quantum signature scheme to migrate to.
type SigTarget struct {
	Name      string
	PublicKey int // bytes
	Signature int // bytes
}

// KEMTarget is a post-quantum (or hybrid) key-establishment scheme to migrate to.
type KEMTarget struct {
	Name             string
	EncapsulationKey int // bytes the initiator sends (TLS: client key share)
	Ciphertext       int // bytes the responder sends (TLS: server key share)
}

// Sizes from FIPS 203 / FIPS 204 / FIPS 205 and draft-ietf-tls-ecdhe-mlkem.
var (
	SigTargets = map[string]SigTarget{
		"ml-dsa-44":    {"ML-DSA-44", 1312, 2420},
		"ml-dsa-65":    {"ML-DSA-65", 1952, 3309},
		"ml-dsa-87":    {"ML-DSA-87", 2592, 4627},
		"slh-dsa-128s": {"SLH-DSA-128s", 32, 7856},
		"slh-dsa-128f": {"SLH-DSA-128f", 32, 17088},
	}
	KEMTargets = map[string]KEMTarget{
		"ml-kem-768":     {"ML-KEM-768", 1184, 1088},
		"ml-kem-1024":    {"ML-KEM-1024", 1568, 1568},
		"x25519mlkem768": {"X25519MLKEM768", 1216, 1120},
	}
)

// Targets selects the post-quantum replacements whose sizes the analysis assumes.
type Targets struct {
	Sig SigTarget
	KEM KEMTarget
}

// DefaultTargets follows NIST IR 8547: ML-KEM-768 is NIST's recommended default,
// and ML-DSA-65 is the signature parameter set at the same security category (3).
func DefaultTargets() Targets {
	return Targets{Sig: SigTargets["ml-dsa-65"], KEM: KEMTargets["ml-kem-768"]}
}

// ParseTargets resolves target names (case-insensitive); empty names keep the defaults.
func ParseTargets(sig, kem string) (Targets, error) {
	t := DefaultTargets()
	if sig != "" {
		s, ok := SigTargets[strings.ToLower(sig)]
		if !ok {
			return t, fmt.Errorf("unknown signature target %q (want %s)", sig, keys(SigTargets))
		}
		t.Sig = s
	}
	if kem != "" {
		k, ok := KEMTargets[strings.ToLower(kem)]
		if !ok {
			return t, fmt.Errorf("unknown KEM target %q (want %s)", kem, keys(KEMTargets))
		}
		t.KEM = k
	}
	return t, nil
}

func keys[V any](m map[string]V) string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return strings.Join(ks, ", ")
}

// objKind is what a source value is, which decides its post-quantum replacement.
type objKind int

const (
	sigSignature objKind = iota // a signature
	sigPublicKey                // a signature public key
	kemPublicKey                // a key-agreement public key (ECDH share)
	anyPublicKey                // a public key of unknown purpose
	ciphertext                  // public-key ciphertext / key transport
	certificate                 // an X.509 certificate (key + signature)
)

// sourceSpec describes a crypto API whose result has a quantum-vulnerable size.
type sourceSpec struct {
	result    int // index of the result that carries the bytes
	kind      objKind
	asset     string // e.g. "Ed25519 signature"
	classical []int  // possible classical sizes in bytes (nil = varies)
	der       int    // DER/SPKI framing added around a raw public key
}

// sources maps rules.ObjectKey symbols to the bytes they produce.
var sources = map[string]sourceSpec{
	"crypto/rsa.SignPKCS1v15":    {kind: sigSignature, asset: "RSA signature", classical: []int{256, 384, 512}},
	"crypto/rsa.SignPSS":         {kind: sigSignature, asset: "RSA signature", classical: []int{256, 384, 512}},
	"crypto/rsa.PrivateKey.Sign": {kind: sigSignature, asset: "RSA signature", classical: []int{256, 384, 512}},
	"crypto/rsa.EncryptOAEP":     {kind: ciphertext, asset: "RSA ciphertext", classical: []int{256, 384, 512}},
	"crypto/rsa.EncryptPKCS1v15": {kind: ciphertext, asset: "RSA ciphertext", classical: []int{256, 384, 512}},

	"crypto/ecdsa.SignASN1":        {kind: sigSignature, asset: "ECDSA signature", classical: []int{64, 72, 96, 104, 132, 139}},
	"crypto/ecdsa.PrivateKey.Sign": {kind: sigSignature, asset: "ECDSA signature", classical: []int{64, 72, 96, 104, 132, 139}},
	"crypto/ecdsa.PublicKey.Bytes": {kind: sigPublicKey, asset: "ECDSA public key", classical: []int{65, 97, 133}},

	"crypto/ed25519.Sign":            {kind: sigSignature, asset: "Ed25519 signature", classical: []int{64}},
	"crypto/ed25519.PrivateKey.Sign": {kind: sigSignature, asset: "Ed25519 signature", classical: []int{64}},
	"crypto/ed25519.GenerateKey":     {kind: sigPublicKey, asset: "Ed25519 public key", classical: []int{32}},

	"crypto/ecdh.PublicKey.Bytes": {kind: kemPublicKey, asset: "ECDH public key", classical: []int{32, 65, 97, 133}},

	"crypto/elliptic.Marshal":           {kind: anyPublicKey, asset: "EC public key", classical: []int{65, 97, 133}},
	"crypto/elliptic.MarshalCompressed": {kind: anyPublicKey, asset: "EC public key", classical: []int{33, 49, 67}},
	"crypto/x509.MarshalPKIXPublicKey":  {kind: anyPublicKey, asset: "public key (SPKI DER)", classical: []int{44, 91, 294, 422}, der: 22},
	"crypto/x509.MarshalPKCS1PublicKey": {kind: anyPublicKey, asset: "RSA public key (PKCS #1)", classical: []int{270, 398}},

	"crypto/x509.CreateCertificate": {kind: certificate, asset: "X.509 certificate (DER)"},
}

// pqSize returns the post-quantum replacement for a source: a lower bound on its
// size, whether that size is exact, and a description.
func (t Targets) pqSize(s sourceSpec) (size int, exact bool, desc string) {
	switch s.kind {
	case sigSignature:
		return t.Sig.Signature, true, t.Sig.Name + " signature"
	case sigPublicKey:
		return t.Sig.PublicKey + s.der, true, t.Sig.Name + " public key"
	case kemPublicKey:
		// The peer that used to send an ECDH share now sends either an
		// encapsulation key or a ciphertext, depending on its role.
		lo := min(t.KEM.EncapsulationKey, t.KEM.Ciphertext)
		return lo + s.der, t.KEM.EncapsulationKey == t.KEM.Ciphertext, t.KEM.Name + " key share"
	case anyPublicKey:
		lo := min(t.Sig.PublicKey, t.KEM.EncapsulationKey)
		return lo + s.der, false, t.Sig.Name + " or " + t.KEM.Name + " public key"
	case ciphertext:
		return t.KEM.Ciphertext, true, t.KEM.Name + " ciphertext"
	case certificate:
		// SubjectPublicKeyInfo + signature; names, extensions and framing add more.
		return t.Sig.PublicKey + t.Sig.Signature, false, t.Sig.Name + " certificate"
	}
	return 0, false, "unknown"
}

// encoding is a size-changing transform applied on the way to a sink.
type encoding struct {
	name  string
	apply func(int) int
	exact bool // false if the output size depends on unknown options (e.g. padding)
}

var (
	// Lower bound: unpadded base64 (RawStdEncoding / RawURLEncoding) is the shortest.
	encBase64 = encoding{"base64", func(n int) int { return (4*n + 2) / 3 }, false}
	encHex    = encoding{"hex", func(n int) int { return 2 * n }, true}
)

// transfers maps library functions that re-encode their input to the transform
// and the argument index (in SSA call arguments, receiver first) of the input.
var transfers = map[string]struct {
	arg int
	enc *encoding // nil: size-preserving
}{
	"encoding/base64.Encoding.EncodeToString": {1, &encBase64},
	"encoding/hex.EncodeToString":             {0, &encHex},
	"bytes.Clone":                             {0, nil},
	"slices.Clone":                            {0, nil},
	"strings.Clone":                           {0, nil},
}

// callSinks are library calls whose arguments have a practical size ceiling.
var callSinks = map[string]struct {
	arg    int
	kind   sinkKind
	limit  int
	detail string
}{
	"net.UDPConn.Write":       {1, sinkDatagram, 1232, "UDP datagram without fragmentation (IPv6 minimum MTU)"},
	"net.UDPConn.WriteTo":     {1, sinkDatagram, 1232, "UDP datagram without fragmentation (IPv6 minimum MTU)"},
	"net.UDPConn.WriteToUDP":  {1, sinkDatagram, 1232, "UDP datagram without fragmentation (IPv6 minimum MTU)"},
	"net.UDPConn.WriteMsgUDP": {1, sinkDatagram, 1232, "UDP datagram without fragmentation (IPv6 minimum MTU)"},
	"net/http.Header.Set":     {2, sinkHeader, 8192, "common per-header size limit (e.g. nginx large_client_header_buffers 8k)"},
	"net/http.Header.Add":     {2, sinkHeader, 8192, "common per-header size limit (e.g. nginx large_client_header_buffers 8k)"},
}

// fieldSinks are struct fields of library types with a practical size ceiling.
var fieldSinks = map[string]struct {
	limit  int
	detail string
}{
	"net/http.Cookie.Value": {4096, "browser per-cookie limit (RFC 6265 recommends at least 4096 bytes)"},
}

func containsInt(xs []int, x int) bool { return slices.Contains(xs, x) }
