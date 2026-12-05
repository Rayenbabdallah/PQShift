// Package rules holds pqshift's detection rules: a table that maps Go symbols to
// cryptographic assets, with the NIST IR 8547 status of each.
//
// Symbol keys are normalized:
//
//	"crypto/rsa.GenerateKey"        package-level function, var, const or type
//	"crypto/rsa.PrivateKey.Sign"    method (pointer and value receivers are the same)
//	"crypto/rsa.*"                  any symbol of that package not matched exactly
//	"github.com/cloudflare/circl/kem/mlkem/..."  that package and every subpackage
//
// Third-party import paths drop their major-version suffix ("/v5"), so one rule
// covers every major version of a module.
package rules

import (
	"fmt"
	"go/types"
	"regexp"
	"sort"
	"strings"

	"github.com/pqshift/pqshift/internal/finding"
)

// Rule maps one or more symbols to a cryptographic asset.
type Rule struct {
	ID        string
	Symbols   []string
	Algorithm string
	Variant   string
	Primitive finding.Primitive
	Functions []finding.Function
	Risk      finding.Risk
	Severity  finding.Severity
	Level     int // NIST PQ security category 1-5 for quantum-safe assets; 0 if not applicable
	Message   string
	Fix       string
	NIST      *finding.Transition
}

// QuantumLevel returns the CycloneDX nistQuantumSecurityLevel for the rule, or nil.
func (r *Rule) QuantumLevel() *int {
	switch {
	case r.Risk == finding.QuantumVulnerable:
		zero := 0
		return &zero
	case r.Level > 0:
		l := r.Level
		return &l
	}
	return nil
}

var (
	tSig = &finding.Transition{DeprecatedAfter: 2030, DisallowedAfter: 2035, FederalDeadline: "2031-12-31",
		Reference: "NIST IR 8547 Table 2"}
	tKE = &finding.Transition{DeprecatedAfter: 2030, DisallowedAfter: 2035, FederalDeadline: "2030-12-31",
		Reference: "NIST IR 8547 Table 4"}
	tPK = &finding.Transition{DeprecatedAfter: 2030, DisallowedAfter: 2035,
		Reference: "NIST IR 8547 Tables 2 and 4"}
	tTLS = &finding.Transition{DeprecatedAfter: 2030, DisallowedAfter: 2035, FederalDeadline: "2030-12-31",
		Reference: "NIST IR 8547 §4.2; OMB M-26-15 requires TLS 1.3 by 2030-01-02"}
	tWeak = &finding.Transition{DisallowedAfter: 2030,
		Reference: "NIST IR 8547 §4.1.3 (112-bit and SHA-1 disallowed in 2030)"}
	tBroken = &finding.Transition{Reference: "SP 800-131A Rev. 2 (not approved)"}
)

const (
	fixSig = "Plan migration to ML-DSA (FIPS 204, crypto/mldsa) or SLH-DSA (FIPS 205); " +
		"use dual signatures while verifiers upgrade."
	fixKE = "Migrate to ML-KEM-768 (FIPS 203, crypto/mlkem), ideally as an X25519+ML-KEM-768 hybrid " +
		"(crypto/hpke MLKEM768X25519, or tls.X25519MLKEM768 for TLS)."
	fixRSAEnc = "Replace RSA key transport with ML-KEM-768 encapsulation (crypto/mlkem), " +
		"or crypto/hpke with the MLKEM768X25519 KEM."
	fixHash   = "Use SHA-256 or stronger (SHA-2 or SHA-3 with at least 256-bit output)."
	fixCipher = "Use AES-GCM or ChaCha20-Poly1305. AES-128 is acceptable post-quantum (Category 1)."
	fixAnyKey = "The key type is decided at runtime; trace where this key is used to classify it."
	fixCert   = "Certificate signatures follow the signer's key type; plan ML-DSA or composite certificates with your CA."
	fixTLS    = "Leave CurvePreferences nil (Go defaults include X25519MLKEM768) or list tls.X25519MLKEM768 first."
	fixTLSVer = "Allow TLS 1.3: hybrid ML-KEM key exchange is only negotiated in TLS 1.3."
	fixGoMod  = "Raise the go directive to 1.24 or later, or set `godebug tlsmlkem=1` in go.mod."
)

func syms(pkg string, names ...string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = pkg + "." + n
	}
	return out
}

func fns(f ...finding.Function) []finding.Function { return f }

// variant expands one rule template into one rule per (symbol, variant) pair.
type variant struct {
	symbol  string
	variant string
	level   int
}

func expand(base Rule, vs ...variant) []Rule {
	out := make([]Rule, 0, len(vs))
	for _, v := range vs {
		r := base
		r.Symbols = []string{v.symbol}
		r.Variant = v.variant
		if v.level != 0 {
			r.Level = v.level
		}
		out = append(out, r)
	}
	return out
}

const (
	qv     = finding.QuantumVulnerable
	weak   = finding.ClassicalWeak
	safe   = finding.QuantumSafe
	hybrid = finding.Hybrid
	unk    = finding.Unknown
)

func buildTable() []Rule {
	var t []Rule
	add := func(rs ...Rule) { t = append(t, rs...) }

	// ---- RSA: FIPS 186 signatures, SP 800-56B key transport -------------------------
	const rsa = "crypto/rsa"
	add(
		Rule{ID: "PQ-RSA", Symbols: []string{rsa + ".*"}, Algorithm: "RSA", Primitive: finding.UnknownPrimitive,
			Risk: qv, Severity: finding.Medium, NIST: tPK, Fix: fixSig,
			Message: "RSA is broken by Shor's algorithm."},
		Rule{ID: "PQ-RSA-KEYGEN", Symbols: syms(rsa, "GenerateKey", "GenerateMultiPrimeKey"),
			Algorithm: "RSA", Primitive: finding.UnknownPrimitive, Functions: fns(finding.KeyGen),
			Risk: qv, Severity: finding.Medium, NIST: tPK, Fix: fixSig,
			Message: "RSA key generation: every RSA key is quantum-vulnerable."},
		Rule{ID: "PQ-RSA-SIGN", Symbols: syms(rsa, "SignPKCS1v15", "SignPSS", "PrivateKey.Sign"),
			Algorithm: "RSA", Variant: "signature", Primitive: finding.Signature, Functions: fns(finding.Sign),
			Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig,
			Message: "RSA signature generation is quantum-vulnerable."},
		Rule{ID: "PQ-RSA-VERIFY", Symbols: syms(rsa, "VerifyPKCS1v15", "VerifyPSS"),
			Algorithm: "RSA", Variant: "signature", Primitive: finding.Signature, Functions: fns(finding.Verify),
			Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig,
			Message: "RSA signature verification is quantum-vulnerable (legacy verification may stay after 2035)."},
		Rule{ID: "PQ-RSA-ENCRYPT",
			Symbols: syms(rsa, "EncryptOAEP", "EncryptPKCS1v15", "DecryptOAEP", "DecryptPKCS1v15",
				"DecryptPKCS1v15SessionKey", "PrivateKey.Decrypt"),
			Algorithm: "RSA", Variant: "encryption", Primitive: finding.PKE,
			Functions: fns(finding.Encrypt, finding.Decrypt),
			Risk:      qv, Severity: finding.High, NIST: tKE, Fix: fixRSAEnc,
			Message: "RSA encryption/key transport is exposed to harvest-now-decrypt-later."},
	)

	// ---- ECDSA ----------------------------------------------------------------------
	const ecdsa = "crypto/ecdsa"
	add(
		Rule{ID: "PQ-ECDSA", Symbols: []string{ecdsa + ".*"}, Algorithm: "ECDSA", Primitive: finding.Signature,
			Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig,
			Message: "ECDSA is broken by Shor's algorithm."},
		Rule{ID: "PQ-ECDSA-KEYGEN", Symbols: syms(ecdsa, "GenerateKey"), Algorithm: "ECDSA",
			Primitive: finding.Signature, Functions: fns(finding.KeyGen),
			Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig,
			Message: "ECDSA key generation."},
		Rule{ID: "PQ-ECDSA-SIGN", Symbols: syms(ecdsa, "Sign", "SignASN1", "PrivateKey.Sign"), Algorithm: "ECDSA",
			Primitive: finding.Signature, Functions: fns(finding.Sign),
			Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig,
			Message: "ECDSA signature generation is quantum-vulnerable."},
		Rule{ID: "PQ-ECDSA-VERIFY", Symbols: syms(ecdsa, "Verify", "VerifyASN1"), Algorithm: "ECDSA",
			Primitive: finding.Signature, Functions: fns(finding.Verify),
			Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig,
			Message: "ECDSA signature verification is quantum-vulnerable."},
		Rule{ID: "PQ-ECDSA-ECDH", Symbols: syms(ecdsa, "PrivateKey.ECDH", "PublicKey.ECDH"), Algorithm: "ECDH",
			Primitive: finding.KeyAgree, Functions: fns(finding.KeyDerive),
			Risk: qv, Severity: finding.High, NIST: tKE, Fix: fixKE,
			Message: "ECDSA key converted for ECDH key agreement (harvest-now-decrypt-later)."},
	)

	// ---- EdDSA ----------------------------------------------------------------------
	edBase := Rule{ID: "PQ-EDDSA", Algorithm: "EdDSA", Variant: "Ed25519", Primitive: finding.Signature,
		Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig, Message: "Ed25519 is broken by Shor's algorithm."}
	for _, pkg := range []string{"crypto/ed25519", "golang.org/x/crypto/ed25519"} {
		r := edBase
		r.Symbols = []string{pkg + ".*"}
		add(r)
		r = edBase
		r.ID, r.Symbols, r.Functions = "PQ-EDDSA-KEYGEN", syms(pkg, "GenerateKey", "NewKeyFromSeed"), fns(finding.KeyGen)
		r.Message = "Ed25519 key generation."
		add(r)
		r = edBase
		r.ID, r.Symbols, r.Functions = "PQ-EDDSA-SIGN", syms(pkg, "Sign", "PrivateKey.Sign"), fns(finding.Sign)
		r.Message = "Ed25519 signature generation is quantum-vulnerable."
		add(r)
		r = edBase
		r.ID, r.Symbols, r.Functions = "PQ-EDDSA-VERIFY", syms(pkg, "Verify", "VerifyWithOptions"), fns(finding.Verify)
		r.Message = "Ed25519 signature verification is quantum-vulnerable."
		add(r)
	}

	// ---- ECDH (crypto/ecdh) ------------------------------------------------------------
	const ecdh = "crypto/ecdh"
	ecdhBase := Rule{ID: "PQ-ECDH", Algorithm: "ECDH", Primitive: finding.KeyAgree,
		Risk: qv, Severity: finding.High, NIST: tKE, Fix: fixKE,
		Message: "Elliptic-curve Diffie-Hellman is exposed to harvest-now-decrypt-later."}
	r := ecdhBase
	r.Symbols = []string{ecdh + ".*"}
	add(r)
	curve := ecdhBase
	curve.ID = "PQ-ECDH-CURVE"
	add(expand(curve,
		variant{symbol: ecdh + ".P256", variant: "P-256"},
		variant{symbol: ecdh + ".P384", variant: "P-384"},
		variant{symbol: ecdh + ".P521", variant: "P-521"},
		variant{symbol: ecdh + ".X25519", variant: "X25519"},
	)...)
	r = ecdhBase
	r.ID, r.Symbols, r.Functions = "PQ-ECDH-KEYGEN", syms(ecdh, "Curve.GenerateKey", "Curve.NewPrivateKey"), fns(finding.KeyGen)
	add(r)
	r = ecdhBase
	r.ID, r.Symbols, r.Functions = "PQ-ECDH-EXCHANGE", syms(ecdh, "PrivateKey.ECDH"), fns(finding.KeyDerive)
	add(r)

	// ---- crypto/elliptic (low-level, deprecated APIs) ----------------------------------
	const elliptic = "crypto/elliptic"
	ecc := Rule{ID: "PQ-ECC", Algorithm: "ECC", Primitive: finding.OtherPrimitive,
		Risk: qv, Severity: finding.Medium, NIST: tPK, Fix: fixKE + " For signatures: " + fixSig,
		Message: "Elliptic-curve cryptography is broken by Shor's algorithm."}
	r = ecc
	r.Symbols = []string{elliptic + ".*"}
	add(r)
	add(expand(ecc,
		variant{symbol: elliptic + ".P224", variant: "P-224"},
		variant{symbol: elliptic + ".P256", variant: "P-256"},
		variant{symbol: elliptic + ".P384", variant: "P-384"},
		variant{symbol: elliptic + ".P521", variant: "P-521"},
	)...)

	// ---- DSA (already removed from FIPS 186-5 for signing) -----------------------------
	add(Rule{ID: "PQ-DSA", Symbols: []string{"crypto/dsa.*"}, Algorithm: "DSA", Primitive: finding.Signature,
		Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig,
		Message: "DSA is quantum-vulnerable and no longer approved for signature generation (FIPS 186-5)."})

	// ---- crypto/x509 ----------------------------------------------------------------
	const x509 = "crypto/x509"
	add(
		Rule{ID: "PQ-X509-SIGN", Symbols: syms(x509, "CreateCertificate", "CreateCertificateRequest", "CreateRevocationList"),
			Algorithm: "X.509 signature", Primitive: finding.Signature, Functions: fns(finding.Sign),
			Risk: unk, Severity: finding.Medium, NIST: tSig, Fix: fixCert,
			Message: "Certificate/CSR/CRL signing: quantum-vulnerable unless the signer key is post-quantum."},
		Rule{ID: "PQ-X509-RSAKEY",
			Symbols:   syms(x509, "ParsePKCS1PrivateKey", "ParsePKCS1PublicKey", "MarshalPKCS1PrivateKey", "MarshalPKCS1PublicKey"),
			Algorithm: "RSA", Primitive: finding.UnknownPrimitive, Functions: fns(finding.OtherFunction),
			Risk: qv, Severity: finding.Medium, NIST: tPK, Fix: fixSig,
			Message: "RSA key (PKCS #1) serialization."},
		Rule{ID: "PQ-X509-ECKEY", Symbols: syms(x509, "ParseECPrivateKey", "MarshalECPrivateKey"),
			Algorithm: "ECC", Primitive: finding.OtherPrimitive, Functions: fns(finding.OtherFunction),
			Risk: qv, Severity: finding.Medium, NIST: tPK, Fix: fixSig,
			Message: "EC private key (SEC 1) serialization."},
		Rule{ID: "PQ-X509-ANYKEY",
			Symbols:   syms(x509, "ParsePKCS8PrivateKey", "MarshalPKCS8PrivateKey", "ParsePKIXPublicKey", "MarshalPKIXPublicKey"),
			Algorithm: "unknown", Primitive: finding.UnknownPrimitive, Functions: fns(finding.OtherFunction),
			Risk: unk, Severity: finding.Low, Fix: fixAnyKey,
			Message: "Generic key (PKCS #8 / PKIX) serialization: algorithm decided at runtime."},
	)
	x509sig := Rule{ID: "PQ-X509-SIGALG", Primitive: finding.Signature, Risk: qv, Severity: finding.Medium,
		NIST: tSig, Fix: fixSig, Message: "Quantum-vulnerable X.509 signature algorithm."}
	for _, a := range []struct{ alg, variant string }{
		{"RSA", "SHA256WithRSA"}, {"RSA", "SHA384WithRSA"}, {"RSA", "SHA512WithRSA"},
		{"RSA", "SHA256WithRSAPSS"}, {"RSA", "SHA384WithRSAPSS"}, {"RSA", "SHA512WithRSAPSS"},
		{"RSA", "SHA1WithRSA"}, {"RSA", "MD5WithRSA"},
		{"ECDSA", "ECDSAWithSHA256"}, {"ECDSA", "ECDSAWithSHA384"}, {"ECDSA", "ECDSAWithSHA512"}, {"ECDSA", "ECDSAWithSHA1"},
		{"EdDSA", "PureEd25519"}, {"DSA", "DSAWithSHA1"}, {"DSA", "DSAWithSHA256"},
	} {
		r := x509sig
		r.Algorithm, r.Variant, r.Symbols = a.alg, a.variant, []string{x509 + "." + a.variant}
		add(r)
	}
	x509pk := Rule{ID: "PQ-X509-PKALG", Primitive: finding.UnknownPrimitive, Risk: qv, Severity: finding.Medium,
		NIST: tPK, Fix: fixSig, Message: "Quantum-vulnerable public-key algorithm identifier."}
	for _, a := range []struct{ sym, alg string }{{"RSA", "RSA"}, {"ECDSA", "ECDSA"}, {"Ed25519", "EdDSA"}, {"DSA", "DSA"}} {
		r := x509pk
		r.Algorithm, r.Symbols = a.alg, []string{x509 + "." + a.sym}
		add(r)
	}

	// ---- crypto/tls: static-RSA cipher suites ------------------------------------------
	add(Rule{ID: "PQ-TLS-RSA-KEX",
		Symbols: syms("crypto/tls", "TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
			"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA256",
			"TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384"),
		Algorithm: "RSA", Variant: "TLS key transport", Primitive: finding.PKE, Functions: fns(finding.Encrypt),
		Risk: qv, Severity: finding.High, NIST: tKE,
		Fix:     "Remove static-RSA suites and allow TLS 1.3, where Go negotiates X25519MLKEM768 by default.",
		Message: "Static-RSA TLS cipher suite: no forward secrecy and quantum-vulnerable key transport."})

	// ---- Rules emitted by the config analyzers (no symbols) ------------------------------
	add(
		Rule{ID: "PQ-TLS-CURVES", Algorithm: "TLS", Variant: "key exchange", Primitive: finding.KeyAgree,
			Risk: qv, Severity: finding.High, NIST: tTLS, Fix: fixTLS,
			Message: "tls.Config.CurvePreferences lists only quantum-vulnerable groups."},
		Rule{ID: "PQ-TLS-CURVES-DYNAMIC", Algorithm: "TLS", Variant: "key exchange", Primitive: finding.KeyAgree,
			Risk: unk, Severity: finding.Low, NIST: tTLS, Fix: fixTLS,
			Message: "tls.Config.CurvePreferences is set from a non-literal value; cannot verify a hybrid group is included."},
		Rule{ID: "PQ-TLS-MAXVERSION", Algorithm: "TLS", Variant: "protocol version", Primitive: finding.KeyAgree,
			Risk: qv, Severity: finding.High, NIST: tTLS, Fix: fixTLSVer,
			Message: "tls.Config.MaxVersion is below TLS 1.3, which rules out post-quantum key exchange."},
		Rule{ID: "PQ-TLS-HYBRID", Algorithm: "TLS", Variant: "hybrid key exchange", Primitive: finding.KEM,
			Risk: hybrid, Severity: finding.Info, Level: 3,
			Message: "tls.Config enables a hybrid post-quantum key exchange group."},
		Rule{ID: "PQ-GO-TLSMLKEM", Algorithm: "TLS", Variant: "Go default key exchange", Primitive: finding.KeyAgree,
			Risk: qv, Severity: finding.High, NIST: tTLS, Fix: fixGoMod,
			Message: "This module's go directive turns off Go's default X25519MLKEM768 TLS key exchange (GODEBUG tlsmlkem=0)."},
		Rule{ID: "PQ-GO-GODEBUG", Algorithm: "TLS", Variant: "Go default key exchange", Primitive: finding.KeyAgree,
			Risk: qv, Severity: finding.High, NIST: tTLS, Fix: "Remove the tlsmlkem=0 setting.",
			Message: "GODEBUG tlsmlkem=0 turns off post-quantum TLS key exchange."},
	)

	// ---- Post-quantum and hybrid (inventory) --------------------------------------------
	const mlkem = "crypto/mlkem"
	mlkemBase := Rule{ID: "PQ-MLKEM", Algorithm: "ML-KEM", Primitive: finding.KEM, Risk: safe, Severity: finding.Info,
		Message: "ML-KEM (FIPS 203) post-quantum key encapsulation."}
	r = mlkemBase
	r.Symbols = []string{mlkem + ".*"}
	add(r)
	for _, n := range []string{"GenerateKey768", "NewDecapsulationKey768", "NewEncapsulationKey768",
		"DecapsulationKey768", "EncapsulationKey768"} {
		add(expand(mlkemBase, variant{symbol: mlkem + "." + n, variant: "ML-KEM-768", level: 3})...)
	}
	for _, n := range []string{"GenerateKey1024", "NewDecapsulationKey1024", "NewEncapsulationKey1024",
		"DecapsulationKey1024", "EncapsulationKey1024"} {
		add(expand(mlkemBase, variant{symbol: mlkem + "." + n, variant: "ML-KEM-1024", level: 5})...)
	}

	const mldsa = "crypto/mldsa"
	mldsaBase := Rule{ID: "PQ-MLDSA", Algorithm: "ML-DSA", Primitive: finding.Signature, Risk: safe, Severity: finding.Info,
		Message: "ML-DSA (FIPS 204) post-quantum signature."}
	r = mldsaBase
	r.Symbols = []string{mldsa + ".*"}
	add(r)
	add(expand(mldsaBase,
		variant{symbol: mldsa + ".MLDSA44", variant: "ML-DSA-44", level: 2},
		variant{symbol: mldsa + ".MLDSA65", variant: "ML-DSA-65", level: 3},
		variant{symbol: mldsa + ".MLDSA87", variant: "ML-DSA-87", level: 5},
	)...)

	const hpke = "crypto/hpke"
	add(Rule{ID: "PQ-HPKE-DHKEM", Symbols: syms(hpke, "DHKEM", "NewDHKEMPrivateKey", "NewDHKEMPublicKey"),
		Algorithm: "HPKE", Variant: "DHKEM", Primitive: finding.KEM, Functions: fns(finding.Encapsulate),
		Risk: qv, Severity: finding.High, NIST: tKE, Fix: "Use hpke.MLKEM768X25519() (hybrid) or hpke.MLKEM768().",
		Message: "HPKE with a classical DH-based KEM is exposed to harvest-now-decrypt-later."})
	add(expand(Rule{ID: "PQ-HPKE-HYBRID", Algorithm: "HPKE", Primitive: finding.KEM, Risk: hybrid, Severity: finding.Info,
		Message: "HPKE with a hybrid ML-KEM KEM."},
		variant{symbol: hpke + ".MLKEM768X25519", variant: "ML-KEM-768+X25519", level: 3},
		variant{symbol: hpke + ".MLKEM768P256", variant: "ML-KEM-768+P-256", level: 3},
		variant{symbol: hpke + ".MLKEM1024P384", variant: "ML-KEM-1024+P-384", level: 5},
		variant{symbol: hpke + ".NewHybridPrivateKey", variant: "hybrid"},
		variant{symbol: hpke + ".NewHybridPublicKey", variant: "hybrid"},
	)...)
	add(expand(Rule{ID: "PQ-HPKE-MLKEM", Algorithm: "HPKE", Primitive: finding.KEM, Risk: safe, Severity: finding.Info,
		Message: "HPKE with an ML-KEM KEM."},
		variant{symbol: hpke + ".MLKEM768", variant: "ML-KEM-768", level: 3},
		variant{symbol: hpke + ".MLKEM1024", variant: "ML-KEM-1024", level: 5},
		variant{symbol: hpke + ".NewMLKEMPrivateKey", variant: "ML-KEM"},
		variant{symbol: hpke + ".NewMLKEMPublicKey", variant: "ML-KEM"},
	)...)

	// Cloudflare CIRCL.
	add(
		Rule{ID: "PQ-CIRCL-MLKEM", Symbols: []string{"github.com/cloudflare/circl/kem/mlkem/..."},
			Algorithm: "ML-KEM", Primitive: finding.KEM, Risk: safe, Severity: finding.Info,
			Message: "ML-KEM (CIRCL) post-quantum key encapsulation."},
		Rule{ID: "PQ-CIRCL-MLDSA", Symbols: []string{"github.com/cloudflare/circl/sign/mldsa/..."},
			Algorithm: "ML-DSA", Primitive: finding.Signature, Risk: safe, Severity: finding.Info,
			Message: "ML-DSA (CIRCL) post-quantum signature."},
		Rule{ID: "PQ-CIRCL-SLHDSA", Symbols: []string{"github.com/cloudflare/circl/sign/slhdsa/..."},
			Algorithm: "SLH-DSA", Primitive: finding.Signature, Risk: safe, Severity: finding.Info,
			Message: "SLH-DSA (CIRCL) post-quantum signature."},
		Rule{ID: "PQ-CIRCL-HYBRID", Symbols: []string{"github.com/cloudflare/circl/kem/hybrid/..."},
			Algorithm: "hybrid KEM", Primitive: finding.KEM, Risk: hybrid, Severity: finding.Info,
			Message: "CIRCL hybrid KEM."},
	)

	// ---- golang.org/x/crypto ------------------------------------------------------------
	add(
		Rule{ID: "PQ-X25519", Symbols: []string{"golang.org/x/crypto/curve25519.*"}, Algorithm: "ECDH", Variant: "X25519",
			Primitive: finding.KeyAgree, Functions: fns(finding.KeyDerive),
			Risk: qv, Severity: finding.High, NIST: tKE, Fix: fixKE,
			Message: "X25519 key agreement is exposed to harvest-now-decrypt-later."},
		Rule{ID: "PQ-NACL-BOX", Symbols: []string{"golang.org/x/crypto/nacl/box.*"}, Algorithm: "NaCl box",
			Variant: "X25519", Primitive: finding.PKE, Functions: fns(finding.Encrypt, finding.Decrypt),
			Risk: qv, Severity: finding.High, NIST: tKE, Fix: "Use crypto/hpke with the MLKEM768X25519 KEM.",
			Message: "NaCl box public-key encryption relies on X25519 (harvest-now-decrypt-later)."},
	)
	sshKey := Rule{ID: "PQ-SSH-KEYALG", Primitive: finding.Signature, Risk: qv, Severity: finding.Medium, NIST: tSig,
		Fix: fixSig, Message: "Quantum-vulnerable SSH host/user key algorithm."}
	for _, a := range []struct{ sym, alg, variant string }{
		{"KeyAlgoRSA", "RSA", "ssh-rsa"}, {"KeyAlgoRSASHA256", "RSA", "rsa-sha2-256"}, {"KeyAlgoRSASHA512", "RSA", "rsa-sha2-512"},
		{"KeyAlgoDSA", "DSA", "ssh-dss"},
		{"KeyAlgoECDSA256", "ECDSA", "nistp256"}, {"KeyAlgoECDSA384", "ECDSA", "nistp384"}, {"KeyAlgoECDSA521", "ECDSA", "nistp521"},
		{"KeyAlgoSKECDSA256", "ECDSA", "sk-nistp256"},
		{"KeyAlgoED25519", "EdDSA", "Ed25519"}, {"KeyAlgoSKED25519", "EdDSA", "sk-Ed25519"},
	} {
		r := sshKey
		r.Algorithm, r.Variant, r.Symbols = a.alg, a.variant, []string{"golang.org/x/crypto/ssh." + a.sym}
		add(r)
	}

	// ---- JWT (github.com/golang-jwt/jwt, all major versions) ------------------------------
	const jwt = "github.com/golang-jwt/jwt"
	jwtSig := Rule{ID: "PQ-JWT-ALG", Primitive: finding.Signature, Functions: fns(finding.Sign, finding.Verify),
		Risk: qv, Severity: finding.Medium, NIST: tSig,
		Fix:     "Plan for ML-DSA JWS (draft IETF JOSE work). Keep the algorithm configurable so tokens can switch.",
		Message: "Quantum-vulnerable JWT signing algorithm."}
	for _, a := range []struct{ sym, alg, variant string }{
		{"SigningMethodRS256", "RSA", "RS256"}, {"SigningMethodRS384", "RSA", "RS384"}, {"SigningMethodRS512", "RSA", "RS512"},
		{"SigningMethodPS256", "RSA", "PS256"}, {"SigningMethodPS384", "RSA", "PS384"}, {"SigningMethodPS512", "RSA", "PS512"},
		{"SigningMethodES256", "ECDSA", "ES256"}, {"SigningMethodES384", "ECDSA", "ES384"}, {"SigningMethodES512", "ECDSA", "ES512"},
		{"SigningMethodEdDSA", "EdDSA", "EdDSA"},
	} {
		r := jwtSig
		r.Algorithm, r.Variant, r.Symbols = a.alg, a.variant, []string{jwt + "." + a.sym}
		add(r)
	}
	jwtKey := Rule{ID: "PQ-JWT-KEY", Primitive: finding.Signature, Functions: fns(finding.OtherFunction),
		Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixSig, Message: "JWT signing key parsing."}
	for _, a := range []struct {
		alg   string
		names []string
	}{
		{"RSA", []string{"ParseRSAPrivateKeyFromPEM", "ParseRSAPublicKeyFromPEM", "ParseRSAPrivateKeyFromPEMWithPassword"}},
		{"ECDSA", []string{"ParseECPrivateKeyFromPEM", "ParseECPublicKeyFromPEM"}},
		{"EdDSA", []string{"ParseEdPrivateKeyFromPEM", "ParseEdPublicKeyFromPEM"}},
	} {
		r := jwtKey
		r.Algorithm, r.Variant, r.Symbols = a.alg, "JWT key", syms(jwt, a.names...)
		add(r)
	}

	// ---- DNSSEC (github.com/miekg/dns) ---------------------------------------------------
	// Every DNSSEC algorithm in use today is RSA, ECDSA or EdDSA, so signing,
	// verification and keys are quantum-vulnerable whichever the zone picked.
	const dns = "github.com/miekg/dns"
	const fixDNSSEC = "No post-quantum DNSSEC algorithm is standardized yet. Automate key and algorithm rollovers now so zones can switch when one is, and keep resolvers able to validate new algorithms."
	add(
		Rule{ID: "PQ-DNSSEC-SIGN", Symbols: syms(dns, "RRSIG.Sign", "SIG.Sign"), Algorithm: "DNSSEC", Variant: "RRSIG",
			Primitive: finding.Signature, Functions: fns(finding.Sign), Risk: qv, Severity: finding.Medium, NIST: tSig,
			Fix: fixDNSSEC, Message: "DNSSEC signing with a quantum-vulnerable algorithm (RSA, ECDSA or EdDSA)."},
		Rule{ID: "PQ-DNSSEC-VERIFY", Symbols: syms(dns, "RRSIG.Verify", "SIG.Verify"), Algorithm: "DNSSEC", Variant: "RRSIG",
			Primitive: finding.Signature, Functions: fns(finding.Verify), Risk: qv, Severity: finding.Medium, NIST: tSig,
			Fix: fixDNSSEC, Message: "DNSSEC validation of quantum-vulnerable signatures (RSA, ECDSA or EdDSA)."},
		Rule{ID: "PQ-DNSSEC-KEY", Symbols: syms(dns, "DNSKEY.Generate", "DNSKEY.NewPrivateKey", "DNSKEY.ReadPrivateKey"),
			Algorithm: "DNSSEC", Variant: "DNSKEY", Primitive: finding.Signature, Functions: fns(finding.KeyGen),
			Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixDNSSEC,
			Message: "DNSSEC key generation or loading for a quantum-vulnerable algorithm."},
	)
	dnsAlg := Rule{ID: "PQ-DNSSEC-ALG", Primitive: finding.Signature, Functions: fns(finding.Sign, finding.Verify),
		Risk: qv, Severity: finding.Medium, NIST: tSig, Fix: fixDNSSEC, Message: "Quantum-vulnerable DNSSEC algorithm."}
	for _, a := range []struct{ sym, alg, variant string }{
		{"RSAMD5", "RSA", "RSAMD5"}, {"RSASHA1", "RSA", "RSASHA1"}, {"RSASHA1NSEC3SHA1", "RSA", "RSASHA1-NSEC3-SHA1"},
		{"RSASHA256", "RSA", "RSASHA256"}, {"RSASHA512", "RSA", "RSASHA512"},
		{"DSA", "DSA", "DSA"}, {"DSANSEC3SHA1", "DSA", "DSA-NSEC3-SHA1"},
		{"ECDSAP256SHA256", "ECDSA", "ECDSAP256SHA256"}, {"ECDSAP384SHA384", "ECDSA", "ECDSAP384SHA384"},
		{"ED25519", "EdDSA", "ED25519"}, {"ED448", "EdDSA", "ED448"},
	} {
		r := dnsAlg
		r.Algorithm, r.Variant, r.Symbols = a.alg, a.variant, []string{dns + "." + a.sym}
		add(r)
	}

	// ---- Weak classical primitives (NIST IR 8547 §4.1.3) ---------------------------------
	hash := Rule{ID: "PQ-WEAK-HASH", Primitive: finding.Hash, Functions: fns(finding.Digest),
		Risk: weak, Severity: finding.Medium, NIST: tWeak, Fix: fixHash}
	for _, h := range []struct {
		alg     string
		symbols []string
		msg     string
	}{
		{"MD5", []string{"crypto/md5.*", "crypto.MD5", "crypto.MD5SHA1"}, "MD5 is broken and not approved."},
		{"MD4", []string{"crypto.MD4", "golang.org/x/crypto/md4.*"}, "MD4 is broken and not approved."},
		{"SHA-1", []string{"crypto/sha1.*", "crypto.SHA1"}, "SHA-1 is deprecated and disallowed in FIPS modules after 2030."},
		{"SHA-224", []string{"crypto/sha256.Sum224", "crypto/sha256.New224", "crypto.SHA224"},
			"SHA-224 gives 112-bit collision security, which is disallowed in 2030."},
		{"SHA-512/224", []string{"crypto/sha512.Sum512_224", "crypto/sha512.New512_224", "crypto.SHA512_224"},
			"SHA-512/224 gives 112-bit collision security, which is disallowed in 2030."},
		{"SHA3-224", []string{"crypto/sha3.Sum224", "crypto/sha3.New224", "crypto.SHA3_224"},
			"SHA3-224 gives 112-bit collision security, which is disallowed in 2030."},
		{"RIPEMD-160", []string{"crypto.RIPEMD160", "golang.org/x/crypto/ripemd160.*"}, "RIPEMD-160 is not NIST-approved."},
	} {
		r := hash
		r.Algorithm, r.Symbols, r.Message = h.alg, h.symbols, h.msg
		if h.alg == "MD5" || h.alg == "MD4" || h.alg == "RIPEMD-160" {
			r.NIST = tBroken
		}
		add(r)
	}
	add(
		Rule{ID: "PQ-WEAK-CIPHER", Symbols: []string{"crypto/des.*"}, Algorithm: "DES/3DES",
			Primitive: finding.BlockCipher, Functions: fns(finding.Encrypt, finding.Decrypt),
			Risk: weak, Severity: finding.Medium, NIST: tBroken, Fix: fixCipher,
			Message: "DES and 3DES (TDEA) are no longer approved for encryption."},
		Rule{ID: "PQ-WEAK-CIPHER", Symbols: []string{"crypto/rc4.*"}, Algorithm: "RC4",
			Primitive: finding.StreamCipher, Functions: fns(finding.Encrypt, finding.Decrypt),
			Risk: weak, Severity: finding.Medium, NIST: tBroken, Fix: fixCipher,
			Message: "RC4 is broken and not approved."},
	)
	return t
}

var (
	table    = buildTable()
	exact    = map[string]*Rule{}
	pkgWild  = map[string]*Rule{}
	treeWild = map[string]*Rule{}
	byID     = map[string]*Rule{}
)

func init() {
	for i := range table {
		r := &table[i]
		if _, ok := byID[r.ID]; !ok {
			byID[r.ID] = r
		}
		for _, s := range r.Symbols {
			m, key := exact, s
			switch {
			case strings.HasSuffix(s, ".*"):
				m, key = pkgWild, strings.TrimSuffix(s, ".*")
			case strings.HasSuffix(s, "/..."):
				m, key = treeWild, strings.TrimSuffix(s, "/...")
			}
			if prev, dup := m[key]; dup {
				panic(fmt.Sprintf("rules: symbol %q in both %s and %s", s, prev.ID, r.ID))
			}
			m[key] = r
		}
	}
}

var majorVersion = regexp.MustCompile(`/v([2-9]|[1-9][0-9]+)$`)

// NormalizePath drops a module major-version suffix from a third-party import path.
func NormalizePath(path string) string {
	first, _, _ := strings.Cut(path, "/")
	if !strings.Contains(first, ".") { // standard library
		return path
	}
	return majorVersion.ReplaceAllString(path, "")
}

// Lookup finds the rule for a normalized symbol key declared in pkgPath.
func Lookup(pkgPath, key string) *Rule {
	if r := exact[key]; r != nil {
		return r
	}
	p := NormalizePath(pkgPath)
	if r := pkgWild[p]; r != nil {
		return r
	}
	for {
		if r := treeWild[p]; r != nil {
			return r
		}
		i := strings.LastIndex(p, "/")
		if i < 0 {
			return nil
		}
		p = p[:i]
	}
}

// ByID returns the first rule with the given ID, or nil.
func ByID(id string) *Rule { return byID[id] }

// All returns every rule, sorted by ID and then by symbol.
func All() []*Rule {
	out := make([]*Rule, len(table))
	for i := range table {
		out[i] = &table[i]
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return strings.Join(out[i].Symbols, ",") < strings.Join(out[j].Symbols, ",")
	})
	return out
}

// ObjectKey returns the normalized symbol key for a package-level object or
// method, or "" for objects rules never match (struct fields, local objects,
// methods of unnamed interfaces).
func ObjectKey(obj types.Object) string {
	if obj == nil || obj.Pkg() == nil {
		return ""
	}
	pkg := NormalizePath(obj.Pkg().Path())
	switch o := obj.(type) {
	case *types.Func:
		if sig, _ := o.Type().(*types.Signature); sig != nil && sig.Recv() != nil {
			t := sig.Recv().Type()
			if p, ok := t.(*types.Pointer); ok {
				t = p.Elem()
			}
			named, ok := types.Unalias(t).(*types.Named)
			if !ok {
				return ""
			}
			return pkg + "." + named.Obj().Name() + "." + o.Name()
		}
		return pkg + "." + o.Name()
	case *types.TypeName, *types.Const:
		return pkg + "." + o.Name()
	case *types.Var:
		if o.IsField() || o.Parent() != o.Pkg().Scope() {
			return ""
		}
		return pkg + "." + o.Name()
	}
	return ""
}
