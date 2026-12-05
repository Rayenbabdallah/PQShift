// Package finding defines the data model shared by pqshift's analyzers and reporters.
package finding

import (
	"fmt"
	"strings"
)

// Severity orders findings by migration urgency.
type Severity int

const (
	Info   Severity = iota // inventory only (e.g. quantum-safe usage)
	Low                    // inventory, low urgency (e.g. type references)
	Medium                 // quantum-vulnerable signatures, weak classical primitives
	High                   // quantum-vulnerable key establishment (harvest-now-decrypt-later)
)

var severityNames = [...]string{"info", "low", "medium", "high"}

func (s Severity) String() string {
	if s < Info || s > High {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// MarshalText encodes the severity by name in JSON output.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText decodes a severity name, so JSON reports can be read back.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ParseSeverity parses a severity name, case-insensitively.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(s, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want info, low, medium or high)", s)
}

// Risk classifies why a finding matters.
type Risk string

const (
	QuantumVulnerable Risk = "quantum-vulnerable" // broken by Shor's algorithm
	ClassicalWeak     Risk = "classical-weak"     // weak or disallowed even without a quantum computer
	Hybrid            Risk = "hybrid"             // classical + post-quantum combination
	QuantumSafe       Risk = "quantum-safe"       // NIST post-quantum standard
	Unknown           Risk = "unknown"            // algorithm decided at runtime
)

// Primitive uses the CycloneDX 1.6 algorithmProperties.primitive vocabulary.
type Primitive string

const (
	Signature        Primitive = "signature"
	PKE              Primitive = "pke"
	KeyAgree         Primitive = "key-agree"
	KEM              Primitive = "kem"
	Hash             Primitive = "hash"
	BlockCipher      Primitive = "block-cipher"
	StreamCipher     Primitive = "stream-cipher"
	OtherPrimitive   Primitive = "other"
	UnknownPrimitive Primitive = "unknown"
)

// Function uses the CycloneDX 1.6 cryptoFunctions vocabulary.
type Function string

const (
	KeyGen        Function = "keygen"
	Sign          Function = "sign"
	Verify        Function = "verify"
	Encrypt       Function = "encrypt"
	Decrypt       Function = "decrypt"
	Encapsulate   Function = "encapsulate"
	Decapsulate   Function = "decapsulate"
	KeyDerive     Function = "keyderive"
	Digest        Function = "digest"
	OtherFunction Function = "other"
)

// Kind says what sort of code construct produced the finding.
type Kind string

const (
	Call    Kind = "call"   // a function or method is referenced
	TypeRef Kind = "type"   // a crypto type appears (fields, params, conversions)
	Value   Kind = "value"  // a constant or variable is referenced
	Config  Kind = "config" // a configuration value (tls.Config, go.mod, //go:debug)
)

// Transition is the NIST approval timeline for the algorithm behind a finding.
type Transition struct {
	DeprecatedAfter int    `json:"deprecatedAfter,omitempty"` // year; usable but at risk after it
	DisallowedAfter int    `json:"disallowedAfter,omitempty"` // year; not allowed under NIST standards after it
	FederalDeadline string `json:"federalDeadline,omitempty"` // EO 14412 / OMB M-26-15 deadline for high-value systems
	Reference       string `json:"reference"`
}

// Position is a source location relative to the scanned root.
type Position struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

func (p Position) String() string { return fmt.Sprintf("%s:%d:%d", p.File, p.Line, p.Column) }

// Finding is one detected use of cryptography.
type Finding struct {
	RuleID         string      `json:"ruleId"`
	Algorithm      string      `json:"algorithm"`
	Variant        string      `json:"variant,omitempty"`
	Primitive      Primitive   `json:"primitive"`
	Functions      []Function  `json:"functions,omitempty"`
	Risk           Risk        `json:"risk"`
	Severity       Severity    `json:"severity"`
	Kind           Kind        `json:"kind"`
	QuantumLevel   *int        `json:"nistQuantumSecurityLevel,omitempty"`
	Symbols        []string    `json:"symbols,omitempty"`
	Pos            Position    `json:"position"`
	Package        string      `json:"package,omitempty"`
	Func           string      `json:"function,omitempty"`
	Message        string      `json:"message"`
	Recommendation string      `json:"recommendation,omitempty"`
	NIST           *Transition `json:"nist,omitempty"`
	Justification  string      `json:"justification,omitempty"` // set on findings suppressed by //pqshift:ignore
}

// Label is a short human-readable name such as "ECDH P-256".
func (f *Finding) Label() string {
	if f.Variant == "" || f.Variant == f.Algorithm {
		return f.Algorithm
	}
	return f.Algorithm + " " + f.Variant
}
