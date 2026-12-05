package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
)

func sample() *Report {
	level0, level3 := 0, 3
	return &Report{
		ToolVersion: "test",
		Module:      "example.com/m",
		Packages:    1,
		Files:       1,
		Findings: []finding.Finding{
			{RuleID: "PQ-ECDH-KEYGEN", Algorithm: "ECDH", Variant: "P-256", Primitive: finding.KeyAgree,
				Functions: []finding.Function{finding.KeyGen}, Risk: finding.QuantumVulnerable, Severity: finding.High,
				Kind: finding.Call, QuantumLevel: &level0, Symbols: []string{"crypto/ecdh.P256"},
				Pos: finding.Position{File: "a.go", Line: 3, Column: 2}, Message: "ECDH.", Recommendation: "Use ML-KEM.",
				NIST: &finding.Transition{DeprecatedAfter: 2030, DisallowedAfter: 2035, Reference: "NIST IR 8547 Table 4"}},
			{RuleID: "PQ-ECDH-EXCHANGE", Algorithm: "ECDH", Variant: "P-256", Primitive: finding.KeyAgree,
				Functions: []finding.Function{finding.KeyDerive}, Risk: finding.QuantumVulnerable, Severity: finding.High,
				Kind: finding.Call, Pos: finding.Position{File: "a.go", Line: 9, Column: 2}, Message: "ECDH."},
			{RuleID: "PQ-TLS-CURVES", Algorithm: "TLS", Variant: "key exchange", Primitive: finding.KeyAgree,
				Risk: finding.QuantumVulnerable, Severity: finding.High, Kind: finding.Config,
				Pos: finding.Position{File: "t.go", Line: 5, Column: 3}, Message: "curves."},
			{RuleID: "PQ-MLKEM", Algorithm: "ML-KEM", Variant: "ML-KEM-768", Primitive: finding.KEM,
				Risk: finding.QuantumSafe, Severity: finding.Info, Kind: finding.Call, QuantumLevel: &level3,
				Pos: finding.Position{File: "b.go", Line: 1, Column: 1}, Message: "ML-KEM."},
		},
	}
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, sample(), finding.Low); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"HIGH    a.go:3:2  ECDH P-256",
		"NIST: deprecated after 2030 · disallowed after 2035 · NIST IR 8547 Table 4",
		"fix: Use ML-KEM.",
		"3 findings: 3 high",
		"1 lower-severity findings hidden",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ML-KEM-768") {
		t.Errorf("info finding shown below -min-severity:\n%s", out)
	}
}

func TestCBOM(t *testing.T) {
	var buf bytes.Buffer
	opts := CBOMOptions{SerialNumber: "urn:uuid:00000000-0000-4000-8000-000000000000", Timestamp: "2026-12-04T00:00:00Z"}
	if err := CBOM(&buf, sample(), finding.Info, opts); err != nil {
		t.Fatal(err)
	}
	var bom cdxBOM
	if err := json.Unmarshal(buf.Bytes(), &bom); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" || bom.SerialNumber != opts.SerialNumber {
		t.Errorf("header = %s %s %s", bom.BOMFormat, bom.SpecVersion, bom.SerialNumber)
	}
	if bom.Metadata.Component == nil || bom.Metadata.Component.Name != "example.com/m" {
		t.Errorf("metadata component = %+v", bom.Metadata.Component)
	}
	// Two ECDH P-256 findings share one asset; TLS becomes a protocol asset.
	if len(bom.Components) != 3 {
		t.Fatalf("got %d components, want 3: %s", len(bom.Components), buf.String())
	}
	byName := map[string]cdxComponent{}
	for _, c := range bom.Components {
		byName[c.Name] = c
		if c.Type != "cryptographic-asset" || c.BOMRef == "" || c.CryptoProperties == nil {
			t.Errorf("component %q malformed: %+v", c.Name, c)
		}
	}
	ecdh := byName["ECDH P-256"]
	if n := len(ecdh.Evidence.Occurrences); n != 2 {
		t.Errorf("ECDH occurrences = %d, want 2", n)
	}
	ap := ecdh.CryptoProperties.AlgorithmProperties
	if ap == nil || ap.Primitive != "key-agree" || strings.Join(ap.CryptoFunctions, ",") != "keyderive,keygen" ||
		ap.NistQuantumSecurityLevel == nil || *ap.NistQuantumSecurityLevel != 0 {
		t.Errorf("ECDH algorithm properties = %+v", ap)
	}
	if tls := byName["TLS"]; tls.CryptoProperties.AssetType != "protocol" || tls.CryptoProperties.ProtocolProperties.Type != "tls" {
		t.Errorf("TLS component = %+v", tls.CryptoProperties)
	}
	if bom.Components[len(bom.Components)-1].Name != "ML-KEM ML-KEM-768" {
		t.Errorf("components not ordered by severity: last is %q", bom.Components[len(bom.Components)-1].Name)
	}
}

func TestSlug(t *testing.T) {
	if got := slug("ECDH/P-256/key-agree"); got != "ecdh-p-256-key-agree" {
		t.Errorf("slug = %q", got)
	}
}
