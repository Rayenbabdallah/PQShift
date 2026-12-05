package rules

import (
	"testing"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
)

func TestTableConsistency(t *testing.T) {
	for _, r := range All() {
		if r.ID == "" || r.Algorithm == "" || r.Message == "" {
			t.Errorf("rule %+v: missing ID, algorithm or message", r)
		}
		if r.Risk == finding.QuantumVulnerable {
			if r.NIST == nil {
				t.Errorf("%s (%v): quantum-vulnerable rule without NIST transition", r.ID, r.Symbols)
			}
			if r.Fix == "" {
				t.Errorf("%s (%v): quantum-vulnerable rule without a fix", r.ID, r.Symbols)
			}
			if r.Severity < finding.Medium {
				t.Errorf("%s: quantum-vulnerable rule below medium severity", r.ID)
			}
		}
		if (r.Risk == finding.QuantumSafe || r.Risk == finding.Hybrid) && r.Severity != finding.Info {
			t.Errorf("%s: quantum-safe rule should be info, got %v", r.ID, r.Severity)
		}
		if r.Level < 0 || r.Level > 5 {
			t.Errorf("%s: NIST level %d out of range", r.ID, r.Level)
		}
	}
}

func TestNormalizePath(t *testing.T) {
	for in, want := range map[string]string{
		"crypto/rsa":                        "crypto/rsa",
		"github.com/golang-jwt/jwt/v5":      "github.com/golang-jwt/jwt",
		"github.com/golang-jwt/jwt":         "github.com/golang-jwt/jwt",
		"example.com/mod/v10":               "example.com/mod",
		"example.com/mod/v1":                "example.com/mod/v1",  // v1 is not a major-version suffix
		"example.com/mod/v2/sub":            "example.com/mod/sub", // a module root inside the path
		"github.com/lestrrat-go/jwx/v2/jwa": "github.com/lestrrat-go/jwx/jwa",
		"github.com/go-jose/go-jose/v4/jwt": "github.com/go-jose/go-jose/jwt",
		"gopkg.in/square/go-jose.v2":        "gopkg.in/square/go-jose",
		"gopkg.in/square/go-jose.v2/jwt":    "gopkg.in/square/go-jose/jwt",
		"example.com/go-jose.v2":            "example.com/go-jose.v2", // only gopkg.in uses .vN
		"golang.org/x/crypto/curve25519":    "golang.org/x/crypto/curve25519",
	} {
		if got := NormalizePath(in); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLookup(t *testing.T) {
	tests := []struct {
		pkg, key, want string
	}{
		{"crypto/rsa", "crypto/rsa.SignPSS", "PQ-RSA-SIGN"},
		{"crypto/rsa", "crypto/rsa.PrivateKey.Sign", "PQ-RSA-SIGN"},
		{"crypto/rsa", "crypto/rsa.PSSOptions", "PQ-RSA"}, // package wildcard
		{"crypto/mlkem", "crypto/mlkem.GenerateKey768", "PQ-MLKEM"},
		{"github.com/cloudflare/circl/kem/mlkem/mlkem768", "github.com/cloudflare/circl/kem/mlkem/mlkem768.GenerateKeyPair", "PQ-CIRCL-MLKEM"},
		{"crypto", "crypto.SHA1", "PQ-WEAK-HASH"},
		{"crypto", "crypto.SHA256", ""},
		{"crypto/aes", "crypto/aes.NewCipher", ""},
		{"crypto/x509", "crypto/x509.Certificate", ""},
	}
	for _, tt := range tests {
		got := ""
		if r := Lookup(tt.pkg, tt.key); r != nil {
			got = r.ID
		}
		if got != tt.want {
			t.Errorf("Lookup(%q, %q) = %q, want %q", tt.pkg, tt.key, got, tt.want)
		}
	}
	if r := Lookup("crypto/mlkem", "crypto/mlkem.GenerateKey1024"); r.Variant != "ML-KEM-1024" || r.Level != 5 {
		t.Errorf("ML-KEM-1024 rule = %q level %d", r.Variant, r.Level)
	}
}

func TestConfigRulesExist(t *testing.T) {
	for _, id := range []string{"PQ-TLS-CURVES", "PQ-TLS-CURVES-DYNAMIC", "PQ-TLS-MAXVERSION", "PQ-TLS-HYBRID",
		"PQ-GO-TLSMLKEM", "PQ-GO-GODEBUG"} {
		if ByID(id) == nil {
			t.Errorf("config rule %s missing", id)
		}
	}
}
