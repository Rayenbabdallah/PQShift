package scan

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
)

// wantRE matches expectation markers in fixture files:
//
//	code // want RULE-A RULE-B     findings expected on this line
//	// want-next RULE-A            findings expected on the next line
var wantRE = regexp.MustCompile(`//\s*want(-next)?\s+(.+)$`)

// readWants collects expected rule IDs per "file:line" under root.
func readWants(t *testing.T, root string) map[string][]string {
	t.Helper()
	wants := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "stubs" {
			return filepath.SkipDir
		}
		if d.IsDir() || !(strings.HasSuffix(path, ".go") || d.Name() == "go.mod") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for line := 1; sc.Scan(); line++ {
			m := wantRE.FindStringSubmatch(sc.Text())
			if m == nil {
				continue
			}
			target := line
			if m[1] != "" {
				target++
			}
			key := fmt.Sprintf("%s:%d", rel, target)
			wants[key] = append(wants[key], strings.Fields(m[2])...)
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return wants
}

func scanFixture(t *testing.T, dir string) *Result {
	t.Helper()
	res, err := Run(context.Background(), Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.LoadErrors) > 0 {
		t.Fatalf("load errors: %v", res.LoadErrors)
	}
	return res
}

// checkWants requires the findings to match the markers exactly: no misses and
// no unexpected findings (the clean package doubles as a false-positive check).
func checkWants(t *testing.T, res *Result) {
	t.Helper()
	want := readWants(t, res.Root)
	got := map[string][]string{}
	for _, f := range res.Findings {
		key := fmt.Sprintf("%s:%d", f.Pos.File, f.Pos.Line)
		got[key] = append(got[key], f.RuleID)
	}
	keys := map[string]bool{}
	for k := range want {
		keys[k] = true
	}
	for k := range got {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	slices.Sort(sorted)
	for _, k := range sorted {
		w, g := slices.Clone(want[k]), slices.Clone(got[k])
		slices.Sort(w)
		slices.Sort(g)
		if !slices.Equal(w, g) {
			t.Errorf("%s: got %v, want %v", k, g, w)
		}
	}
}

func TestFixture(t *testing.T) {
	res := scanFixture(t, "../../testdata/fixture")
	checkWants(t, res)

	if res.Module != "example.com/fixture" {
		t.Errorf("Module = %q, want example.com/fixture", res.Module)
	}
	if res.Packages != 8 {
		t.Errorf("Packages = %d, want 8", res.Packages)
	}

	find := func(file string, line int, rule string) *finding.Finding {
		for i := range res.Findings {
			f := &res.Findings[i]
			if f.Pos.File == file && f.Pos.Line == line && f.RuleID == rule {
				return f
			}
		}
		t.Fatalf("no %s finding at %s:%d", rule, file, line)
		return nil
	}

	// ecdh.P256().GenerateKey(...) matches two rules; they merge into one finding
	// that keeps the curve from one and the operation from the other.
	kg := find("kex/kex.go", 13, "PQ-ECDH-KEYGEN")
	if kg.Variant != "P-256" || kg.Severity != finding.High || kg.Func != "Classical" {
		t.Errorf("merged ECDH finding = variant %q, severity %v, func %q", kg.Variant, kg.Severity, kg.Func)
	}
	if !slices.Equal(kg.Symbols, []string{"crypto/ecdh.Curve.GenerateKey", "crypto/ecdh.P256"}) {
		t.Errorf("merged symbols = %v", kg.Symbols)
	}

	// A type in a signature is inventory: capped at low.
	if f := find("kex/kex.go", 12, "PQ-ECDH"); f.Severity != finding.Low || f.Kind != finding.TypeRef {
		t.Errorf("type reference = severity %v, kind %v", f.Severity, f.Kind)
	}

	// So is a size constant; an algorithm selector such as crypto.SHA1 is not.
	if f := find("sign/sign.go", 64, "PQ-EDDSA"); f.Severity != finding.Low || f.Kind != finding.TypeRef {
		t.Errorf("size constant = severity %v, kind %v", f.Severity, f.Kind)
	}
	if f := find("sign/sign.go", 29, "PQ-WEAK-HASH"); f.Severity != finding.Medium || f.Kind != finding.Value {
		t.Errorf("crypto.SHA1 = severity %v, kind %v", f.Severity, f.Kind)
	}
	// SHA-1 deriving a certificate key identifier is inventory.
	if f := find("sign/sign.go", 69, "PQ-WEAK-HASH"); f.Severity != finding.Low {
		t.Errorf("SHA-1 key identifier = severity %v", f.Severity)
	}

	// Parameter sets and NIST levels for post-quantum assets.
	if f := find("sign/sign.go", 49, "PQ-MLDSA"); f.Variant != "ML-DSA-65" || f.QuantumLevel == nil || *f.QuantumLevel != 3 {
		t.Errorf("ML-DSA finding = variant %q, level %v", f.Variant, f.QuantumLevel)
	}

	// NIST IR 8547 timeline on quantum-vulnerable findings.
	sig := find("sign/sign.go", 24, "PQ-RSA-SIGN")
	if sig.NIST == nil || sig.NIST.DeprecatedAfter != 2030 || sig.NIST.DisallowedAfter != 2035 || sig.NIST.FederalDeadline != "2031-12-31" {
		t.Errorf("RSA signature NIST = %+v", sig.NIST)
	}

	// Third-party module paths are normalized across major versions.
	if f := find("token/jwt.go", 12, "PQ-JWT-ALG"); f.Algorithm != "RSA" || f.Variant != "RS256" {
		t.Errorf("JWT finding = %s %s", f.Algorithm, f.Variant)
	}

	// The TLS messages name the offending values.
	if f := find("transport/tls.go", 12, "PQ-TLS-CURVES"); !strings.Contains(f.Message, "CurveP256, X25519") {
		t.Errorf("curves message = %q", f.Message)
	}
	if f := find("transport/tls.go", 13, "PQ-TLS-MAXVERSION"); !strings.Contains(f.Message, "TLS 1.2") {
		t.Errorf("max version message = %q", f.Message)
	}

	// Findings are sorted most severe first.
	for i := 1; i < len(res.Findings); i++ {
		if res.Findings[i].Severity > res.Findings[i-1].Severity {
			t.Fatalf("findings not sorted by severity at %d", i)
		}
	}
}

func TestOldGoDirective(t *testing.T) {
	res := scanFixture(t, "../../testdata/oldgo")
	checkWants(t, res)
	for _, f := range res.Findings {
		if f.RuleID == "PQ-GO-TLSMLKEM" {
			if f.Severity != finding.High {
				t.Errorf("go directive finding in a main module: severity %v, want high", f.Severity)
			}
			if !strings.Contains(f.Message, "1.22") {
				t.Errorf("message does not name the go version: %q", f.Message)
			}
		}
	}
}

// TestSuppressed: a //pqshift:ignore line moves the finding to Suppressed.
func TestSuppressed(t *testing.T) {
	res := scanFixture(t, "../../testdata/fixture")
	if len(res.Suppressed) != 1 {
		t.Fatalf("Suppressed = %+v, want one finding", res.Suppressed)
	}
	s := res.Suppressed[0]
	if s.RuleID != "PQ-WEAK-HASH" || s.Pos.File != "legacy/legacy.go" || s.Pos.Line != 35 ||
		s.Justification != "HTTP cache key, not a security boundary" {
		t.Errorf("suppressed = %+v", s)
	}
}

// A binary that does not use TLS makes an old go directive matter less.
func TestOldLibrary(t *testing.T) {
	res, err := Run(context.Background(), Options{Dir: "../../testdata/oldlib"})
	if err != nil {
		t.Fatal(err)
	}
	var got []finding.Finding
	for _, f := range res.Findings {
		if f.RuleID == "PQ-GO-TLSMLKEM" {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].Severity != finding.Medium || !strings.Contains(got[0].Message, "No main package") {
		t.Errorf("PQ-GO-TLSMLKEM = %+v", got)
	}
}

// Third-party JOSE libraries, crypto.Signer and cloud KMS clients (stubbed).
func TestLibraries(t *testing.T) {
	checkWants(t, scanFixture(t, "../../testdata/libs"))
}
