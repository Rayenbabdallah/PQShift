package fix

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/load"
	"github.com/Rayenbabdallah/PQShift/internal/scan"
)

// copyModule copies a testdata module to a temporary directory.
func copyModule(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "testdata", name)
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		out := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(out, 0o755)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(out, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func loadClean(t *testing.T, dir string) *load.Program {
	t.Helper()
	p, err := load.Load(context.Background(), load.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Errors) > 0 {
		t.Fatalf("load errors: %v", p.Errors)
	}
	return p
}

// fixDir runs fix on dir with the given classes and writes the result.
func fixDir(t *testing.T, dir string, classes string) *Result {
	t.Helper()
	p := loadClean(t, dir)
	cs, err := ParseClasses(classes)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(p, scan.Analyze(p).Findings, Options{Classes: cs})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Write(); err != nil {
		t.Fatal(err)
	}
	return res
}

// rescan reloads dir (which must still type-check) and counts findings by rule.
func rescan(t *testing.T, dir string) map[string][]finding.Position {
	t.Helper()
	p := loadClean(t, dir)
	out := map[string][]finding.Position{}
	for _, f := range scan.Analyze(p).Findings {
		out[f.RuleID] = append(out[f.RuleID], f.Pos)
	}
	return out
}

func read(t *testing.T, dir, file string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func gone(t *testing.T, after map[string][]finding.Position, rules ...string) {
	t.Helper()
	for _, r := range rules {
		if len(after[r]) > 0 {
			t.Errorf("%s still reported at %v", r, after[r])
		}
	}
}

func TestFixtureAll(t *testing.T) {
	dir := copyModule(t, "fixture")
	res := fixDir(t, dir, "all")
	if len(res.Changes) != 4 || len(res.Skipped) != 0 || len(res.Files) != 2 {
		t.Fatalf("changes %+v skipped %+v files %d", res.Changes, res.Skipped, len(res.Files))
	}
	after := rescan(t, dir)
	gone(t, after, "PQ-TLS-CURVES", "PQ-TLS-MAXVERSION", "PQ-TLS-RSA-KEX", "PQ-HPKE-DHKEM")
	if n := len(after["PQ-TLS-HYBRID"]); n != 2 {
		t.Errorf("PQ-TLS-HYBRID findings = %d, want 2 (Modern and the fixed Legacy)", n)
	}
	if n := len(after["PQ-HPKE-HYBRID"]); n != 2 {
		t.Errorf("PQ-HPKE-HYBRID findings = %d, want 2", n)
	}
	// Idempotent: nothing left to do.
	again := fixDir(t, dir, "all")
	if len(again.Changes) != 0 || len(again.Files) != 0 {
		t.Errorf("second run changed %+v", again.Changes)
	}
}

func TestFixtureSafeOnly(t *testing.T) {
	dir := copyModule(t, "fixture")
	res := fixDir(t, dir, "")
	if len(res.Changes) != 2 {
		t.Errorf("changes = %+v", res.Changes)
	}
	reasons := map[string]string{}
	for _, s := range res.Skipped {
		reasons[s.RuleID] = s.Reason
	}
	if !strings.Contains(reasons["PQ-TLS-RSA-KEX"], "-include compat") ||
		!strings.Contains(reasons["PQ-HPKE-DHKEM"], "-include protocol") || len(reasons) != 2 {
		t.Errorf("skipped = %+v", res.Skipped)
	}
	after := rescan(t, dir)
	gone(t, after, "PQ-TLS-CURVES", "PQ-TLS-MAXVERSION")
	if len(after["PQ-TLS-RSA-KEX"]) != 1 || len(after["PQ-HPKE-DHKEM"]) != 1 {
		t.Errorf("compat/protocol findings changed without -include: %v %v", after["PQ-TLS-RSA-KEX"], after["PQ-HPKE-DHKEM"])
	}
}

func TestEdgeCases(t *testing.T) {
	dir := copyModule(t, "fixmod")
	res := fixDir(t, dir, "all")
	reasons := map[string]string{}
	for _, s := range res.Skipped {
		reasons[s.RuleID] = s.Reason
	}
	if len(res.Changes) != 8 || len(res.Skipped) != 2 || !strings.Contains(reasons["PQ-HPKE-DHKEM"], "P-521") ||
		!strings.Contains(reasons["PQ-TLS-RSA-KEX"], "lookup table") {
		t.Errorf("changes %d skipped %+v", len(res.Changes), res.Skipped)
	}
	src := read(t, dir, "edge/edge.go")
	for _, want := range []string{
		"\t\t\ttls.SecP256r1MLKEM768,\n\t\t\ttls.SecP384r1MLKEM1024,\n\t\t\ttls.CurveP384,\n", // one per line, like the list
		"CipherSuites: []uint16{\n\t\t\ttls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,\n\t\t},",
		"cfg.MaxVersion = tls.VersionTLS13\n",
		"cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP521}\n}", // the CipherSuites statement is gone
		"CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}",
		"return hpke.MLKEM768P256()",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("edge.go lacks %q:\n%s", want, src)
		}
	}
	if strings.Contains(src, `"crypto/ecdh"`) {
		t.Error("edge.go still imports crypto/ecdh, which it no longer uses")
	}
	if !strings.Contains(read(t, dir, "edge/p521.go"), "hpke.DHKEM(ecdh.P521())") {
		t.Error("p521.go was rewritten")
	}
	after := rescan(t, dir)
	gone(t, after, "PQ-TLS-CURVES", "PQ-TLS-MAXVERSION")
	if rk := after["PQ-TLS-RSA-KEX"]; len(rk) != 1 || rk[0].Line != 42 {
		t.Errorf("PQ-TLS-RSA-KEX after = %v, want only the lookup table", rk)
	}
	if hp := after["PQ-HPKE-DHKEM"]; len(hp) != 1 || hp[0].File != "edge/p521.go" {
		t.Errorf("PQ-HPKE-DHKEM after = %v, want only p521.go", hp)
	}
}

func TestOldGo(t *testing.T) {
	dir := copyModule(t, "oldgo")
	res := fixDir(t, dir, "")
	if len(res.Changes) != 2 {
		t.Errorf("changes = %+v", res.Changes)
	}
	if mod := read(t, dir, "go.mod"); !strings.Contains(mod, "godebug tlsmlkem=1") || !strings.Contains(mod, "go 1.22") {
		t.Errorf("go.mod = %s", mod)
	}
	if strings.Contains(read(t, dir, "main.go"), "tlsmlkem=0") {
		t.Error("main.go still has tlsmlkem=0")
	}
	gone(t, rescan(t, dir), "PQ-GO-TLSMLKEM", "PQ-GO-GODEBUG")
}

func TestGodebugModule(t *testing.T) {
	dir := copyModule(t, "fixgodebug")
	fixDir(t, dir, "")
	mod := read(t, dir, "go.mod")
	if strings.Contains(mod, "tlsmlkem") || !strings.Contains(mod, "panicnil=1") {
		t.Errorf("go.mod = %s", mod)
	}
	if m := read(t, dir, "main.go"); strings.Contains(m, "tlsmlkem") || !strings.Contains(m, "//go:debug http2client=0") {
		t.Errorf("main.go = %s", m)
	}
	gone(t, rescan(t, dir), "PQ-GO-TLSMLKEM", "PQ-GO-GODEBUG")
}

func TestUnified(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n"
	b := "1\n2\nthree\n4\n5\n6\n7\n8\n9\n10\n11\n12\nthirteen\n"
	want := `--- a/x
+++ b/x
@@ -1,6 +1,6 @@
 1
 2
-3
+three
 4
 5
 6
@@ -10,3 +10,4 @@
 10
 11
 12
+thirteen
`
	if got := unified("a/x", "b/x", a, b, 3); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	// Changes within 2*ctx lines share a hunk.
	got := unified("a/x", "b/x", "1\n2\n3\n4\n5\n", "one\n2\n3\n4\nfive\n", 3)
	if strings.Count(got, "@@") != 2 || !strings.Contains(got, "@@ -1,5 +1,5 @@") {
		t.Errorf("merged hunk:\n%s", got)
	}
}

func TestParseClasses(t *testing.T) {
	c, err := ParseClasses("compat")
	if err != nil || !c[Safe] || !c[Compat] || c[Protocol] {
		t.Errorf("compat = %v, %v", c, err)
	}
	if _, err := ParseClasses("yolo"); err == nil {
		t.Error("accepted an unknown class")
	}
}

// A package that does not type-check is skipped; the rest of the module is fixed.
func TestBrokenPackage(t *testing.T) {
	dir := copyModule(t, "fixbroken")
	p, err := load.Load(context.Background(), load.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Errors) == 0 {
		t.Fatal("bad/bad.go should not type-check")
	}
	res, err := Run(p, scan.Analyze(p).Findings, Options{Classes: map[Class]bool{Safe: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changes) != 1 || res.Changes[0].Pos.File != "good/good.go" {
		t.Errorf("changes = %+v", res.Changes)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Pos.File != "bad/bad.go" || !strings.Contains(res.Skipped[0].Reason, "type-check") {
		t.Errorf("skipped = %+v", res.Skipped)
	}
}

// fix never edits files outside the directory it runs in, even when the
// package patterns reach them.
func TestOutsideRoot(t *testing.T) {
	dir := copyModule(t, "fixgodebug")
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "sub.go"), []byte("package sub\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := load.Load(context.Background(), load.Options{Dir: sub, Patterns: []string{"../..."}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(p, scan.Analyze(p).Findings, Options{Classes: map[Class]bool{Safe: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changes) != 0 || len(res.Files) != 0 || len(res.Skipped) == 0 {
		t.Fatalf("changes %+v files %d skipped %+v", res.Changes, len(res.Files), res.Skipped)
	}
	for _, s := range res.Skipped {
		if !strings.Contains(s.Reason, "outside the directory") {
			t.Errorf("skipped %s: %s", s.Pos, s.Reason)
		}
	}
}
