package verify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/fix"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
	"github.com/Rayenbabdallah/PQShift/internal/load"
	"github.com/Rayenbabdallah/PQShift/internal/scan"
)

func server(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.TLS = cfg
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func TestProbe(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		cfg    *tls.Config
		status Status
		want   string
	}{
		{"defaults", &tls.Config{}, Pass, "negotiated X25519MLKEM768 (TLS 1.3)"},
		{"classical groups", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}, Fail,
			"no hybrid post-quantum key exchange; the server negotiates X25519 (TLS 1.3)"},
		{"tls 1.2", &tls.Config{MaxVersion: tls.VersionTLS12}, Fail, "(TLS 1.2)"},
		{"p-256 hybrid only", &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}}, Pass,
			"negotiated SecP256r1MLKEM768"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Probe(ctx, server(t, c.cfg), 5*time.Second)
			if got.Status != c.status || !strings.Contains(got.Summary, c.want) {
				t.Errorf("Probe = %s %q %q; want %s containing %q", got.Status, got.Summary, got.Details, c.status, c.want)
			}
			// httptest certificates are RSA: the key exchange is not the whole story.
			if !strings.Contains(strings.Join(got.Details, "\n"), "certificate key RSA 2048") {
				t.Errorf("details = %q", got.Details)
			}
		})
	}
	tls12 := Probe(ctx, server(t, &tls.Config{MaxVersion: tls.VersionTLS12}), 5*time.Second)
	if !strings.Contains(strings.Join(tls12.Details, "\n"), "does not offer TLS 1.3") {
		t.Errorf("TLS 1.2 details = %q", tls12.Details)
	}

	// Nothing listening.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	if got := Probe(ctx, addr, 2*time.Second); got.Status != Fail || !strings.Contains(got.Summary, "cannot complete") {
		t.Errorf("closed port: %s %q", got.Status, got.Summary)
	}
}

func writeBaseline(t *testing.T, fs []finding.Finding) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"tool": "pqshift", "findings": fs})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "before.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBaseline(t *testing.T) {
	f := func(rule, file string, line int, fn string, risk finding.Risk) finding.Finding {
		return finding.Finding{RuleID: rule, Algorithm: "X", Risk: risk, Severity: finding.High, Kind: finding.Call,
			Pos: finding.Position{File: file, Line: line}, Func: fn}
	}
	qv, safe := finding.QuantumVulnerable, finding.QuantumSafe
	before := []finding.Finding{
		f("PQ-ECDH", "a.go", 10, "Agree", qv),
		f("PQ-ECDH", "a.go", 20, "Agree", qv),
		f("PQ-TLS-CURVES", "t.go", 5, "Cfg", qv),
	}
	path := writeBaseline(t, before)

	// Lines moved, one ECDH site fixed, TLS fixed, ML-KEM added: progress.
	now := []finding.Finding{f("PQ-ECDH", "a.go", 14, "Agree", qv), f("PQ-MLKEM", "a.go", 30, "Agree", safe)}
	if c := baseline(path, now); c.Status != Pass || !strings.Contains(c.Summary, "2 fixed") ||
		!strings.Contains(c.Summary, "3 → 1") || !strings.Contains(c.Summary, "0 → 1") {
		t.Errorf("progress: %s %q", c.Status, c.Summary)
	}
	// A third ECDH call in the same function, and RSA elsewhere: two regressions.
	now = append(before, f("PQ-ECDH", "a.go", 40, "Agree", qv), f("PQ-RSA-SIGN", "b.go", 1, "", qv))
	if c := baseline(path, now); c.Status != Fail || len(c.Details) != 2 {
		t.Errorf("regression: %s %q %q", c.Status, c.Summary, c.Details)
	}
	if c := baseline("", now); c.Status != Skip {
		t.Errorf("no baseline: %s", c.Status)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"findings": [{"severity": "extreme"}]}`), 0o644)
	if c := baseline(bad, now); c.Status != Fail || !strings.Contains(c.Summary, "not a 'pqshift scan -format json' file") {
		t.Errorf("bad file: %s %q", c.Status, c.Summary)
	}
}

func copyModule(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "testdata", name)
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func statuses(r *Report) map[string]Status {
	out := map[string]Status{}
	for _, c := range r.Checks {
		out[c.Name] = c.Status
	}
	return out
}

// TestRunOldGo verifies a module before and after 'pqshift fix'.
func TestRunOldGo(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go build, vet, test and list")
	}
	ctx := context.Background()
	dir := copyModule(t, "oldgo")
	opts := Options{Dir: dir, GoTest: true, Targets: impact.DefaultTargets()}

	r, err := Run(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	st := statuses(r)
	if st["godebug"] != Fail || st["fix"] != Fail || st["build"] != Pass || st["vet"] != Pass || !r.Failed() {
		t.Fatalf("before fix: %v", r.Checks)
	}

	// Save a baseline, apply the safe rewrites, verify again.
	p, err := load.Load(ctx, load.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	findings := scan.Analyze(p).Findings
	opts.Baseline = writeBaseline(t, findings)
	res, err := fix.Run(p, findings, fix.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Write(); err != nil {
		t.Fatal(err)
	}
	r, err = Run(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if r.Failed() {
		t.Fatalf("after fix: %+v", r.Checks)
	}
	if st := statuses(r); st["godebug"] != Pass || st["baseline"] != Pass || st["fix"] != Pass {
		t.Errorf("after fix: %v", st)
	}
}

func TestRunBroken(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go build, vet, test and list")
	}
	dir := copyModule(t, "oldgo")
	if err := os.WriteFile(filepath.Join(dir, "broken.go"), []byte("package main\n\nvar x int = \"no\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), Options{Dir: dir, Targets: impact.DefaultTargets()})
	if err != nil {
		t.Fatal(err)
	}
	st := statuses(r)
	if st["typecheck"] != Fail || st["build"] != Fail || st["test"] != Skip || st["fix"] != Skip {
		t.Errorf("broken module: %v", st)
	}
}

func TestSeverityJSON(t *testing.T) {
	in := finding.Finding{RuleID: "R", Severity: finding.Medium}
	b, _ := json.Marshal(in)
	var out finding.Finding
	if err := json.Unmarshal(b, &out); err != nil || out.Severity != finding.Medium {
		t.Errorf("round trip: %v %v (%s)", out.Severity, err, b)
	}
}
