package plan

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
	"github.com/Rayenbabdallah/PQShift/internal/load"
	"github.com/Rayenbabdallah/PQShift/internal/scan"
)

var day = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

func build(t *testing.T, dir string) *Plan {
	t.Helper()
	p, err := load.Load(context.Background(), load.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Errors) > 0 {
		t.Fatalf("load errors: %v", p.Errors)
	}
	targets := impact.DefaultTargets()
	s := scan.Analyze(p)
	i := impact.Analyze(p, targets)
	return Build(s.Findings, i.Impacts, Options{Now: day, Targets: targets})
}

type want struct {
	id      string
	pkg     string // last path element
	effort  Effort
	sites   int // distinct lines
	sinks   int
	contain string // substring of the title
}

func check(t *testing.T, pl *Plan, wants []want) {
	t.Helper()
	if len(pl.Items) != len(wants) {
		for _, it := range pl.Items {
			t.Logf("%s %s %s %q", it.ID, it.Dir(), it.Effort, it.Title)
		}
		t.Fatalf("got %d items, want %d", len(pl.Items), len(wants))
	}
	for i, w := range wants {
		it := pl.Items[i]
		lines := map[finding.Position]bool{}
		for _, s := range it.Sites {
			lines[lineOf(s.Pos)] = true
		}
		if it.ID != w.id || it.Dir() != w.pkg || it.Effort != w.effort || len(lines) != w.sites ||
			len(it.Sinks) != w.sinks || !strings.Contains(it.Title, w.contain) {
			t.Errorf("item %d = %s %s %s sites %d sinks %d %q; want %+v",
				i, it.ID, it.Dir(), it.Effort, len(lines), len(it.Sinks), it.Title, w)
		}
	}
}

func TestScanFixture(t *testing.T) {
	pl := build(t, "../../testdata/fixture")
	check(t, pl, []want{
		{"1.1", "transport", EffortS, 4, 0, "crypto/tls"},
		{"2.1", "kex", EffortM, 4, 0, "ECDH and HPKE key establishment with ML-KEM-768"},
		{"3.1", "token", EffortS, 2, 0, "RSA signatures"},
		{"3.2", "zone", EffortM, 4, 0, "Prepare DNSSEC signing"},
		{"3.3", "sign", EffortL, 11, 0, "ECDSA, EdDSA, RSA and X.509 signatures with ML-DSA-65"},
		{"4.1", "storage", EffortS, 1, 0, "RSA keys"},
		{"5.1", "legacy", EffortS, 2, 0, "DES/3DES, MD5, SHA-1 and SHA-224"},
		{"5.2", "sign", EffortS, 2, 0, "SHA-1"},
	})
	tls := pl.Items[0]
	if !tls.Mechanical || tls.Deadline != "2030-12-31" || len(tls.DependsOn) != 0 {
		t.Errorf("TLS item: mechanical %v deadline %s depends %v", tls.Mechanical, tls.Deadline, tls.DependsOn)
	}
	// The ECDSA curve (PQ-ECC) and RSA key generation join the signature work in
	// their package; their generic advice does not.
	sign := pl.Items[4]
	if len(sign.Fix) != 2 {
		t.Errorf("sign fixes = %q", sign.Fix)
	}
	if !slices.ContainsFunc(sign.Rollout, func(s string) bool { return strings.HasPrefix(s, "Certificates:") }) {
		t.Errorf("sign rollout lacks the certificate note: %q", sign.Rollout)
	}
	rd := pl.Readiness
	if rd.Sites != rd.PostQuantum+rd.QuantumVulnerable+rd.ClassicalWeak+rd.Unknown || rd.PostQuantum != 5 {
		t.Errorf("readiness = %+v", rd)
	}
	if got := pl.Due(pl.Items[0].Deadline); got != "2030-12-31 (4.1 years)" {
		t.Errorf("Due = %q", got)
	}
}

func TestImpactFixture(t *testing.T) {
	pl := build(t, "../../testdata/impact")
	check(t, pl, []want{
		{"2.1", "envelope", EffortS, 2, 0, "RSA key establishment"},
		{"2.2", "safe", EffortS, 2, 0, "ECDH"},
		{"2.3", "kex", EffortXL, 6, 5, "ECDH and RSA key establishment"},
		{"3.1", "safe", EffortM, 6, 0, "EdDSA"},
		{"3.2", "auth", EffortXL, 17, 10, "EdDSA"},
	})
	if len(pl.Orphans) != 0 {
		t.Errorf("unattached impacts: %+v", pl.Orphans)
	}
	kex := pl.Items[2]
	if !slices.Equal(kex.Touches, []string{"store/models.go"}) {
		t.Errorf("kex touches %v", kex.Touches)
	}
	if kex.Mechanical {
		t.Error("kex is not mechanical")
	}
	classes := map[string]int{}
	for _, s := range pl.Items[4].Sinks {
		classes[s.Class]++
	}
	if classes["local"] != 6 || classes["transport"] != 2 || classes["wire"] != 1 || classes["storage"] != 1 {
		t.Errorf("auth sink classes = %v", classes)
	}
}

func TestOldGo(t *testing.T) {
	pl := build(t, "../../testdata/oldgo")
	check(t, pl, []want{{"1.1", "oldgo", EffortS, 2, 0, "Go's hybrid post-quantum TLS default"}})
}

// TestBuild covers grouping rules on synthetic findings.
func TestBuild(t *testing.T) {
	pos := func(file string, line int) finding.Position {
		return finding.Position{File: file, Line: line, Column: 1}
	}
	f := func(rule, pkg, fn string, prim finding.Primitive, risk finding.Risk, kind finding.Kind, p finding.Position) finding.Finding {
		return finding.Finding{RuleID: rule, Algorithm: strings.TrimPrefix(rule, "PQ-"), Primitive: prim, Risk: risk,
			Severity: finding.Medium, Kind: kind, Package: pkg, Func: fn, Pos: p, Recommendation: rule + " fix"}
	}
	qv := finding.QuantumVulnerable
	fs := []finding.Finding{
		f("PQ-GO-TLSMLKEM", "m", "", finding.KeyAgree, qv, finding.Config, pos("go.mod", 3)),
		f("PQ-TLS-CURVES", "m/net", "Dial", finding.KeyAgree, qv, finding.Config, pos("net/tls.go", 5)),
		// Package a: key establishment and signatures; an RSA key in the KE function joins KE.
		f("PQ-ECDH", "m/a", "Agree", finding.KeyAgree, qv, finding.Call, pos("a/a.go", 10)),
		f("PQ-ECDSA", "m/a", "Sign", finding.Signature, qv, finding.Call, pos("a/a.go", 20)),
		f("PQ-RSA", "m/a", "Agree", finding.UnknownPrimitive, qv, finding.Call, pos("a/a.go", 11)),
		// An RSA key in a function of its own, in a package with both: the higher exposure (KE).
		f("PQ-RSA", "m/a", "Other", finding.UnknownPrimitive, qv, finding.TypeRef, pos("a/a.go", 30)),
		// Package b: only a key of unknown use.
		f("PQ-RSA", "m/b", "", finding.UnknownPrimitive, qv, finding.TypeRef, pos("b/b.go", 1)),
		// Already post-quantum: inventory only.
		f("PQ-MLKEM", "m/c", "", finding.KEM, finding.QuantumSafe, finding.Call, pos("c/c.go", 1)),
	}
	imps := []impact.Impact{
		{RuleID: "PQ-IMPACT-ARRAY", Source: pos("a/a.go", 20), Sink: pos("a/a.go", 22), Target: "ML-DSA-65 signature"},
		// No finding on the source line, but in a file the package's KE item owns.
		{RuleID: "PQ-IMPACT-COLUMN", Source: pos("a/a.go", 12), Sink: pos("db/db.go", 4), Target: "ML-KEM-768 key share"},
		{RuleID: "PQ-IMPACT-COPY", Source: pos("zzz/z.go", 1), Sink: pos("zzz/z.go", 2), Target: "ML-DSA-65 signature"},
	}
	pl := Build(fs, imps, Options{Now: day, Targets: impact.DefaultTargets()})

	byID := map[string]*Item{}
	for _, it := range pl.Items {
		byID[it.ID] = it
		t.Logf("%s %s %q sites %d sinks %d", it.ID, it.Package, it.Title, len(it.Sites), len(it.Sinks))
	}
	ids := make([]string, 0, len(pl.Items))
	for _, it := range pl.Items {
		ids = append(ids, it.ID+" "+it.Package)
	}
	if !slices.Equal(ids, []string{"1.1 m", "1.2 m/net", "2.1 m/a", "3.1 m/a", "4.1 m/b"}) {
		t.Fatalf("items = %v", ids)
	}
	if !slices.Equal(byID["1.2"].DependsOn, []string{"1.1"}) {
		t.Errorf("tls.Config item depends on %v, want [1.1]", byID["1.2"].DependsOn)
	}
	ke, sig := byID["2.1"], byID["3.1"]
	if len(ke.Sites) != 3 || len(sig.Sites) != 1 {
		t.Errorf("KE sites %d (want 3), signature sites %d (want 1)", len(ke.Sites), len(sig.Sites))
	}
	if slices.Contains(ke.Fix, "PQ-RSA fix") {
		t.Errorf("folded key advice leaked into the KE item: %q", ke.Fix)
	}
	if !slices.Contains(byID["4.1"].Fix, "PQ-RSA fix") {
		t.Errorf("classify item fix = %q", byID["4.1"].Fix)
	}
	if len(sig.Sinks) != 1 || sig.Sinks[0].Class != "local" {
		t.Errorf("signature sinks = %+v", sig.Sinks)
	}
	if len(ke.Sinks) != 1 || ke.Sinks[0].Class != "storage" || !slices.Equal(ke.Touches, []string{"db/db.go"}) {
		t.Errorf("KE sinks = %+v touches %v", ke.Sinks, ke.Touches)
	}
	if len(pl.Orphans) != 1 || pl.Orphans[0].RuleID != "PQ-IMPACT-COPY" {
		t.Errorf("orphans = %+v", pl.Orphans)
	}
	if pl.Readiness.Sites != 6 || pl.Readiness.PostQuantum != 1 {
		t.Errorf("readiness = %+v (type references are not sites)", pl.Readiness)
	}
}

func TestEffortSizes(t *testing.T) {
	p := DefaultPoints
	for n, want := range map[int]Effort{0: EffortS, 4: EffortS, 5: EffortM, 12: EffortM, 13: EffortL, 30: EffortL, 31: EffortXL} {
		if got := p.size(n); got != want {
			t.Errorf("size(%d) = %s, want %s", n, got, want)
		}
	}
}
