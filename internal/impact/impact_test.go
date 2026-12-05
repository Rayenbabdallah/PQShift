package impact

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

	"github.com/Rayenbabdallah/PQShift/internal/load"
)

// sinkRE matches expectation markers: `code // sink PQ-IMPACT-X PQ-IMPACT-Y`.
var sinkRE = regexp.MustCompile(`//\s*sink\s+(.+)$`)

func readSinks(t *testing.T, root string) map[string][]string {
	t.Helper()
	want := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for line := 1; sc.Scan(); line++ {
			if m := sinkRE.FindStringSubmatch(sc.Text()); m != nil {
				key := fmt.Sprintf("%s:%d", filepath.ToSlash(rel), line)
				want[key] = append(want[key], strings.Fields(m[1])...)
			}
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return want
}

func analyze(t *testing.T, dir string, targets Targets) (*load.Program, *Result) {
	t.Helper()
	p, err := load.Load(context.Background(), load.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Errors) > 0 {
		t.Fatalf("load errors: %v", p.Errors)
	}
	return p, Analyze(p, targets)
}

func byLine(res *Result) map[string][]string {
	got := map[string][]string{}
	for _, imp := range res.Impacts {
		key := fmt.Sprintf("%s:%d", imp.Sink.File, imp.Sink.Line)
		got[key] = append(got[key], imp.RuleID)
	}
	return got
}

func compare(t *testing.T, got, want map[string][]string) {
	t.Helper()
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	for k := range want {
		keys[k] = true
	}
	sorted := slices.Sorted(func(yield func(string) bool) {
		for k := range keys {
			if !yield(k) {
				return
			}
		}
	})
	for _, k := range sorted {
		g, w := slices.Clone(got[k]), slices.Clone(want[k])
		slices.Sort(g)
		slices.Sort(w)
		if !slices.Equal(g, w) {
			t.Errorf("%s: got %v, want %v", k, g, w)
		}
	}
}

// TestFixture requires the impacts to match the // sink markers exactly. The
// safe package, the 8 KB header and the TEXT column are negative controls.
func TestFixture(t *testing.T) {
	p, res := analyze(t, "../../testdata/impact", DefaultTargets())
	compare(t, byLine(res), readSinks(t, p.Root))
	if res.Sources != 15 {
		t.Errorf("Sources = %d, want 15", res.Sources)
	}
}

func find(t *testing.T, res *Result, file string, line int, rule string) Impact {
	t.Helper()
	for _, imp := range res.Impacts {
		if imp.Sink.File == file && imp.Sink.Line == line && imp.RuleID == rule {
			return imp
		}
	}
	t.Fatalf("no %s impact at %s:%d", rule, file, line)
	return Impact{}
}

func TestDetails(t *testing.T) {
	_, res := analyze(t, "../../testdata/impact", DefaultTargets())

	// base64 of a 3309-byte ML-DSA-65 signature, concatenated into a token: at least 4412 bytes.
	c := find(t, res, "auth/auth.go", 47, "PQ-IMPACT-COOKIE")
	if c.Size != 4412 || c.SizeExact || c.Encoding != "base64" || c.Limit != 4096 {
		t.Errorf("cookie = size %d exact %v enc %q limit %d", c.Size, c.SizeExact, c.Encoding, c.Limit)
	}

	// A signature checked in a helper function: the source is in the caller.
	l := find(t, res, "auth/auth.go", 31, "PQ-IMPACT-LENCHECK")
	if l.SourceFunc != "Issue" || l.SinkFunc != "checkLen" || !l.HardCoded || l.Size != 3309 || !l.SizeExact {
		t.Errorf("len check = %+v", l)
	}

	// Through a struct field and a method.
	w := find(t, res, "auth/auth.go", 79, "PQ-IMPACT-COPY")
	if w.SourceFunc != "Seal" || w.SinkFunc != "(*Envelope).Wire" || w.Limit != 64 {
		t.Errorf("field flow = %+v", w)
	}

	// Across packages, through hex: 2 x 1088 = 2176 bytes into VARCHAR(128).
	h := find(t, res, "store/models.go", 13, "PQ-IMPACT-COLUMN")
	if h.Limit == 65 { // two columns share the line; pick the hex one
		for _, imp := range res.Impacts {
			if imp.Sink.File == "store/models.go" && imp.Limit == 128 {
				h = imp
			}
		}
	}
	if h.Limit != 128 || h.Size != 2176 || h.Encoding != "hex" || h.Source.File != "kex/kex.go" {
		t.Errorf("hex column = %+v", h)
	}
	if n := len(h.Path); n < 3 || h.Path[0].File != "kex/kex.go" || h.Path[n-1].File != "store/models.go" {
		t.Errorf("hex column path = %v", h.Path)
	}

	// A key share of unknown role uses the smaller replacement as its lower bound.
	k := find(t, res, "store/models.go", 13, "PQ-IMPACT-COLUMN")
	for _, imp := range res.Impacts {
		if imp.Sink.File == "store/models.go" && imp.Limit == 65 {
			k = imp
		}
	}
	if k.Size != 1088 || k.SizeExact || !k.HardCoded {
		t.Errorf("key share column = size %d exact %v hardcoded %v", k.Size, k.SizeExact, k.HardCoded)
	}
}

// TestTargets checks that results follow the chosen replacement sizes.
func TestTargets(t *testing.T) {
	slh, err := ParseTargets("slh-dsa-128s", "")
	if err != nil {
		t.Fatal(err)
	}
	_, base := analyze(t, "../../testdata/impact", DefaultTargets())
	_, res := analyze(t, "../../testdata/impact", slh)
	b, s := byLine(base), byLine(res)

	// SLH-DSA-128s signatures (7856 B, 10475 B as base64) exceed the 8 KB header
	// limit and the 4096-byte buffer that fit ML-DSA-65...
	for _, k := range []string{"auth/auth.go:49", "safe/safe.go:34"} {
		if len(b[k]) != 0 || len(s[k]) != 1 {
			t.Errorf("%s: ML-DSA-65 %v, SLH-DSA-128s %v", k, b[k], s[k])
		}
	}
	// ...but SLH-DSA public keys are 32 bytes, so the size:32 column is fine.
	if k := "auth/auth.go:95"; len(b[k]) != 1 || len(s[k]) != 0 {
		t.Errorf("%s: ML-DSA-65 %v, SLH-DSA-128s %v", k, b[k], s[k])
	}

	if _, err := ParseTargets("rsa-4096", ""); err == nil {
		t.Error("ParseTargets accepted an unknown target")
	}
}

// TestScanFixture: the scan fixture has crypto but no size assumptions.
func TestScanFixture(t *testing.T) {
	_, res := analyze(t, "../../testdata/fixture", DefaultTargets())
	if len(res.Impacts) != 0 {
		t.Errorf("unexpected impacts: %+v", res.Impacts)
	}
}

func TestSuppressed(t *testing.T) {
	_, res := analyze(t, "../../testdata/impact", DefaultTargets())
	if len(res.Suppressed) != 1 {
		t.Fatalf("Suppressed = %+v", res.Suppressed)
	}
	s := res.Suppressed[0]
	if s.RuleID != "PQ-IMPACT-ARRAY" || s.Sink.File != "safe/safe.go" || s.Justification != "v1 protocol, replaced by v2" {
		t.Errorf("suppressed = %+v", s)
	}
}
