// Package report renders scan results as text, JSON or a CycloneDX CBOM.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
)

// Report is the input shared by all renderers.
type Report struct {
	ToolVersion string
	Module      string
	Root        string
	Packages    int
	Files       int
	Findings    []finding.Finding
	Suppressed  []finding.Finding // silenced by //pqshift:ignore
}

// Filter returns the findings at or above min.
func Filter(fs []finding.Finding, min finding.Severity) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.Severity >= min {
			out = append(out, f)
		}
	}
	return out
}

// Text writes a human-readable report of findings at or above min.
func Text(w io.Writer, r *Report, min finding.Severity) error {
	shown := Filter(r.Findings, min)
	target := r.Module
	if target == "" {
		target = r.Root
	}
	p := &printer{w: w}
	p.printf("pqshift %s · %s · %d packages, %d files\n\n", r.ToolVersion, target, r.Packages, r.Files)

	for _, f := range shown {
		p.printf("%-7s %s  %s\n", strings.ToUpper(f.Severity.String()), f.Pos, f.Label())
		p.printf("        %s\n", f.Message)
		var where []string
		if f.Func != "" {
			where = append(where, "in "+f.Func)
		}
		if len(f.Symbols) > 0 {
			where = append(where, strings.Join(f.Symbols, ", "))
		}
		if len(where) > 0 {
			p.printf("        %s\n", strings.Join(where, " · "))
		}
		if f.NIST != nil {
			p.printf("        NIST: %s\n", nistLine(f.NIST))
		}
		if f.Recommendation != "" {
			p.printf("        fix: %s\n", f.Recommendation)
		}
		p.printf("\n")
	}

	counts := map[finding.Severity]int{}
	byAlg := map[string]int{}
	for _, f := range shown {
		counts[f.Severity]++
		byAlg[f.Algorithm]++
	}
	hidden := len(r.Findings) - len(shown)
	if len(shown) == 0 {
		p.printf("No findings at or above %s.\n", min)
	} else {
		var parts []string
		for s := finding.High; s >= finding.Info; s-- {
			if counts[s] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
			}
		}
		p.printf("%d findings: %s\n", len(shown), strings.Join(parts, ", "))
		p.printf("by algorithm: %s\n", topCounts(byAlg))
	}
	if hidden > 0 {
		p.printf("%d lower-severity findings hidden (quantum-safe usage and inventory); use -min-severity info to show them.\n", hidden)
	}
	if n := len(r.Suppressed); n > 0 {
		p.printf("%d finding%s suppressed by //pqshift:ignore (listed in JSON and SARIF output).\n", n, plural(n))
	}
	return p.err
}

func nistLine(t *finding.Transition) string {
	var parts []string
	if t.DeprecatedAfter > 0 {
		parts = append(parts, fmt.Sprintf("deprecated after %d", t.DeprecatedAfter))
	}
	if t.DisallowedAfter > 0 {
		parts = append(parts, fmt.Sprintf("disallowed after %d", t.DisallowedAfter))
	}
	if t.FederalDeadline != "" {
		parts = append(parts, "federal high-value systems by "+t.FederalDeadline)
	}
	parts = append(parts, t.Reference)
	return strings.Join(parts, " · ")
}

func topCounts(m map[string]int) string {
	type kv struct {
		k string
		v int
	}
	var kvs []kv
	for k, v := range m {
		kvs = append(kvs, kv{k, v})
	}
	sort.Slice(kvs, func(i, j int) bool {
		if kvs[i].v != kvs[j].v {
			return kvs[i].v > kvs[j].v
		}
		return kvs[i].k < kvs[j].k
	})
	parts := make([]string, len(kvs))
	for i, e := range kvs {
		parts[i] = fmt.Sprintf("%s %d", e.k, e.v)
	}
	return strings.Join(parts, ", ")
}

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

// JSON writes the findings at or above min as a JSON document.
func JSON(w io.Writer, r *Report, min finding.Severity) error {
	doc := struct {
		Tool       string            `json:"tool"`
		Version    string            `json:"version"`
		Module     string            `json:"module,omitempty"`
		Packages   int               `json:"packages"`
		Files      int               `json:"files"`
		Findings   []finding.Finding `json:"findings"`
		Suppressed []finding.Finding `json:"suppressed,omitempty"`
	}{"pqshift", r.ToolVersion, r.Module, r.Packages, r.Files, Filter(r.Findings, min), r.Suppressed}
	if doc.Findings == nil {
		doc.Findings = []finding.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
