package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
)

// ImpactReport is the input for impact renderers.
type ImpactReport struct {
	ToolVersion string
	Module      string
	Root        string
	Result      *impact.Result
}

// ImpactText writes a human-readable impact report.
func ImpactText(w io.Writer, r *ImpactReport) error {
	p := &printer{w: w}
	target := r.Module
	if target == "" {
		target = r.Root
	}
	t := r.Result.Targets
	p.printf("pqshift %s impact · %s · targets: %s signatures, %s key establishment\n\n",
		r.ToolVersion, target, t.Sig.Name, t.KEM.Name)

	sinks := map[finding.Position]bool{}
	for _, imp := range r.Result.Impacts {
		sinks[imp.Sink] = true
		p.printf("BREAKS  %s  %s\n", imp.Sink, imp.RuleID)
		p.printf("        %s\n", imp.Assumption)
		p.printf("        %s\n", sizeLine(imp))
		from := fmt.Sprintf("%s %s", imp.Source, imp.Symbol)
		if imp.SourceFunc != "" {
			from += " in " + imp.SourceFunc
		}
		p.printf("        from %s\n", from)
		if len(imp.Path) > 2 {
			p.printf("        path %s\n", pathLine(imp.Path))
		}
		p.printf("        fix: %s\n\n", imp.Fix)
	}
	if len(r.Result.Impacts) == 0 {
		p.printf("No size assumptions found that the post-quantum replacements would break.\n")
	} else {
		p.printf("%d impacts at %d sinks.\n", len(r.Result.Impacts), len(sinks))
	}
	if n := len(r.Result.Suppressed); n > 0 {
		p.printf("%d impact%s suppressed by //pqshift:ignore.\n", n, plural(n))
	}
	p.printf("Traced %d crypto call sites. Interface calls and reflection are not followed, so this is a lower bound.\n",
		r.Result.Sources)
	return p.err
}

func sizeLine(imp impact.Impact) string {
	classical := ""
	if len(imp.Classical) > 0 {
		lo, hi := slices.Min(imp.Classical), slices.Max(imp.Classical)
		if lo == hi {
			classical = fmt.Sprintf(" (%d B)", lo)
		} else {
			classical = fmt.Sprintf(" (%d–%d B)", lo, hi)
		}
	}
	bound := ""
	if !imp.SizeExact {
		bound = "≥ "
	}
	enc := ""
	if imp.Encoding != "" {
		enc = " as " + imp.Encoding
	}
	line := fmt.Sprintf("%s%s → %s: %s%d B%s", imp.Asset, classical, imp.Target, bound, imp.Size, enc)
	if imp.HardCoded {
		line += "; the limit hard-codes the classical size"
	}
	return line
}

func pathLine(ps []finding.Position) string {
	parts := make([]string, 0, len(ps))
	prevFile := ""
	for _, p := range ps {
		if p.File == prevFile {
			parts = append(parts, fmt.Sprintf(":%d", p.Line))
		} else {
			parts = append(parts, fmt.Sprintf("%s:%d", p.File, p.Line))
		}
		prevFile = p.File
	}
	return strings.Join(parts, " → ")
}

// ImpactJSON writes the impact result as JSON.
func ImpactJSON(w io.Writer, r *ImpactReport) error {
	t := r.Result.Targets
	doc := struct {
		Tool       string          `json:"tool"`
		Version    string          `json:"version"`
		Module     string          `json:"module,omitempty"`
		Targets    map[string]any  `json:"targets"`
		Sources    int             `json:"sources"`
		Impacts    []impact.Impact `json:"impacts"`
		Suppressed []impact.Impact `json:"suppressed,omitempty"`
	}{
		Tool: "pqshift", Version: r.ToolVersion, Module: r.Module,
		Targets: map[string]any{
			"signature": map[string]any{"name": t.Sig.Name, "publicKey": t.Sig.PublicKey, "signature": t.Sig.Signature},
			"kem": map[string]any{"name": t.KEM.Name, "encapsulationKey": t.KEM.EncapsulationKey,
				"ciphertext": t.KEM.Ciphertext},
		},
		Sources:    r.Result.Sources,
		Impacts:    r.Result.Impacts,
		Suppressed: r.Result.Suppressed,
	}
	if doc.Impacts == nil {
		doc.Impacts = []impact.Impact{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
