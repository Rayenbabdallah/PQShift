package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/plan"
)

// PlanReport is the input for plan renderers.
type PlanReport struct {
	ToolVersion string
	Module      string
	Root        string
	Plan        *plan.Plan
}

func (r *PlanReport) target() string {
	if r.Module != "" {
		return r.Module
	}
	return r.Root
}

func readinessLine(rd plan.Readiness) string {
	pct := 0
	if rd.Sites > 0 {
		pct = 100 * rd.PostQuantum / rd.Sites
	}
	return fmt.Sprintf("%d of %d crypto sites are post-quantum or hybrid (%d%%)", rd.PostQuantum, rd.Sites, pct)
}

func readinessDetail(rd plan.Readiness) string {
	var parts []string
	if rd.QuantumVulnerable > 0 {
		parts = append(parts, fmt.Sprintf("%d quantum-vulnerable", rd.QuantumVulnerable))
	}
	if rd.ClassicalWeak > 0 {
		parts = append(parts, fmt.Sprintf("%d classically weak", rd.ClassicalWeak))
	}
	if rd.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("%d decided at runtime", rd.Unknown))
	}
	return strings.Join(parts, " · ")
}

func effortLine(p *plan.Plan) string {
	parts := []string{fmt.Sprintf("%d item%s", len(p.Items), plural(len(p.Items)))}
	for _, e := range []plan.Effort{plan.EffortS, plan.EffortM, plan.EffortL, plan.EffortXL} {
		if n := p.Effort[e]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", e, n))
		}
	}
	return strings.Join(parts, " · ")
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// siteLine lists distinct source lines compactly: "a.go:12, :13, b.go:4".
func siteLine(sites []plan.Site) string {
	var ps []finding.Position
	seen := map[string]bool{}
	for _, s := range sites {
		k := fmt.Sprintf("%s:%d", s.Pos.File, s.Pos.Line)
		if !seen[k] {
			seen[k] = true
			ps = append(ps, s.Pos)
		}
	}
	return compactPositions(ps, ", ")
}

func compactPositions(ps []finding.Position, sep string) string {
	parts := make([]string, 0, len(ps))
	prev := ""
	for _, p := range ps {
		if p.File == prev {
			parts = append(parts, fmt.Sprintf(":%d", p.Line))
		} else {
			parts = append(parts, fmt.Sprintf("%s:%d", p.File, p.Line))
		}
		prev = p.File
	}
	return strings.Join(parts, sep)
}

func sinkLabel(s plan.Sink) string {
	return strings.TrimPrefix(s.RuleID, "PQ-IMPACT-")
}

func sinkLine(sinks []plan.Sink, max int) string {
	var parts []string
	prev := ""
	for i, s := range sinks {
		if max > 0 && i == max {
			parts = append(parts, fmt.Sprintf("+%d more", len(sinks)-max))
			break
		}
		loc := fmt.Sprintf("%s:%d", s.Pos.File, s.Pos.Line)
		if s.Pos.File == prev {
			loc = fmt.Sprintf(":%d", s.Pos.Line)
		}
		prev = s.Pos.File
		parts = append(parts, loc+" "+sinkLabel(s))
	}
	return strings.Join(parts, " · ")
}

func effortDetail(it *plan.Item) string {
	s := strings.Join(it.Reasons, ", ")
	s += fmt.Sprintf(" (%d point%s", it.Points, plural(it.Points))
	if it.Mechanical {
		s += ", mechanical"
	}
	return s + ")"
}

// PlanText writes a human-readable migration plan.
func PlanText(w io.Writer, r *PlanReport) error {
	p := &printer{w: w}
	pl := r.Plan
	t := pl.Targets
	p.printf("pqshift %s plan · %s · %s\n", r.ToolVersion, r.target(), pl.Date)
	p.printf("targets: %s signatures, %s key establishment\n\n", t.Sig.Name, t.KEM.Name)
	p.printf("Readiness  %s\n", readinessLine(pl.Readiness))
	if d := readinessDetail(pl.Readiness); d != "" {
		p.printf("           %s\n", d)
	}
	p.printf("Work       %s\n", effortLine(pl))

	if len(pl.Items) == 0 {
		p.printf("\nNothing to migrate: no quantum-vulnerable or weak cryptography found.\n")
		return p.err
	}
	for _, ph := range pl.Phases {
		items := pl.ItemsIn(ph.Phase)
		if len(items) == 0 {
			continue
		}
		p.printf("\nPHASE %d  %s\n", ph.Phase, ph.Name)
		head := ph.Exposure
		if d := pl.PhaseDeadline(ph.Phase); d != "" {
			head += " · deadline " + pl.Due(d)
		}
		p.printf("         %s\n", head)
		p.printf("         %s\n", ph.Why)
		for _, it := range items {
			p.printf("\n  %-4s [%s] %s\n", it.ID, it.Effort, it.Title)
			const ind = "            "
			var head []string
			if it.Package != "" {
				head = append(head, it.Package)
			}
			head = append(head, strings.ToUpper(it.Severity.String()), strings.Join(it.Algorithms, ", "))
			p.printf("%s%s\n", ind, strings.Join(head, " · "))
			p.printf("%ssites    %s\n", ind, siteLine(it.Sites))
			if len(it.Sinks) > 0 {
				p.printf("%ssinks    %s\n", ind, sinkLine(it.Sinks, 8))
			}
			if len(it.Touches) > 0 {
				p.printf("%salso     %s\n", ind, strings.Join(it.Touches, ", "))
			}
			p.printf("%seffort   %s\n", ind, effortDetail(it))
			if len(it.DependsOn) > 0 {
				p.printf("%safter    %s\n", ind, strings.Join(it.DependsOn, ", "))
			}
			if it.Deadline != "" {
				p.printf("%sdue      %s · %s\n", ind, pl.Due(it.Deadline), it.Reference)
			}
			for _, f := range it.Fix {
				p.printf("%sfix      %s\n", ind, f)
			}
			for _, n := range it.Rollout {
				p.printf("%srollout  %s\n", ind, n)
			}
		}
	}
	if n := len(pl.Orphans); n > 0 {
		p.printf("\n%d size impact%s could not be tied to a scan finding; run 'pqshift impact' to see them.\n", n, plural(n))
	}
	p.printf("\nEffort sizes are a heuristic (see -format json for the weights). Size impacts are a lower bound.\n")
	return p.err
}

// PlanMarkdown writes the plan as Markdown with a task list, for an issue or a PR.
func PlanMarkdown(w io.Writer, r *PlanReport) error {
	p := &printer{w: w}
	pl := r.Plan
	t := pl.Targets
	p.printf("# Post-quantum migration plan: %s\n\n", r.target())
	p.printf("Generated by pqshift %s on %s. Targets: %s signatures, %s key establishment ", r.ToolVersion, pl.Date, t.Sig.Name, t.KEM.Name)
	p.printf("(NIST IR 8547).\n\n")
	p.printf("**Readiness:** %s.", readinessLine(pl.Readiness))
	if d := readinessDetail(pl.Readiness); d != "" {
		p.printf(" %s.", d)
	}
	p.printf("\n\n")
	if len(pl.Items) == 0 {
		p.printf("Nothing to migrate: no quantum-vulnerable or weak cryptography found.\n")
		return p.err
	}

	p.printf("| Phase | Exposure | Items | Effort | Deadline |\n|---|---|---|---|---|\n")
	for _, ph := range pl.Phases {
		items := pl.ItemsIn(ph.Phase)
		if len(items) == 0 {
			continue
		}
		sizes := make([]string, 0, len(items))
		for _, it := range items {
			sizes = append(sizes, string(it.Effort))
		}
		d := pl.PhaseDeadline(ph.Phase)
		if d != "" {
			d = pl.Due(d)
		}
		p.printf("| %d. %s | %s | %d | %s | %s |\n", ph.Phase, ph.Name, ph.Exposure, len(items), strings.Join(sizes, " "), d)
	}

	for _, ph := range pl.Phases {
		items := pl.ItemsIn(ph.Phase)
		if len(items) == 0 {
			continue
		}
		p.printf("\n## Phase %d: %s\n\n%s\n\n", ph.Phase, ph.Name, ph.Why)
		for _, it := range items {
			p.printf("- [ ] **%s %s** · `%s` · effort **%s** · %s\n", it.ID, it.Title, it.Package, it.Effort, it.Severity)
			var sites []string
			seen := map[string]bool{}
			for _, s := range it.Sites {
				k := fmt.Sprintf("%s:%d", s.Pos.File, s.Pos.Line)
				if !seen[k] {
					seen[k] = true
					sites = append(sites, fmt.Sprintf("`%s` %s", k, s.Label))
				}
			}
			p.printf("  - Sites: %s\n", strings.Join(sites, ", "))
			for _, s := range it.Sinks {
				hc := ""
				if s.HardCoded {
					hc = " (hard-coded classical size)"
				}
				p.printf("  - [ ] `%s:%d` %s: %s; needs %d bytes%s\n", s.Pos.File, s.Pos.Line, sinkLabel(s), s.Assumption, s.Size, hc)
			}
			p.printf("  - Effort: %s\n", effortDetail(it))
			if len(it.DependsOn) > 0 {
				p.printf("  - After: %s\n", strings.Join(it.DependsOn, ", "))
			}
			if it.Deadline != "" {
				p.printf("  - Due: %s · %s\n", pl.Due(it.Deadline), it.Reference)
			}
			for _, f := range it.Fix {
				p.printf("  - Fix: %s\n", f)
			}
			for _, n := range it.Rollout {
				p.printf("  - Rollout: %s\n", n)
			}
		}
	}
	p.printf("\n---\nEffort sizes are a heuristic; `pqshift plan -format json` lists the weights. ")
	p.printf("Size impacts come from a data-flow analysis that does not follow interface calls or reflection, so they are a lower bound.\n")
	return p.err
}

// PlanJSON writes the plan as JSON.
func PlanJSON(w io.Writer, r *PlanReport) error {
	pl := r.Plan
	t := pl.Targets
	type phase struct {
		plan.PhaseInfo
		Deadline string `json:"deadline,omitempty"`
		Items    int    `json:"items"`
	}
	var phases []phase
	for _, ph := range pl.Phases {
		phases = append(phases, phase{ph, pl.PhaseDeadline(ph.Phase), len(pl.ItemsIn(ph.Phase))})
	}
	items := pl.Items
	if items == nil {
		items = []*plan.Item{}
	}
	doc := map[string]any{
		"tool": "pqshift", "version": r.ToolVersion, "module": r.Module, "date": pl.Date,
		"targets": map[string]any{
			"signature": map[string]any{"name": t.Sig.Name, "publicKey": t.Sig.PublicKey, "signature": t.Sig.Signature},
			"kem": map[string]any{"name": t.KEM.Name, "encapsulationKey": t.KEM.EncapsulationKey,
				"ciphertext": t.KEM.Ciphertext},
		},
		"readiness": pl.Readiness, "phases": phases, "items": items,
		"effortPoints": pl.Points, "effortTotals": pl.Effort,
	}
	if len(pl.Orphans) > 0 {
		doc["unattachedImpacts"] = pl.Orphans
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
