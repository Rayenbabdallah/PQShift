package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
	"github.com/Rayenbabdallah/PQShift/internal/plan"
)

func samplePlan() *PlanReport {
	r := sample()
	imps := []impact.Impact{{RuleID: "PQ-IMPACT-COLUMN", Source: finding.Position{File: "a.go", Line: 3},
		Sink: finding.Position{File: "db.go", Line: 7}, Limit: 65, Size: 1088, HardCoded: true,
		Assumption: "stored in a field limited to 65", Target: "ML-KEM-768 key share"}}
	t := impact.DefaultTargets()
	pl := plan.Build(r.Findings, imps, plan.Options{Now: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC), Targets: t})
	return &PlanReport{ToolVersion: "test", Module: "example.com/m", Plan: pl}
}

func TestPlanText(t *testing.T) {
	var buf bytes.Buffer
	if err := PlanText(&buf, samplePlan()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, s := range []string{
		"1 of 4 crypto sites are post-quantum or hybrid (25%)",
		"PHASE 1  Turn on post-quantum TLS",
		"1.1  [S] Allow hybrid ML-KEM key exchange",
		"2.1  [M] Replace ECDH key establishment with ML-KEM-768",
		"sinks    db.go:7 COLUMN",
		"also     db.go",
		"due      2035-12-31 (9.1 years) · NIST IR 8547 Table 4",
		"            HIGH · ECDH\n",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("text output lacks %q:\n%s", s, out)
		}
	}
}

func TestPlanMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := PlanMarkdown(&buf, samplePlan()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, s := range []string{
		"# Post-quantum migration plan: example.com/m",
		"| 1. Turn on post-quantum TLS | harvest-now-decrypt-later | 1 | S |",
		"- [ ] **2.1 Replace ECDH key establishment with ML-KEM-768**",
		"  - [ ] `db.go:7` COLUMN: stored in a field limited to 65; needs 1088 bytes (hard-coded classical size)",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("markdown lacks %q:\n%s", s, out)
		}
	}
}

func TestPlanJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := PlanJSON(&buf, samplePlan()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Readiness plan.Readiness `json:"readiness"`
		Items     []struct {
			ID     string `json:"id"`
			Effort string `json:"effort"`
			Sinks  []struct {
				Class string `json:"class"`
			} `json:"sinks"`
		} `json:"items"`
		Phases []struct {
			Phase int `json:"phase"`
			Items int `json:"items"`
		} `json:"phases"`
		Points plan.Points `json:"effortPoints"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Items) != 2 || doc.Items[1].ID != "2.1" || len(doc.Items[1].Sinks) != 1 || doc.Items[1].Sinks[0].Class != "storage" {
		t.Errorf("items = %+v", doc.Items)
	}
	if len(doc.Phases) != 5 || doc.Phases[0].Items != 1 || doc.Points != plan.DefaultPoints {
		t.Errorf("phases = %+v points = %+v", doc.Phases, doc.Points)
	}
}
