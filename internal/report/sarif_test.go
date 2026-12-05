package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
)

type sarifDoc struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID         string         `json:"id"`
					Properties map[string]any `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex int    `json:"ruleIndex"`
			Level     string `json:"level"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI       string `json:"uri"`
						URIBaseID string `json:"uriBaseId"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			CodeFlows           []json.RawMessage `json:"codeFlows"`
			RelatedLocations    []json.RawMessage `json:"relatedLocations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Suppressions        []struct {
				Kind          string `json:"kind"`
				Justification string `json:"justification"`
			} `json:"suppressions"`
		} `json:"results"`
	} `json:"runs"`
}

func decodeSARIF(t *testing.T, b []byte) sarifDoc {
	t.Helper()
	var d sarifDoc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if d.Version != "2.1.0" || len(d.Runs) != 1 || d.Runs[0].Tool.Driver.Name != "pqshift" {
		t.Fatalf("header = %+v", d)
	}
	return d
}

func TestSARIF(t *testing.T) {
	r := sample()
	sup := r.Findings[1]
	sup.Justification = "test vector"
	r.Suppressed = []finding.Finding{sup}
	r.Findings = append(r.Findings[:1], r.Findings[2:]...)

	var buf bytes.Buffer
	if err := SARIF(&buf, r, finding.Low); err != nil {
		t.Fatal(err)
	}
	d := decodeSARIF(t, buf.Bytes())
	run := d.Runs[0]
	if len(run.Results) != 3 { // ECDH keygen, TLS curves, suppressed ECDH exchange (ML-KEM is info, below Low)
		t.Fatalf("results = %+v", run.Results)
	}
	rules := run.Tool.Driver.Rules
	for _, res := range run.Results {
		if rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("ruleIndex %d points at %s, want %s", res.RuleIndex, rules[res.RuleIndex].ID, res.RuleID)
		}
		loc := res.Locations[0].PhysicalLocation
		if loc.ArtifactLocation.URIBaseID != "%SRCROOT%" || loc.Region.StartLine == 0 || res.PartialFingerprints["pqshift/v1"] == "" {
			t.Errorf("result = %+v", res)
		}
		if res.Level != "error" {
			t.Errorf("%s level = %s, want error for high severity", res.RuleID, res.Level)
		}
		suppressed := len(res.Suppressions) == 1 && res.Suppressions[0].Kind == "inSource" && res.Suppressions[0].Justification == "test vector"
		if suppressed != (res.RuleID == "PQ-ECDH-EXCHANGE") {
			t.Errorf("%s suppressions = %+v", res.RuleID, res.Suppressions)
		}
	}
	if rules[0].Properties["security-severity"] != "7.5" {
		t.Errorf("rule properties = %v", rules[0].Properties)
	}

	// Fingerprints ignore line numbers, so moving code keeps alerts stable.
	moved := sample()
	for i := range moved.Findings {
		moved.Findings[i].Pos.Line += 10
	}
	var a, b bytes.Buffer
	SARIF(&a, sample(), finding.Low)
	SARIF(&b, moved, finding.Low)
	da, db := decodeSARIF(t, a.Bytes()), decodeSARIF(t, b.Bytes())
	for i := range da.Runs[0].Results {
		if da.Runs[0].Results[i].PartialFingerprints["pqshift/v1"] != db.Runs[0].Results[i].PartialFingerprints["pqshift/v1"] {
			t.Errorf("fingerprint %d changed when code moved", i)
		}
	}
}

func TestImpactSARIF(t *testing.T) {
	pos := func(f string, l int) finding.Position { return finding.Position{File: f, Line: l, Column: 1} }
	imp := impact.Impact{RuleID: "PQ-IMPACT-COLUMN", Sink: pos("store/m.go", 13), Source: pos("kex/k.go", 21),
		Symbol: "crypto/ecdh.PublicKey.Bytes", Asset: "ECDH public key", Target: "ML-KEM-768 key share",
		Size: 1088, Limit: 65, Assumption: "stored in a field limited to 65", Fix: "Widen the column.",
		Path: []finding.Position{pos("kex/k.go", 21), pos("kex/k.go", 22), pos("store/m.go", 12)}}
	res := &impact.Result{Targets: impact.DefaultTargets(), Impacts: []impact.Impact{imp}}
	var buf bytes.Buffer
	if err := ImpactSARIF(&buf, &ImpactReport{ToolVersion: "v0.1.0", Result: res}); err != nil {
		t.Fatal(err)
	}
	d := decodeSARIF(t, buf.Bytes())
	r := d.Runs[0].Results
	if len(r) != 1 || r[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "store/m.go" ||
		len(r[0].CodeFlows) != 1 || len(r[0].RelatedLocations) != 1 || r[0].Level != "warning" {
		t.Errorf("impact result = %+v", r)
	}
}
