package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
	"github.com/Rayenbabdallah/PQShift/internal/rules"
)

// SARIF 2.1.0 (OASIS), the subset GitHub code scanning and most CI dashboards read.

// InformationURI is the project page reported in SARIF output.
var InformationURI = "https://github.com/Rayenbabdallah/PQShift"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool               sarifTool                   `json:"tool"`
	AutomationDetails  *sarifAutomation            `json:"automationDetails,omitempty"`
	OriginalURIBaseIDs map[string]sarifArtifactLoc `json:"originalUriBaseIds,omitempty"`
	Results            []sarifResult               `json:"results"`
}

type sarifAutomation struct {
	ID string `json:"id"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version,omitempty"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifHelp      `json:"help"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	RelatedLocations    []sarifLocation    `json:"relatedLocations,omitempty"`
	CodeFlows           []sarifCodeFlow    `json:"codeFlows,omitempty"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          map[string]any     `json:"properties,omitempty"`
}

type sarifLocation struct {
	ID               int                   `json:"id,omitempty"`
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	Message          *sarifText            `json:"message,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
	Region           *sarifRegion     `json:"region,omitempty"`
}

type sarifArtifactLoc struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifThreadFlowLocation `json:"locations"`
}

type sarifThreadFlowLocation struct {
	Location sarifLocation `json:"location"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

const (
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	srcRoot     = "%SRCROOT%"
)

func sarifLoc(p finding.Position, msg string) sarifLocation {
	l := sarifLocation{PhysicalLocation: sarifPhysicalLocation{
		ArtifactLocation: sarifArtifactLoc{URI: p.File, URIBaseID: srcRoot},
	}}
	if p.Line > 0 {
		l.PhysicalLocation.Region = &sarifRegion{StartLine: p.Line, StartColumn: p.Column}
	}
	if msg != "" {
		l.Message = &sarifText{Text: msg}
	}
	return l
}

// sarifLevel and securitySeverity map pqshift severities to SARIF levels and
// to GitHub's 0-10 security-severity scale (7+ high, 4-6.9 medium, <4 low).
func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.High:
		return "error"
	case finding.Medium:
		return "warning"
	}
	return "note"
}

func securitySeverity(s finding.Severity) string {
	switch s {
	case finding.High:
		return "7.5"
	case finding.Medium:
		return "5.5"
	case finding.Low:
		return "3.0"
	}
	return "0.0"
}

// fingerprint is stable across edits that move code: it hashes what the
// finding is and where it lives (file and function), not its line, plus an
// occurrence count to keep repeats in one function apart.
func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:16])
}

type fingerprinter map[string]int

func (fp fingerprinter) next(parts ...string) string {
	k := strings.Join(parts, "\x00")
	fp[k]++
	return fingerprint(append(parts, fmt.Sprint(fp[k]))...)
}

func driver(version string, rs []sarifRule) sarifDriver {
	d := sarifDriver{Name: "pqshift", Version: version, InformationURI: InformationURI, Rules: rs}
	if v := strings.TrimPrefix(version, "v"); v != "" && v[0] >= '0' && v[0] <= '9' {
		d.SemanticVersion = v
	}
	if d.Rules == nil {
		d.Rules = []sarifRule{}
	}
	return d
}

func ruleName(id string) string {
	var b strings.Builder
	for _, part := range strings.Split(strings.TrimPrefix(id, "PQ-"), "-") {
		if part == "" {
			continue
		}
		b.WriteString(part[:1])
		b.WriteString(strings.ToLower(part[1:]))
	}
	return b.String()
}

// SARIF writes scan findings at or above min, plus suppressed findings marked
// as suppressed, as a SARIF 2.1.0 log.
func SARIF(w io.Writer, r *Report, min finding.Severity) error {
	type entry struct {
		f          finding.Finding
		suppressed bool
	}
	var all []entry
	for _, f := range Filter(r.Findings, min) {
		all = append(all, entry{f, false})
	}
	for _, f := range Filter(r.Suppressed, min) {
		all = append(all, entry{f, true})
	}
	sort.SliceStable(all, func(i, j int) bool { return lessPos(all[i].f.Pos, all[j].f.Pos) })

	index := map[string]int{}
	var rs []sarifRule
	fp := fingerprinter{}
	results := []sarifResult{}
	for _, e := range all {
		f := e.f
		i, ok := index[f.RuleID]
		if !ok {
			i = len(rs)
			index[f.RuleID] = i
			rs = append(rs, scanRule(f))
		}
		msg := f.Message
		if f.Recommendation != "" {
			msg += " Fix: " + f.Recommendation
		}
		props := map[string]any{"algorithm": f.Label(), "risk": f.Risk, "primitive": f.Primitive, "kind": f.Kind}
		if f.NIST != nil {
			props["nist"] = f.NIST
		}
		res := sarifResult{
			RuleID: f.RuleID, RuleIndex: i, Level: sarifLevel(f.Severity),
			Message:             sarifText{Text: msg},
			Locations:           []sarifLocation{sarifLoc(f.Pos, "")},
			PartialFingerprints: map[string]string{"pqshift/v1": fp.next(f.RuleID, f.Pos.File, f.Func, f.Label())},
			Properties:          props,
		}
		if e.suppressed {
			res.Suppressions = []sarifSuppression{{Kind: "inSource", Justification: f.Justification}}
		}
		results = append(results, res)
	}
	return writeSARIF(w, sarifRun{
		Tool:              sarifTool{Driver: driver(r.ToolVersion, rs)},
		AutomationDetails: &sarifAutomation{ID: "pqshift/scan/"},
		Results:           results,
	})
}

func scanRule(f finding.Finding) sarifRule {
	short := f.Label() + ": " + string(f.Risk)
	full := f.Message
	fix := f.Recommendation
	if r := rules.ByID(f.RuleID); r != nil {
		if r.Message != "" {
			full = r.Message
		}
		if r.Fix != "" {
			fix = r.Fix
		}
	}
	help := full
	md := "**" + f.RuleID + "**: " + full
	if fix != "" {
		help += "\n\nFix: " + fix
		md += "\n\n**Fix:** " + fix
	}
	if f.NIST != nil {
		help += "\n\nNIST: " + nistLine(f.NIST)
		md += "\n\n**NIST:** " + nistLine(f.NIST)
	}
	tags := []string{"security", "cryptography", "post-quantum", string(f.Risk)}
	return sarifRule{
		ID: f.RuleID, Name: ruleName(f.RuleID),
		ShortDescription:     sarifText{Text: short},
		FullDescription:      sarifText{Text: full},
		Help:                 sarifHelp{Text: help, Markdown: md},
		DefaultConfiguration: sarifConfig{Level: sarifLevel(f.Severity)},
		Properties: map[string]any{
			"tags": tags, "precision": "high", "problem.severity": sarifLevel(f.Severity),
			"security-severity": securitySeverity(f.Severity),
		},
	}
}

// ImpactSARIF writes impacts as SARIF results located at the sink, with the
// crypto call as a related location and the data-flow path as a code flow.
func ImpactSARIF(w io.Writer, r *ImpactReport) error {
	type entry struct {
		imp        impact.Impact
		suppressed bool
	}
	var all []entry
	for _, imp := range r.Result.Impacts {
		all = append(all, entry{imp, false})
	}
	for _, imp := range r.Result.Suppressed {
		all = append(all, entry{imp, true})
	}
	index := map[string]int{}
	var rs []sarifRule
	fp := fingerprinter{}
	results := []sarifResult{}
	for _, e := range all {
		imp := e.imp
		i, ok := index[imp.RuleID]
		if !ok {
			i = len(rs)
			index[imp.RuleID] = i
			rs = append(rs, impactRule(imp))
		}
		msg := fmt.Sprintf("%s. %s. From %s %s. Fix: %s", capitalize(imp.Assumption), sizeLine(imp), imp.Source, imp.Symbol, imp.Fix)
		res := sarifResult{
			RuleID: imp.RuleID, RuleIndex: i, Level: "warning",
			Message:   sarifText{Text: msg},
			Locations: []sarifLocation{sarifLoc(imp.Sink, "")},
			RelatedLocations: []sarifLocation{func() sarifLocation {
				l := sarifLoc(imp.Source, imp.Asset+" produced here ("+imp.Symbol+")")
				l.ID = 1
				return l
			}()},
			PartialFingerprints: map[string]string{
				"pqshift/v1": fp.next(imp.RuleID, imp.Sink.File, imp.SinkFunc, imp.Source.File, imp.SourceFunc, imp.Symbol),
			},
			Properties: map[string]any{
				"limit": imp.Limit, "postQuantumSize": imp.Size, "postQuantumSizeExact": imp.SizeExact,
				"target": imp.Target, "hardCodesClassicalSize": imp.HardCoded,
			},
		}
		if len(imp.Path) > 1 {
			var locs []sarifThreadFlowLocation
			for _, p := range imp.Path {
				locs = append(locs, sarifThreadFlowLocation{Location: sarifLoc(p, "")})
			}
			res.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{{Locations: locs}}}}
		}
		if e.suppressed {
			res.Suppressions = []sarifSuppression{{Kind: "inSource", Justification: imp.Justification}}
		}
		results = append(results, res)
	}
	return writeSARIF(w, sarifRun{
		Tool:              sarifTool{Driver: driver(r.ToolVersion, rs)},
		AutomationDetails: &sarifAutomation{ID: "pqshift/impact/"},
		Results:           results,
	})
}

func impactRule(imp impact.Impact) sarifRule {
	full := "A quantum-vulnerable key, signature or ciphertext reaches code that assumes its classical size; " +
		"the post-quantum replacement will not fit."
	return sarifRule{
		ID: imp.RuleID, Name: ruleName(imp.RuleID),
		ShortDescription:     sarifText{Text: "Size assumption broken by post-quantum sizes: " + strings.ToLower(strings.TrimPrefix(imp.RuleID, "PQ-IMPACT-"))},
		FullDescription:      sarifText{Text: full},
		Help:                 sarifHelp{Text: full + "\n\nFix: " + imp.Fix, Markdown: full + "\n\n**Fix:** " + imp.Fix},
		DefaultConfiguration: sarifConfig{Level: "warning"},
		Properties: map[string]any{
			"tags": []string{"security", "cryptography", "post-quantum", "migration"}, "precision": "medium",
			"problem.severity": "warning", "security-severity": "4.0",
		},
	}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func writeSARIF(w io.Writer, run sarifRun) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: "2.1.0", Runs: []sarifRun{run}})
}

func lessPos(a, b finding.Position) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return a.Column < b.Column
}
