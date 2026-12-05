package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
)

// CBOMOptions carries the non-deterministic parts of a CBOM, so callers (and
// tests) control them.
type CBOMOptions struct {
	SerialNumber string // "urn:uuid:..."; omitted if empty
	Timestamp    string // RFC 3339; omitted if empty
}

// CycloneDX 1.6 subset used for cryptographic bills of materials.
type cdxBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber,omitempty"`
	Version      int            `json:"version"`
	Metadata     cdxMetadata    `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Timestamp string        `json:"timestamp,omitempty"`
	Tools     cdxTools      `json:"tools"`
	Component *cdxComponent `json:"component,omitempty"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type             string          `json:"type"`
	BOMRef           string          `json:"bom-ref,omitempty"`
	Name             string          `json:"name"`
	Version          string          `json:"version,omitempty"`
	CryptoProperties *cdxCryptoProps `json:"cryptoProperties,omitempty"`
	Evidence         *cdxEvidence    `json:"evidence,omitempty"`
	Properties       []cdxProperty   `json:"properties,omitempty"`
}

type cdxCryptoProps struct {
	AssetType           string         `json:"assetType"`
	AlgorithmProperties *cdxAlgProps   `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *cdxProtoProps `json:"protocolProperties,omitempty"`
}

type cdxAlgProps struct {
	Primitive                string   `json:"primitive,omitempty"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	NistQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type cdxProtoProps struct {
	Type string `json:"type"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

type cdxOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	Offset            int    `json:"offset,omitempty"`
	Symbol            string `json:"symbol,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CBOM writes a CycloneDX 1.6 cryptographic bill of materials. Findings are
// grouped into one component per crypto asset; each finding is an occurrence.
func CBOM(w io.Writer, r *Report, min finding.Severity, opts CBOMOptions) error {
	bom := cdxBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: opts.SerialNumber,
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: opts.Timestamp,
			Tools: cdxTools{Components: []cdxComponent{
				{Type: "application", Name: "pqshift", Version: r.ToolVersion},
			}},
		},
		Components: []cdxComponent{},
	}
	if r.Module != "" {
		bom.Metadata.Component = &cdxComponent{Type: "application", BOMRef: "module:" + r.Module, Name: r.Module}
	}

	type asset struct {
		comp     cdxComponent
		severity finding.Severity
		first    finding.Finding
		funcs    map[finding.Function]bool
	}
	assets := map[string]*asset{}
	var order []string

	for _, f := range Filter(r.Findings, min) {
		key, protocol := assetKey(f)
		a := assets[key]
		if a == nil {
			a = &asset{first: f, severity: f.Severity, funcs: map[finding.Function]bool{}}
			a.comp = cdxComponent{Type: "cryptographic-asset", BOMRef: "crypto/" + slug(key), Name: f.Label()}
			if protocol {
				a.comp.Name = f.Algorithm
				a.comp.CryptoProperties = &cdxCryptoProps{AssetType: "protocol",
					ProtocolProperties: &cdxProtoProps{Type: strings.ToLower(f.Algorithm)}}
			} else {
				a.comp.CryptoProperties = &cdxCryptoProps{AssetType: "algorithm", AlgorithmProperties: &cdxAlgProps{
					Primitive:                string(f.Primitive),
					ParameterSetIdentifier:   f.Variant,
					ExecutionEnvironment:     executionEnvironment(f),
					NistQuantumSecurityLevel: f.QuantumLevel,
				}}
			}
			a.comp.Evidence = &cdxEvidence{}
			assets[key] = a
			order = append(order, key)
		}
		if f.Severity > a.severity {
			a.severity = f.Severity
		}
		for _, fn := range f.Functions {
			a.funcs[fn] = true
		}
		ctx := f.RuleID + ": " + f.Message
		if f.Func != "" {
			ctx += " (in " + f.Func + ")"
		}
		a.comp.Evidence.Occurrences = append(a.comp.Evidence.Occurrences, cdxOccurrence{
			Location:          f.Pos.File,
			Line:              f.Pos.Line,
			Offset:            f.Pos.Column,
			Symbol:            strings.Join(f.Symbols, ", "),
			AdditionalContext: ctx,
		})
	}

	sort.SliceStable(order, func(i, j int) bool {
		ai, aj := assets[order[i]], assets[order[j]]
		if ai.severity != aj.severity {
			return ai.severity > aj.severity
		}
		return ai.comp.Name < aj.comp.Name
	})
	for _, key := range order {
		a := assets[key]
		if ap := a.comp.CryptoProperties.AlgorithmProperties; ap != nil {
			for fn := range a.funcs {
				ap.CryptoFunctions = append(ap.CryptoFunctions, string(fn))
			}
			sort.Strings(ap.CryptoFunctions)
		}
		props := []cdxProperty{
			{"pqshift:risk", string(a.first.Risk)},
			{"pqshift:severity", a.severity.String()},
		}
		if t := a.first.NIST; t != nil {
			if t.DeprecatedAfter > 0 {
				props = append(props, cdxProperty{"pqshift:nist:deprecatedAfter", fmt.Sprint(t.DeprecatedAfter)})
			}
			if t.DisallowedAfter > 0 {
				props = append(props, cdxProperty{"pqshift:nist:disallowedAfter", fmt.Sprint(t.DisallowedAfter)})
			}
			if t.FederalDeadline != "" {
				props = append(props, cdxProperty{"pqshift:nist:federalDeadline", t.FederalDeadline})
			}
			props = append(props, cdxProperty{"pqshift:nist:reference", t.Reference})
		}
		if a.first.Recommendation != "" {
			props = append(props, cdxProperty{"pqshift:recommendation", a.first.Recommendation})
		}
		a.comp.Properties = props
		bom.Components = append(bom.Components, a.comp)
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

// assetKey groups findings into CBOM components.
// executionEnvironment says where the key material lives: in the process for
// library calls, in a KMS or HSM ("other") for cloud key services, and
// "unknown" behind crypto.Signer, which may be either.
func executionEnvironment(f finding.Finding) string {
	switch {
	case strings.HasPrefix(f.RuleID, "PQ-KMS-"):
		return "other"
	case f.RuleID == "PQ-SIGNER":
		return "unknown"
	}
	return "software-plain-ram"
}

func assetKey(f finding.Finding) (key string, protocol bool) {
	if f.Algorithm == "TLS" {
		return "protocol/tls", true
	}
	return strings.Join([]string{f.Algorithm, f.Variant, string(f.Primitive)}, "/"), false
}

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}
