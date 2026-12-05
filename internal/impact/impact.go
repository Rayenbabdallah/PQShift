// Package impact traces quantum-vulnerable keys, signatures and ciphertexts
// through a program and reports the code that assumes their classical size.
//
// Post-quantum objects are much larger: an ML-DSA-65 signature is 3309 bytes
// where Ed25519's is 64, and an ML-KEM-768 encapsulation key is 1184 bytes where an
// X25519 share is 32. The crypto call is rarely what breaks. What breaks is a
// [64]byte array, a length check, a uint8 length prefix, a VARCHAR(128) column or
// a cookie, often several functions away. This package finds those places.
//
// The analysis is a forward data-flow (taint) analysis over SSA form
// (golang.org/x/tools/go/ssa). It follows values through assignments, calls and
// returns within the scanned packages, struct fields, captured variables and
// size-changing encodings (base64, hex). Library calls are modeled by tables in
// model.go. Interface method calls and reflection are not followed, so the results
// are a lower bound: every reported impact is backed by a concrete path.
package impact

import (
	"fmt"
	"go/token"
	"path/filepath"
	"sort"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/load"
	"github.com/Rayenbabdallah/PQShift/internal/suppress"
)

// Impact is one place where a quantum-vulnerable value meets a size assumption
// that its post-quantum replacement violates.
type Impact struct {
	RuleID     string             `json:"ruleId"`
	Severity   finding.Severity   `json:"severity"`
	Sink       finding.Position   `json:"sink"`
	SinkFunc   string             `json:"sinkFunction,omitempty"`
	Assumption string             `json:"assumption"`
	Detail     string             `json:"detail,omitempty"`
	Limit      int                `json:"limit"`
	ExactLimit bool               `json:"limitIsExact"` // the sink needs exactly Limit bytes (else: at most)
	Source     finding.Position   `json:"source"`
	SourceFunc string             `json:"sourceFunction,omitempty"`
	Symbol     string             `json:"symbol"`
	Asset      string             `json:"asset"`
	Classical  []int              `json:"classicalSizes,omitempty"`
	Target     string             `json:"target"`
	Size       int                `json:"postQuantumSize"` // lower bound, after encodings
	SizeExact  bool               `json:"postQuantumSizeExact"`
	Encoding   string             `json:"encoding,omitempty"`
	HardCoded  bool               `json:"hardCodesClassicalSize"` // Limit equals a classical size of the asset
	Path       []finding.Position `json:"path,omitempty"`
	Fix        string             `json:"fix"`
	// Justification is set on impacts suppressed by //pqshift:ignore.
	Justification string `json:"justification,omitempty"`
}

// Result is the outcome of an impact analysis.
type Result struct {
	Targets    Targets
	Sources    int // crypto call sites whose results were traced
	Impacts    []Impact
	Suppressed []Impact // silenced by //pqshift:ignore on the sink or source line
}

type sinkKind int

const (
	sinkArray sinkKind = iota
	sinkCopy
	sinkLenExact
	sinkLenMax
	sinkLenPrefix
	sinkSlice
	sinkOffset
	sinkColumn
	sinkValidate
	sinkCookie
	sinkHeader
	sinkDatagram
)

var sinkInfo = map[sinkKind]struct {
	id  string
	fix string
}{
	sinkArray:     {"PQ-IMPACT-ARRAY", "Use a []byte, or size the array from the target scheme's constant."},
	sinkCopy:      {"PQ-IMPACT-COPY", "Allocate the buffer from len(src); copy silently drops the extra bytes."},
	sinkLenExact:  {"PQ-IMPACT-LENCHECK", "Check against the scheme's size constant, or dispatch on the algorithm."},
	sinkLenMax:    {"PQ-IMPACT-LENMAX", "Raise the limit to fit the post-quantum size."},
	sinkLenPrefix: {"PQ-IMPACT-LENPREFIX", "Widen the length prefix (uint16 or uint32, or a varint)."},
	sinkSlice:     {"PQ-IMPACT-SLICE", "Slice by the real length rather than a constant."},
	sinkOffset:    {"PQ-IMPACT-OFFSET", "Parse with explicit lengths (length-prefixed fields) instead of fixed offsets."},
	sinkColumn:    {"PQ-IMPACT-COLUMN", "Widen the column (or use TEXT/BLOB) and add a schema migration."},
	sinkValidate:  {"PQ-IMPACT-VALIDATE", "Update the validation rule to the post-quantum size."},
	sinkCookie:    {"PQ-IMPACT-COOKIE", "Keep large tokens server-side (session ID in the cookie) or split them."},
	sinkHeader:    {"PQ-IMPACT-HEADER", "Check proxy and server header limits, or move the value to the body."},
	sinkDatagram:  {"PQ-IMPACT-DATAGRAM", "Fragment at the application layer or move to a stream transport."},
}

func assumption(kind sinkKind, limit int, detail string) string {
	switch kind {
	case sinkArray:
		return fmt.Sprintf("converted to a [%d]byte array, which panics unless it is exactly %d bytes", limit, limit)
	case sinkCopy:
		return fmt.Sprintf("copied into a %d-byte buffer; copy truncates silently", limit)
	case sinkLenExact:
		return fmt.Sprintf("length compared with %d (%s)", limit, detail)
	case sinkLenMax:
		return fmt.Sprintf("length limited to %d (%s)", limit, detail)
	case sinkLenPrefix:
		return fmt.Sprintf("length converted to %s, max %d", detail, limit)
	case sinkSlice:
		return fmt.Sprintf("sliced at a constant bound %s, keeping at most %d bytes", detail, limit)
	case sinkOffset:
		return fmt.Sprintf("sliced at constant offset %d, assuming a %d-byte prefix", limit, limit)
	case sinkColumn:
		return fmt.Sprintf("stored in a field limited to %d by %s", limit, detail)
	case sinkValidate:
		return fmt.Sprintf("validated to %d by %s", limit, detail)
	case sinkCookie, sinkHeader, sinkDatagram:
		return fmt.Sprintf("sent where %d bytes is the practical limit: %s", limit, detail)
	}
	return "size assumption"
}

// Analyze builds SSA for the loaded packages and runs the impact analysis.
func Analyze(p *load.Program, t Targets) *Result {
	prog, pkgs := ssautil.Packages(p.Packages, ssa.InstantiateGenerics)
	ours := map[*ssa.Package]bool{}
	for _, sp := range pkgs {
		if sp != nil {
			sp.Build()
			ours[sp] = true
		}
	}
	var fns []*ssa.Function
	for fn := range ssautil.AllFunctions(prog) {
		if fn.Blocks != nil && fn.Pkg != nil && ours[fn.Pkg] && fn.Synthetic == "" {
			fns = append(fns, fn)
		}
	}
	// Map iteration order is random; sort so seeding and reports are deterministic.
	sort.Slice(fns, func(i, j int) bool {
		if fns[i].Pos() != fns[j].Pos() {
			return fns[i].Pos() < fns[j].Pos()
		}
		return fns[i].String() < fns[j].String()
	})

	e := newEngine(p, prog, t, ours)
	e.index(fns)
	e.seed(fns)
	e.run()

	res := &Result{Targets: t, Sources: e.nsources}
	sup := suppress.NewCache()
	for _, imp := range e.impacts {
		ok, why := sup.Match(absPath(p.Root, imp.Sink.File), imp.Sink.Line, imp.RuleID)
		if !ok {
			ok, why = sup.Match(absPath(p.Root, imp.Source.File), imp.Source.Line, imp.RuleID)
		}
		if ok {
			imp.Justification = why
			res.Suppressed = append(res.Suppressed, *imp)
			continue
		}
		res.Impacts = append(res.Impacts, *imp)
	}
	sortImpacts(res.Impacts)
	sortImpacts(res.Suppressed)
	return res
}

func absPath(root, file string) string {
	f := filepath.FromSlash(file)
	if filepath.IsAbs(f) {
		return f
	}
	return filepath.Join(root, f)
}

func sortImpacts(imps []Impact) {
	sort.Slice(imps, func(i, j int) bool {
		a, b := imps[i], imps[j]
		if a.Sink != b.Sink {
			return lessPos(a.Sink, b.Sink)
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return lessPos(a.Source, b.Source)
	})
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

func (e *engine) position(pos token.Pos, fn *ssa.Function) finding.Position {
	if !pos.IsValid() && fn != nil {
		pos = fn.Pos()
	}
	if !pos.IsValid() {
		return finding.Position{}
	}
	pp := e.prog.Fset.Position(pos)
	return finding.Position{File: e.p.Rel(pp.Filename), Line: pp.Line, Column: pp.Column}
}
