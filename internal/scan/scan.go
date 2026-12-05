// Package scan finds cryptographic assets in Go code using type-checked syntax trees.
//
// The scanner resolves every identifier to the object it refers to (go/types), so
// renamed imports, method calls on crypto types and constants passed around by
// value are all attributed correctly. Matching is driven by the rule table in
// package rules; config analyzers (tls.Config, go.mod, //go:debug) add findings
// that a symbol lookup cannot express.
package scan

import (
	"context"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/load"
	"github.com/Rayenbabdallah/PQShift/internal/rules"
	"github.com/Rayenbabdallah/PQShift/internal/suppress"
)

// Options configures package loading for a scan.
type Options = load.Options

// Result is the outcome of a scan.
type Result struct {
	Root       string            // absolute directory the scan ran in
	Module     string            // main module path, if any
	Findings   []finding.Finding // merged and sorted, most severe first
	Suppressed []finding.Finding // findings silenced by //pqshift:ignore, with their justification
	Packages   int
	Files      int
	LoadErrors []string // package load / type-check problems; the scan continues past them
}

// Run loads the packages described by opts and scans them.
func Run(ctx context.Context, opts Options) (*Result, error) {
	p, err := load.Load(ctx, opts)
	if err != nil {
		return nil, err
	}
	return Analyze(p), nil
}

// Analyze scans already-loaded packages.
func Analyze(p *load.Program) *Result {
	res := &Result{Root: p.Root, Module: p.Module, LoadErrors: slices.Clone(p.Errors)}
	c := &collector{root: p.Root}
	files := map[string]bool{}
	mods := map[string]*moduleInfo{}

	for _, pkg := range p.Packages {
		if pkg.TypesInfo == nil || pkg.Types == nil {
			continue
		}
		res.Packages++
		for _, f := range pkg.Syntax {
			files[pkg.Fset.File(f.Pos()).Name()] = true
		}
		a := newAnalyzer(c, pkg)
		a.scanUses()
		for _, f := range pkg.Syntax {
			a.scanTLSConfig(f)
			a.scanGoDebug(f)
		}
		if m := pkg.Module; m != nil && m.GoMod != "" {
			mi := mods[m.GoMod]
			if mi == nil {
				mi = &moduleInfo{path: m.Path, gomod: m.GoMod}
				mods[m.GoMod] = mi
			}
			if pkg.Name == "main" {
				mi.hasMain = true
				if !slices.Contains(mi.mains, pkg.PkgPath) {
					mi.mains = append(mi.mains, pkg.PkgPath)
				}
			}
			mi.usesTLS = mi.usesTLS || importsTLS(pkg)
		}
	}
	for _, mi := range sortedModules(mods) {
		// Whether a binary of the module uses TLS decides how much its go
		// directive matters; on error, assume it does.
		mainTLS := func() bool {
			ok, err := p.Reaches(context.Background(), mi.mains, map[string]bool{"crypto/tls": true})
			return ok || err != nil
		}
		if err := checkModule(c, mi, mainTLS); err != nil {
			res.LoadErrors = append(res.LoadErrors, err.Error())
		}
	}

	res.Files = len(files)
	sup := suppress.NewCache()
	for _, f := range c.results() {
		if ok, why := sup.Match(absPath(p.Root, f.Pos.File), f.Pos.Line, f.RuleID); ok {
			f.Justification = why
			res.Suppressed = append(res.Suppressed, f)
			continue
		}
		res.Findings = append(res.Findings, f)
	}
	return res
}

// absPath turns a position's file (relative to root, or absolute) into a path.
func absPath(root, file string) string {
	f := filepath.FromSlash(file)
	if filepath.IsAbs(f) {
		return f
	}
	return filepath.Join(root, f)
}

// analyzer scans one package.
type analyzer struct {
	c     *collector
	pkg   *packages.Package
	info  *types.Info
	funcs []funcSpan // top-level function declarations, sorted by position
}

type funcSpan struct {
	pos, end token.Pos
	name     string
	keyID    bool // sets an x509.Certificate SubjectKeyId or AuthorityKeyId
}

func newAnalyzer(c *collector, pkg *packages.Package) *analyzer {
	a := &analyzer{c: c, pkg: pkg, info: pkg.TypesInfo}
	for _, f := range pkg.Syntax {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				a.funcs = append(a.funcs, funcSpan{pos: fd.Pos(), end: fd.End(), name: funcName(fd)})
			}
		}
	}
	sort.Slice(a.funcs, func(i, j int) bool { return a.funcs[i].pos < a.funcs[j].pos })
	for id, obj := range a.info.Uses {
		if v, ok := obj.(*types.Var); ok && v.IsField() && v.Pkg() != nil && v.Pkg().Path() == "crypto/x509" &&
			(v.Name() == "SubjectKeyId" || v.Name() == "AuthorityKeyId") {
			if fs := a.span(id.Pos()); fs != nil {
				fs.keyID = true
			}
		}
	}
	return a
}

func funcName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	return "(" + types.ExprString(fd.Recv.List[0].Type) + ")." + fd.Name.Name
}

// span returns the top-level function declaration containing pos, or nil.
func (a *analyzer) span(pos token.Pos) *funcSpan {
	i := sort.Search(len(a.funcs), func(i int) bool { return a.funcs[i].end > pos })
	if i < len(a.funcs) && a.funcs[i].pos <= pos {
		return &a.funcs[i]
	}
	return nil
}

func (a *analyzer) enclosing(pos token.Pos) string {
	if fs := a.span(pos); fs != nil {
		return fs.name
	}
	return ""
}

func (a *analyzer) position(pos token.Pos) finding.Position {
	p := a.pkg.Fset.Position(pos)
	return finding.Position{File: a.c.rel(p.Filename), Line: p.Line, Column: p.Column}
}

// emit records a finding produced by rule r at pos.
func (a *analyzer) emit(r *rules.Rule, pos token.Pos, kind finding.Kind, symbol, message string) {
	f := fromRule(r, a.position(pos), kind, symbol)
	f.Package = a.pkg.PkgPath
	f.Func = a.enclosing(pos)
	if message != "" {
		f.Message = message
	}
	// SHA-1 over a public key is the RFC 5280 §4.2.1.2 key identifier method:
	// an identifier, not a security function. Keep it in the inventory.
	if r.ID == "PQ-WEAK-HASH" && strings.HasPrefix(symbol, "crypto/sha1.") && f.Severity > finding.Low {
		if fs := a.span(pos); fs != nil && fs.keyID {
			f.Severity = finding.Low
			f.Message += " Here it derives a certificate key identifier (RFC 5280 §4.2.1.2), not a security function."
		}
	}
	a.c.add(f)
}

// scanUses matches every resolved identifier against the rule table.
func (a *analyzer) scanUses() {
	for id, obj := range a.info.Uses {
		if obj == nil || obj.Pkg() == nil || obj.Pkg() == a.pkg.Types {
			continue
		}
		key, kind := symbolKey(obj)
		if key == "" {
			continue
		}
		if r := rules.Lookup(obj.Pkg().Path(), key); r != nil {
			a.emit(r, id.Pos(), kind, key, "")
		}
	}
}

// symbolKey returns the normalized rule key for obj and the kind of reference it is.
func symbolKey(obj types.Object) (string, finding.Kind) {
	key := rules.ObjectKey(obj)
	if key == "" {
		return "", ""
	}
	switch obj := obj.(type) {
	case *types.Func:
		return key, finding.Call
	case *types.TypeName:
		return key, finding.TypeRef
	case *types.Const:
		// A size constant such as curve25519.PointSize or mlkem.CiphertextSize768
		// sizes a buffer; it is inventory, like a type. Constants that select an
		// algorithm or setting (crypto.SHA1, tls.VersionTLS12) stay values.
		if b, ok := obj.Type().(*types.Basic); ok && b.Info()&types.IsInteger != 0 && strings.Contains(obj.Name(), "Size") {
			return key, finding.TypeRef
		}
	}
	return key, finding.Value
}

func fromRule(r *rules.Rule, pos finding.Position, kind finding.Kind, symbol string) finding.Finding {
	f := finding.Finding{
		RuleID:         r.ID,
		Algorithm:      r.Algorithm,
		Variant:        r.Variant,
		Primitive:      r.Primitive,
		Functions:      slices.Clone(r.Functions),
		Risk:           r.Risk,
		Severity:       r.Severity,
		Kind:           kind,
		QuantumLevel:   r.QuantumLevel(),
		Pos:            pos,
		Message:        r.Message,
		Recommendation: r.Fix,
		NIST:           r.NIST,
	}
	if symbol != "" {
		f.Symbols = []string{symbol}
	}
	// A type in a signature or struct field, or a size constant, is inventory,
	// not an operation.
	if kind == finding.TypeRef && f.Severity > finding.Low {
		f.Severity = finding.Low
		f.Message += " (type or size reference)"
	}
	return f
}

// tlsUsers are imports that put crypto/tls on the network path, so the module's
// TLS defaults matter.
var tlsUsers = map[string]bool{
	"crypto/tls":                         true,
	"net/http":                           true,
	"net/smtp":                           true,
	"golang.org/x/net/http2":             true,
	"google.golang.org/grpc/credentials": true,
	"github.com/quic-go/quic-go":         true,
}

func importsTLS(pkg *packages.Package) bool {
	for path := range pkg.Imports {
		if tlsUsers[path] {
			return true
		}
	}
	return false
}

// collector gathers raw findings and merges those on the same line.
type collector struct {
	root string
	raw  []finding.Finding
}

func (c *collector) add(f finding.Finding) { c.raw = append(c.raw, f) }

func (c *collector) rel(file string) string {
	if r, err := filepath.Rel(c.root, file); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(file)
}

// results merges findings that share file, line and algorithm (for example
// `ecdh.P256().GenerateKey(...)` matches two rules) and sorts them.
func (c *collector) results() []finding.Finding {
	raw := c.raw
	sort.SliceStable(raw, func(i, j int) bool {
		a, b := raw[i], raw[j]
		if a.Pos != b.Pos {
			return lessPos(a.Pos, b.Pos)
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return strings.Join(a.Symbols, ",") < strings.Join(b.Symbols, ",")
	})

	type key struct {
		file      string
		line      int
		algorithm string
	}
	index := map[key]int{}
	var out []finding.Finding
	for _, f := range raw {
		k := key{f.Pos.File, f.Pos.Line, f.Algorithm}
		if f.Kind == finding.Config { // each config check stays its own finding
			k.algorithm += "|" + f.RuleID
		}
		i, ok := index[k]
		if !ok {
			index[k] = len(out)
			out = append(out, f)
			continue
		}
		out[i] = merge(out[i], f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Pos != b.Pos {
			return lessPos(a.Pos, b.Pos)
		}
		return a.Algorithm < b.Algorithm
	})
	return out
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

var kindRank = map[finding.Kind]int{finding.TypeRef: 1, finding.Value: 2, finding.Call: 3, finding.Config: 4}

// better reports whether a should be the primary finding over b.
func better(a, b finding.Finding) bool {
	if a.Severity != b.Severity {
		return a.Severity > b.Severity
	}
	if kindRank[a.Kind] != kindRank[b.Kind] {
		return kindRank[a.Kind] > kindRank[b.Kind]
	}
	return len(a.Functions) > len(b.Functions)
}

func merge(dst, src finding.Finding) finding.Finding {
	primary, other := dst, src
	if better(src, dst) {
		primary, other = src, dst
	}
	out := primary
	if out.Variant == "" {
		out.Variant = other.Variant
	}
	if out.QuantumLevel == nil {
		out.QuantumLevel = other.QuantumLevel
	}
	if lessPos(other.Pos, out.Pos) {
		out.Pos = other.Pos
	}
	out.Functions = union(primary.Functions, other.Functions)
	out.Symbols = union(primary.Symbols, other.Symbols)
	return out
}

func union[T ~string](a, b []T) []T {
	out := slices.Clone(a)
	for _, v := range b {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}
