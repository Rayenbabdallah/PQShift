// Package fix applies automated rewrites for scan findings that have a
// mechanical fix. Every rewrite is driven by a finding, so fix, scan and plan
// agree on what is wrong.
//
// Rewrites have safety classes:
//
//   - safe: adds post-quantum protection without removing anything or needing
//     peers to change (hybrid TLS groups, TLS 1.3, Go's tlsmlkem setting).
//   - compat: removes legacy options; old peers that depend on them stop working
//     (static-RSA TLS cipher suites).
//   - protocol: type-compatible code changes whose output peers must
//     understand (HPKE DHKEM to a hybrid ML-KEM KEM).
//
// Only safe rewrites run by default. Code-level migrations (ECDH to ML-KEM,
// signatures to ML-DSA) change protocols and data formats, and are left to
// the plan.
package fix

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/load"
)

// Class is the safety class of a rewrite.
type Class string

const (
	Safe     Class = "safe"
	Compat   Class = "compat"
	Protocol Class = "protocol"
)

// ParseClasses parses a comma-separated list of extra classes ("compat,protocol").
func ParseClasses(s string) (map[Class]bool, error) {
	out := map[Class]bool{Safe: true}
	for _, c := range strings.Split(s, ",") {
		switch c = strings.TrimSpace(strings.ToLower(c)); c {
		case "":
		case "safe", "compat", "protocol":
			out[Class(c)] = true
		case "all":
			out[Compat], out[Protocol] = true, true
		default:
			return nil, fmt.Errorf("unknown fix class %q (want compat, protocol or all)", c)
		}
	}
	return out, nil
}

// Change is one applied rewrite.
type Change struct {
	RuleID string           `json:"ruleId"`
	Class  Class            `json:"class"`
	Pos    finding.Position `json:"position"`
	Title  string           `json:"title"`
	Note   string           `json:"note,omitempty"`
}

// Skip is a fixable finding that was not rewritten, and why.
type Skip struct {
	RuleID string           `json:"ruleId"`
	Pos    finding.Position `json:"position"`
	Reason string           `json:"reason"`
}

// File is a rewritten file.
type File struct {
	Path string // relative to the program root, slash-separated
	Abs  string
	Old  []byte
	New  []byte
}

// Result is the outcome of Run.
type Result struct {
	Changes []Change
	Skipped []Skip
	Files   []*File
	Manual  int // remaining findings that need code changes (see pqshift plan)
}

// Options configure Run.
type Options struct {
	Classes map[Class]bool // nil: safe only
}

// fixable maps rule IDs to their class. Findings of other rules are counted as manual.
var fixable = map[string]Class{
	"PQ-TLS-CURVES":     Safe,
	"PQ-TLS-MAXVERSION": Safe,
	"PQ-GO-TLSMLKEM":    Safe,
	"PQ-GO-GODEBUG":     Safe,
	"PQ-TLS-RSA-KEX":    Compat,
	"PQ-HPKE-DHKEM":     Protocol,
}

// edit replaces Old[start:end] with text.
type edit struct {
	start, end int
	text       string
}

type fileEdits struct {
	abs   string
	edits []edit
	gomod []byte // full replacement content for go.mod files
}

type fixer struct {
	p       *load.Program
	opts    Options
	res     *Result
	want    map[key][]*finding.Finding // fixable findings by file and line
	done    map[*finding.Finding]bool
	files   map[string]*fileEdits // by absolute path
	modules map[string]*modState  // by go.mod absolute path
	src     map[string][]byte
}

type key struct {
	file string
	line int
}

// Run computes rewrites for the findings of a scan of p. It does not write files.
func Run(p *load.Program, findings []finding.Finding, opts Options) (*Result, error) {
	if opts.Classes == nil {
		opts.Classes = map[Class]bool{Safe: true}
	}
	fx := &fixer{p: p, opts: opts, res: &Result{}, want: map[key][]*finding.Finding{},
		done: map[*finding.Finding]bool{}, files: map[string]*fileEdits{}, modules: map[string]*modState{},
		src: map[string][]byte{}}
	for i := range findings {
		f := &findings[i]
		if _, ok := fixable[f.RuleID]; !ok {
			if f.Risk == finding.QuantumVulnerable || f.Risk == finding.ClassicalWeak {
				if f.Kind != finding.TypeRef {
					fx.res.Manual++
				}
			}
			continue
		}
		if outside(f.Pos.File) {
			fx.skip(f, "the file is outside the directory being fixed; run fix in its own module")
			continue
		}
		k := key{f.Pos.File, f.Pos.Line}
		fx.want[k] = append(fx.want[k], f)
	}

	// Files of packages that do not type-check are not rewritten: the type
	// information a rewrite relies on may be wrong there.
	broken, brokenRel := map[string]bool{}, map[string]bool{}
	for _, pkg := range p.Packages {
		if len(pkg.Errors) > 0 || pkg.IllTyped || pkg.TypesInfo == nil {
			for _, name := range pkg.CompiledGoFiles {
				broken[name] = true
				brokenRel[p.Rel(name)] = true
			}
		}
	}
	seen := map[string]bool{}
	for _, pkg := range p.Packages {
		for i, file := range pkg.Syntax {
			name := pkg.CompiledGoFiles[i]
			if seen[name] || broken[name] {
				continue
			}
			seen[name] = true
			fx.visitFile(pkg, file, name)
		}
	}

	fx.finishModules()

	// Findings we could not locate or rewrite.
	for _, fs := range fx.want {
		for _, f := range fs {
			if !fx.done[f] {
				if brokenRel[f.Pos.File] {
					fx.skip(f, "the package does not type-check; fix its build errors first")
				} else {
					fx.skip(f, unlocated(f.RuleID))
				}
			}
		}
	}
	if err := fx.apply(); err != nil {
		return nil, err
	}
	sort.Slice(fx.res.Changes, func(i, j int) bool { return lessPos(fx.res.Changes[i].Pos, fx.res.Changes[j].Pos) })
	sort.Slice(fx.res.Skipped, func(i, j int) bool { return lessPos(fx.res.Skipped[i].Pos, fx.res.Skipped[j].Pos) })
	sort.Slice(fx.res.Files, func(i, j int) bool { return fx.res.Files[i].Path < fx.res.Files[j].Path })
	return fx.res, nil
}

// outside reports whether a position's file (relative to the program root, as
// load.Program.Rel gives it) lies outside the root.
func outside(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(filepath.FromSlash(rel))
}

// unlocated explains a finding fix found no rewritable expression for.
func unlocated(rule string) string {
	switch rule {
	case "PQ-TLS-RSA-KEX":
		return "the suite is not in a tls.Config CipherSuites list (a lookup table, or a list built elsewhere and copied in); remove it by hand if nothing should select it"
	case "PQ-TLS-CURVES", "PQ-TLS-MAXVERSION":
		return "the value is not set in a tls.Config literal or field assignment; change it where it is built"
	}
	return "no rewritable expression at this position"
}

// claim returns the unhandled finding of rule at pos, if any.
func (fx *fixer) claim(rule string, pos finding.Position) *finding.Finding {
	for _, f := range fx.want[key{pos.File, pos.Line}] {
		if f.RuleID == rule && !fx.done[f] {
			return f
		}
	}
	return nil
}

// allowed marks f handled and reports whether its class is enabled.
func (fx *fixer) allowed(f *finding.Finding) bool {
	c := fixable[f.RuleID]
	if !fx.opts.Classes[c] {
		fx.skip(f, fmt.Sprintf("%s rewrite; run with -include %s", c, c))
		return false
	}
	return true
}

func (fx *fixer) skip(f *finding.Finding, reason string) {
	fx.done[f] = true
	fx.res.Skipped = append(fx.res.Skipped, Skip{RuleID: f.RuleID, Pos: f.Pos, Reason: reason})
}

func (fx *fixer) change(f *finding.Finding, title, note string) {
	fx.done[f] = true
	fx.res.Changes = append(fx.res.Changes, Change{RuleID: f.RuleID, Class: fixable[f.RuleID], Pos: f.Pos, Title: title, Note: note})
}

func (fx *fixer) source(abs string) ([]byte, error) {
	if b, ok := fx.src[abs]; ok {
		return b, nil
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	fx.src[abs] = b
	return b, nil
}

func (fx *fixer) addEdit(abs string, e edit) {
	fe := fx.files[abs]
	if fe == nil {
		fe = &fileEdits{abs: abs}
		fx.files[abs] = fe
	}
	fe.edits = append(fe.edits, e)
}

// fileCtx is per-file state for the AST rewriters.
type fileCtx struct {
	fx   *fixer
	pkg  *packages.Package
	file *ast.File
	abs  string
	rel  string
	src  []byte
	info *types.Info
	fset *token.FileSet
}

func (c *fileCtx) off(p token.Pos) int { return c.fset.Position(p).Offset }

func (c *fileCtx) pos(p token.Pos) finding.Position {
	pp := c.fset.Position(p)
	return finding.Position{File: c.rel, Line: pp.Line, Column: pp.Column}
}

func (c *fileCtx) text(n ast.Node) string { return string(c.src[c.off(n.Pos()):c.off(n.End())]) }

// importName returns how the file refers to the package at path: its name,
// "" for a dot import, or ok=false if the file does not import it.
func (c *fileCtx) importName(path string) (string, bool) {
	for _, imp := range c.file.Imports {
		if strings.Trim(imp.Path.Value, `"`) != path {
			continue
		}
		if imp.Name == nil {
			return path[strings.LastIndex(path, "/")+1:], true
		}
		switch imp.Name.Name {
		case "_":
			return "", false
		case ".":
			return "", true
		}
		return imp.Name.Name, true
	}
	return "", false
}

func qualify(q, name string) string {
	if q == "" {
		return name
	}
	return q + "." + name
}

func (fx *fixer) visitFile(pkg *packages.Package, file *ast.File, abs string) {
	rel := fx.p.Rel(abs)
	relevant := false
	for k := range fx.want {
		if k.file == rel {
			relevant = true
			break
		}
	}
	if !relevant {
		return
	}
	src, err := fx.source(abs)
	if err != nil {
		return
	}
	c := &fileCtx{fx: fx, pkg: pkg, file: file, abs: abs, rel: rel, src: src, info: pkg.TypesInfo, fset: pkg.Fset}
	c.goDebug()
	c.tlsConfig()
	c.hpke()
}

// apply merges edits per file, checks the result and fills Result.Files.
func (fx *fixer) apply() error {
	paths := make([]string, 0, len(fx.files))
	for abs := range fx.files {
		paths = append(paths, abs)
	}
	sort.Strings(paths)
	for _, abs := range paths {
		if outside(fx.p.Rel(abs)) {
			return fmt.Errorf("refusing to rewrite %s: outside %s", abs, fx.p.Root)
		}
		fe := fx.files[abs]
		old, err := fx.source(abs)
		if err != nil {
			return err
		}
		var out []byte
		if fe.gomod != nil {
			out = fe.gomod
		} else {
			out, err = applyEdits(old, fe.edits)
			if err != nil {
				return fmt.Errorf("%s: %w", fx.p.Rel(abs), err)
			}
			if _, err := parser.ParseFile(token.NewFileSet(), abs, out, parser.ParseComments); err != nil {
				return fmt.Errorf("%s: rewrite produced invalid Go: %w", fx.p.Rel(abs), err)
			}
			// Keep gofmt-clean files gofmt-clean; leave others as they are.
			if f, err := format.Source(old); err == nil && bytes.Equal(f, old) {
				if f, err := format.Source(out); err == nil {
					out = f
				}
			}
		}
		if bytes.Equal(out, old) {
			continue
		}
		fx.res.Files = append(fx.res.Files, &File{Path: fx.p.Rel(abs), Abs: abs, Old: old, New: out})
	}
	return nil
}

func applyEdits(src []byte, edits []edit) ([]byte, error) {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	var b bytes.Buffer
	last := 0
	for _, e := range edits {
		if e.start < last {
			return nil, fmt.Errorf("overlapping rewrites at offset %d", e.start)
		}
		b.Write(src[last:e.start])
		b.WriteString(e.text)
		last = e.end
	}
	b.Write(src[last:])
	return b.Bytes(), nil
}

// Write writes the rewritten files to disk.
func (r *Result) Write() error {
	for _, f := range r.Files {
		info, err := os.Stat(f.Abs)
		if err != nil {
			return err
		}
		if err := os.WriteFile(f.Abs, f.New, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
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

// lineBounds returns the start of the line containing off and the offset just
// past its newline.
func lineBounds(src []byte, off int) (int, int) {
	start := bytes.LastIndexByte(src[:off], '\n') + 1
	end := bytes.IndexByte(src[off:], '\n')
	if end < 0 {
		return start, len(src)
	}
	return start, off + end + 1
}

// ownLine reports whether [start,end) is the only code on its lines (trailing
// comments and an optional comma allowed), returning the full-line range.
func ownLine(src []byte, start, end int) (int, int, bool) {
	ls, _ := lineBounds(src, start)
	if strings.TrimSpace(string(src[ls:start])) != "" {
		return 0, 0, false
	}
	_, le := lineBounds(src, end)
	rest := strings.TrimSpace(string(src[end:le]))
	rest = strings.TrimSpace(strings.TrimPrefix(rest, ","))
	if rest != "" && !strings.HasPrefix(rest, "//") {
		return 0, 0, false
	}
	return ls, le, true
}
