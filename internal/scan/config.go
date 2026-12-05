package scan

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"go/version"
	"os"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/mod/modfile"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/rules"
)

// TLS named groups (tls.CurveID values) and protocol versions.
var (
	tlsGroups = map[uint64]string{
		23: "CurveP256", 24: "CurveP384", 25: "CurveP521", 29: "X25519",
		4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024", 514: "MLKEM1024",
	}
	pqGroups    = map[uint64]bool{4587: true, 4588: true, 4589: true, 514: true}
	tlsVersions = map[uint64]string{0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
)

func isTLSConfig(t types.Type) bool {
	if t == nil {
		return false
	}
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "crypto/tls" && n.Obj().Name() == "Config"
}

// scanTLSConfig inspects tls.Config literals and field assignments.
func (a *analyzer) scanTLSConfig(file *ast.File) {
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			if !isTLSConfig(a.info.TypeOf(n)) {
				return true
			}
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if key, ok := kv.Key.(*ast.Ident); ok {
						a.checkTLSField(key.Name, kv.Value, key.Pos())
					}
				}
			}
		case *ast.AssignStmt:
			if len(n.Lhs) != len(n.Rhs) {
				return true
			}
			for i, lhs := range n.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && isTLSConfig(a.info.TypeOf(sel.X)) {
					a.checkTLSField(sel.Sel.Name, n.Rhs[i], sel.Sel.Pos())
				}
			}
		}
		return true
	})
}

func (a *analyzer) checkTLSField(field string, val ast.Expr, pos token.Pos) {
	switch field {
	case "CurvePreferences":
		a.checkCurves(ast.Unparen(val), pos)
	case "MaxVersion":
		a.checkMaxVersion(val, pos)
	}
}

func (a *analyzer) checkCurves(val ast.Expr, pos token.Pos) {
	const sym = "crypto/tls.Config.CurvePreferences"
	if tv, ok := a.info.Types[val]; ok && tv.IsNil() {
		return // nil means Go's defaults, which include X25519MLKEM768
	}
	lit, ok := val.(*ast.CompositeLit)
	if !ok {
		a.emit(rules.ByID("PQ-TLS-CURVES-DYNAMIC"), pos, finding.Config, sym, "")
		return
	}
	if len(lit.Elts) == 0 {
		return // empty also means defaults
	}
	var names []string
	hasPQ, unknown := false, false
	for _, e := range lit.Elts {
		id, ok := a.constUint(e)
		if !ok {
			unknown = true
			names = append(names, types.ExprString(e))
			continue
		}
		name := tlsGroups[id]
		if name == "" {
			name = fmt.Sprintf("CurveID(%d)", id)
		}
		names = append(names, name)
		hasPQ = hasPQ || pqGroups[id]
	}
	list := strings.Join(names, ", ")
	switch {
	case hasPQ:
		a.emit(rules.ByID("PQ-TLS-HYBRID"), pos, finding.Config, sym,
			"tls.Config enables post-quantum key exchange: "+list+".")
	case unknown:
		a.emit(rules.ByID("PQ-TLS-CURVES-DYNAMIC"), pos, finding.Config, sym,
			"tls.Config.CurvePreferences has non-constant entries ("+list+"); cannot verify a hybrid group is included.")
	default:
		a.emit(rules.ByID("PQ-TLS-CURVES"), pos, finding.Config, sym,
			"tls.Config.CurvePreferences allows only quantum-vulnerable groups: "+list+".")
	}
}

func (a *analyzer) checkMaxVersion(val ast.Expr, pos token.Pos) {
	v, ok := a.constUint(val)
	if !ok || v == 0 || v >= 0x0304 { // 0 means the default maximum, TLS 1.3
		return
	}
	name := tlsVersions[v]
	if name == "" {
		name = fmt.Sprintf("0x%04x", v)
	}
	a.emit(rules.ByID("PQ-TLS-MAXVERSION"), pos, finding.Config, "crypto/tls.Config.MaxVersion",
		fmt.Sprintf("tls.Config.MaxVersion is %s: post-quantum key exchange needs TLS 1.3, "+
			"and OMB M-26-15 requires TLS 1.3 support by 2030-01-02.", name))
}

func (a *analyzer) constUint(e ast.Expr) (uint64, bool) {
	tv, ok := a.info.Types[e]
	if !ok || tv.Value == nil {
		return 0, false
	}
	return constant.Uint64Val(constant.ToInt(tv.Value))
}

// scanGoDebug finds //go:debug directives that switch off post-quantum TLS.
func (a *analyzer) scanGoDebug(file *ast.File) {
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			text, ok := strings.CutPrefix(c.Text, "//go:debug")
			if !ok {
				continue
			}
			for _, kv := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
				if k, v, _ := strings.Cut(kv, "="); k == "tlsmlkem" && v == "0" {
					a.emit(rules.ByID("PQ-GO-GODEBUG"), c.Pos(), finding.Config, "//go:debug tlsmlkem=0", "")
				}
			}
		}
	}
}

// moduleInfo summarizes one module seen during the scan.
type moduleInfo struct {
	path, gomod      string
	hasMain, usesTLS bool
	mains            []string // main packages in the module
}

func sortedModules(m map[string]*moduleInfo) []*moduleInfo {
	out := make([]*moduleInfo, 0, len(m))
	for _, mi := range m {
		out = append(out, mi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].gomod < out[j].gomod })
	return out
}

// checkModule inspects go.mod. Go ties GODEBUG defaults to the main module's go
// directive: tlsmlkem (X25519MLKEM768 by default) changed in Go 1.24, so a module
// declaring an older version gets no post-quantum TLS even on a new toolchain.
// checkModule checks a module's go directive and godebug settings. mainTLS
// reports whether one of the module's main packages depends on crypto/tls; it
// is called only when the answer changes the finding.
func checkModule(c *collector, mi *moduleInfo, mainTLS func() bool) error {
	data, err := os.ReadFile(mi.gomod)
	if err != nil {
		return err
	}
	f, err := modfile.Parse(mi.gomod, data, nil)
	if err != nil {
		return fmt.Errorf("parsing %s: %w", mi.gomod, err)
	}
	file := c.rel(mi.gomod)
	at := func(line, col int) finding.Position { return finding.Position{File: file, Line: line, Column: col} }

	explicitlyOn := false
	for _, g := range f.Godebug {
		if g.Key != "tlsmlkem" {
			continue
		}
		if g.Value == "0" {
			fd := fromRule(rules.ByID("PQ-GO-GODEBUG"), at(g.Syntax.Start.Line, g.Syntax.Start.LineRune),
				finding.Config, "godebug tlsmlkem=0")
			fd.Package = mi.path
			c.add(fd)
			return nil
		}
		explicitlyOn = true
	}
	if !mi.usesTLS || explicitlyOn {
		return nil
	}

	ver, line, col := "1.16", 1, 1 // a go.mod without a go line is treated as go 1.16
	if f.Go != nil {
		ver, line, col = f.Go.Version, f.Go.Syntax.Start.Line, f.Go.Syntax.Start.LineRune
	}
	if version.Compare("go"+ver, "go1.24") >= 0 {
		return nil
	}
	fd := fromRule(rules.ByID("PQ-GO-TLSMLKEM"), at(line, col), finding.Config, "go "+ver)
	fd.Package = mi.path
	fd.Message = fmt.Sprintf("go directive is %s (before 1.24), so GODEBUG tlsmlkem defaults to 0: "+
		"crypto/tls will not offer X25519MLKEM768 when CurvePreferences is nil.", ver)
	switch {
	case !mi.hasMain:
		fd.Severity = finding.Medium
		fd.Message += " This applies when the module builds a binary."
	case !mainTLS():
		fd.Severity = finding.Medium
		fd.Message += " No main package in this module uses crypto/tls, so this applies to its tests and to binaries added later."
	}
	c.add(fd)
	return nil
}
