package fix

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"go/version"
	"strings"
	"unicode"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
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

func (c *fileCtx) constUint(e ast.Expr) (uint64, bool) {
	tv, ok := c.info.Types[e]
	if !ok || tv.Value == nil {
		return 0, false
	}
	return constant.Uint64Val(constant.ToInt(tv.Value))
}

// pkgQualifier returns the qualifier e uses for package path (as in tls.X), if
// e is a reference into that package.
func (c *fileCtx) pkgQualifier(e ast.Expr, path string) (string, bool) {
	switch e := ast.Unparen(e).(type) {
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok {
			if pn, ok := c.info.Uses[id].(*types.PkgName); ok && pn.Imported().Path() == path {
				return id.Name, true
			}
		}
	case *ast.Ident:
		if obj := c.info.Uses[e]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == path {
			return "", true // dot import
		}
	case *ast.ArrayType:
		return c.pkgQualifier(e.Elt, path)
	}
	return c.importName(path)
}

// goVersion is the module's go directive ("1.22"), or "" if unknown.
func (c *fileCtx) goVersion() string {
	if c.pkg.Module == nil {
		return ""
	}
	if c.pkg.Module.GoVersion == "" {
		return "1.16"
	}
	return c.pkg.Module.GoVersion
}

func atLeast(v, min string) bool { return v != "" && version.Compare("go"+v, "go"+min) >= 0 }

// tlsConfig rewrites tls.Config literals and field assignments.
func (c *fileCtx) tlsConfig() {
	ast.Inspect(c.file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			if !isTLSConfig(c.info.TypeOf(n)) {
				return true
			}
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if key, ok := kv.Key.(*ast.Ident); ok {
						c.tlsField(key.Name, key, kv.Value, kv)
					}
				}
			}
		case *ast.AssignStmt:
			if len(n.Lhs) != len(n.Rhs) || n.Tok.String() != "=" {
				return true
			}
			for i, lhs := range n.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && isTLSConfig(c.info.TypeOf(sel.X)) {
					var whole ast.Node
					if len(n.Lhs) == 1 {
						whole = n
					}
					c.tlsField(sel.Sel.Name, sel.Sel, n.Rhs[i], whole)
				}
			}
		}
		return true
	})
}

// tlsField handles one field; whole is the key-value pair or the assignment
// statement that sets it (nil if it cannot be removed on its own).
func (c *fileCtx) tlsField(field string, key *ast.Ident, val ast.Expr, whole ast.Node) {
	switch field {
	case "CurvePreferences":
		if f := c.fx.claim("PQ-TLS-CURVES", c.pos(key.Pos())); f != nil && c.fx.allowed(f) {
			c.fixCurves(f, val)
		}
	case "MaxVersion":
		if f := c.fx.claim("PQ-TLS-MAXVERSION", c.pos(key.Pos())); f != nil && c.fx.allowed(f) {
			c.fixMaxVersion(f, val)
		}
	case "CipherSuites":
		c.fixCipherSuites(val, whole)
	}
}

// hybridFor pairs classical groups with the hybrid that contains them, and the
// Go version that added the hybrid.
var hybridFor = []struct {
	classical uint64
	hybrid    string
	since     string
}{
	{29, "X25519MLKEM768", "1.24"},
	{23, "SecP256r1MLKEM768", "1.26"},
	{24, "SecP384r1MLKEM1024", "1.26"},
}

func (c *fileCtx) fixCurves(f *finding.Finding, val ast.Expr) {
	lit, ok := ast.Unparen(val).(*ast.CompositeLit)
	if !ok || len(lit.Elts) == 0 {
		c.fx.skip(f, "CurvePreferences is not a literal list")
		return
	}
	gov := c.goVersion()
	if !atLeast(gov, "1.24") {
		c.fx.skip(f, fmt.Sprintf("the go directive is %s; tls.X25519MLKEM768 needs go 1.24 (fix PQ-GO-TLSMLKEM first)", orUnknown(gov)))
		return
	}
	present := map[uint64]bool{}
	for _, e := range lit.Elts {
		if v, ok := c.constUint(e); ok {
			present[v] = true
		}
	}
	var add []string
	for _, h := range hybridFor {
		if present[h.classical] && atLeast(gov, h.since) {
			add = append(add, h.hybrid)
		}
	}
	if len(add) == 0 {
		add = []string{"X25519MLKEM768"}
	}
	q, ok := c.pkgQualifier(lit.Type, "crypto/tls")
	if !ok {
		c.fx.skip(f, "crypto/tls is not imported by name in this file")
		return
	}
	names := make([]string, len(add))
	for i, a := range add {
		names[i] = qualify(q, a)
	}
	first := lit.Elts[0]
	if c.fset.Position(first.Pos()).Line == c.fset.Position(lit.Lbrace).Line {
		c.fx.addEdit(c.abs, edit{c.off(first.Pos()), c.off(first.Pos()), strings.Join(names, ", ") + ", "})
	} else {
		ls, _ := lineBounds(c.src, c.off(first.Pos()))
		indent := string(c.src[ls:c.off(first.Pos())])
		c.fx.addEdit(c.abs, edit{c.off(first.Pos()), c.off(first.Pos()), strings.Join(names, ",\n"+indent) + ",\n" + indent})
	}
	c.fx.change(f, "Add "+strings.Join(names, ", ")+" to CurvePreferences",
		"crypto/tls ignores the order of this list; hybrid groups are negotiated in TLS 1.3 with peers that support them, and the classical groups stay available for the rest.")
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func (c *fileCtx) fixMaxVersion(f *finding.Finding, val ast.Expr) {
	text := "0x0304"
	if q, ok := c.pkgQualifier(val, "crypto/tls"); ok {
		text = qualify(q, "VersionTLS13")
	}
	c.fx.addEdit(c.abs, edit{c.off(val.Pos()), c.off(val.End()), text})
	c.fx.change(f, "Raise MaxVersion to TLS 1.3",
		"Peers that only support TLS 1.2 still connect with TLS 1.2; the others get TLS 1.3 and hybrid key exchange.")
}

// Static-RSA (key transport) cipher suites.
var rsaKexSuites = map[uint64]string{
	0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
}

func (c *fileCtx) fixCipherSuites(val ast.Expr, whole ast.Node) {
	lit, ok := ast.Unparen(val).(*ast.CompositeLit)
	if !ok {
		return
	}
	var drop, keep []ast.Expr
	var claimed []*finding.Finding
	for _, e := range lit.Elts {
		v, ok := c.constUint(e)
		if !ok || rsaKexSuites[v] == "" {
			keep = append(keep, e)
			continue
		}
		f := c.fx.claim("PQ-TLS-RSA-KEX", c.pos(e.Pos()))
		if f == nil {
			keep = append(keep, e)
			continue
		}
		if !c.fx.allowed(f) {
			return // nothing in this list is rewritten
		}
		drop = append(drop, e)
		claimed = append(claimed, f)
	}
	if len(drop) == 0 {
		return
	}

	switch {
	case len(keep) == 0 && whole != nil:
		// Every suite goes: drop the field, so Go's defaults apply.
		if ls, le, ok := ownLine(c.src, c.off(whole.Pos()), c.off(whole.End())); ok {
			c.fx.addEdit(c.abs, edit{ls, le, ""})
		} else {
			c.fx.addEdit(c.abs, edit{c.off(val.Pos()), c.off(val.End()), "nil"})
		}
	case len(keep) == 0:
		c.fx.addEdit(c.abs, edit{c.off(val.Pos()), c.off(val.End()), "nil"})
	default:
		// Rewrite the element list: one line, or line by line when each
		// element is on its own line.
		perLine := true
		for _, e := range drop {
			if _, _, ok := ownLine(c.src, c.off(e.Pos()), c.off(e.End())); !ok {
				perLine = false
			}
		}
		if perLine {
			for _, e := range drop {
				ls, le, _ := ownLine(c.src, c.off(e.Pos()), c.off(e.End()))
				c.fx.addEdit(c.abs, edit{ls, le, ""})
			}
		} else {
			parts := make([]string, len(keep))
			for i, e := range keep {
				parts[i] = c.text(e)
			}
			c.fx.addEdit(c.abs, edit{c.off(lit.Lbrace) + 1, c.off(lit.Rbrace), strings.Join(parts, ", ")})
		}
	}
	for i, f := range claimed {
		v, _ := c.constUint(drop[i])
		c.fx.change(f, "Remove static-RSA cipher suite "+rsaKexSuites[v],
			"Clients that support only static-RSA key exchange can no longer connect. Go has left these suites out of its defaults since Go 1.22.")
	}
}

// hybridKEM maps the curve passed to hpke.DHKEM to the hybrid KEM that contains it.
var hybridKEM = map[string]struct {
	kem      string
	enc, pub string // encapsulated key and public key sizes, classical -> hybrid
}{
	"X25519": {"MLKEM768X25519", "32 -> 1120", "32 -> 1216"},
	"P256":   {"MLKEM768P256", "65 -> 1153", "65 -> 1249"},
	"P384":   {"MLKEM1024P384", "97 -> 1665", "97 -> 1665"},
}

// hpke rewrites hpke.DHKEM(ecdh.Curve()) to the matching hybrid KEM.
func (c *fileCtx) hpke() {
	ast.Inspect(c.file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || !c.isFunc(call.Fun, "crypto/hpke", "DHKEM") {
			return true
		}
		f := c.fx.claim("PQ-HPKE-DHKEM", c.pos(call.Pos()))
		if f == nil || !c.fx.allowed(f) {
			return true
		}
		arg, ok := ast.Unparen(call.Args[0]).(*ast.CallExpr)
		curve := ""
		if ok && len(arg.Args) == 0 {
			for name := range hybridKEM {
				if c.isFunc(arg.Fun, "crypto/ecdh", name) {
					curve = name
				}
			}
			if c.isFunc(arg.Fun, "crypto/ecdh", "P521") {
				c.fx.skip(f, "no hybrid KEM pairs ML-KEM with P-521; choose hpke.MLKEM1024P384 or hpke.MLKEM1024 by hand")
				return true
			}
		}
		if curve == "" {
			c.fx.skip(f, "the curve is not a direct ecdh.X25519(), ecdh.P256() or ecdh.P384() call")
			return true
		}
		if name := c.usesDHKEMKeys(); name != "" {
			c.fx.skip(f, "the package builds DHKEM keys from ecdh keys (hpke."+name+"), which the hybrid KEM does not accept")
			return true
		}
		q, _ := c.pkgQualifier(call.Fun, "crypto/hpke")
		h := hybridKEM[curve]
		repl := qualify(q, h.kem) + "()"
		c.fx.addEdit(c.abs, edit{c.off(call.Pos()), c.off(call.End()), repl})
		c.dropImportIfUnused("crypto/ecdh", arg)
		c.fx.change(f, "Replace hpke.DHKEM(ecdh."+curve+"()) with hpke."+h.kem+"()",
			fmt.Sprintf("Senders and recipients must switch together, and stored keys must be regenerated: encapsulated keys grow %s bytes, public keys %s bytes.", h.enc, h.pub))
		return true
	})
}

func (c *fileCtx) isFunc(e ast.Expr, path, name string) bool {
	var id *ast.Ident
	switch e := ast.Unparen(e).(type) {
	case *ast.SelectorExpr:
		id = e.Sel
	case *ast.Ident:
		id = e
	default:
		return false
	}
	fn, ok := c.info.Uses[id].(*types.Func)
	return ok && fn.Pkg() != nil && fn.Pkg().Path() == path && fn.Name() == name
}

// usesDHKEMKeys reports a crypto/hpke DHKEM key constructor used in the package.
func (c *fileCtx) usesDHKEMKeys() string {
	for _, obj := range c.info.Uses {
		if fn, ok := obj.(*types.Func); ok && fn.Pkg() != nil && fn.Pkg().Path() == "crypto/hpke" &&
			(fn.Name() == "NewDHKEMPrivateKey" || fn.Name() == "NewDHKEMPublicKey") {
			return fn.Name()
		}
	}
	return ""
}

// dropImportIfUnused removes the import of path when its only uses in the file
// are inside removed.
func (c *fileCtx) dropImportIfUnused(path string, removed ast.Node) {
	uses := 0
	ast.Inspect(c.file, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if pn, ok := c.info.Uses[id].(*types.PkgName); ok && pn.Imported().Path() == path {
			if id.Pos() < removed.Pos() || id.Pos() >= removed.End() {
				uses++
			}
		}
		return true
	})
	if uses > 0 {
		return
	}
	for _, d := range c.file.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok.String() != "import" {
			continue
		}
		for _, s := range gd.Specs {
			spec := s.(*ast.ImportSpec)
			if strings.Trim(spec.Path.Value, `"`) != path || (spec.Name != nil && spec.Name.Name == "_") {
				continue
			}
			var n ast.Node = spec
			if !gd.Lparen.IsValid() || len(gd.Specs) == 1 {
				n = gd
			}
			if ls, le, ok := ownLine(c.src, c.off(n.Pos()), c.off(n.End())); ok {
				c.fx.addEdit(c.abs, edit{ls, le, ""})
			}
			return
		}
	}
}

// goDebug removes tlsmlkem=0 from //go:debug directives.
func (c *fileCtx) goDebug() {
	for _, cg := range c.file.Comments {
		for _, cm := range cg.List {
			text, ok := strings.CutPrefix(cm.Text, "//go:debug")
			if !ok {
				continue
			}
			f := c.fx.claim("PQ-GO-GODEBUG", c.pos(cm.Pos()))
			if f == nil || !c.fx.allowed(f) {
				continue
			}
			if c.pkg.Module == nil {
				c.fx.skip(f, "the package is not in a module")
				continue
			}
			sep := " "
			if strings.Contains(text, ",") {
				sep = ","
			}
			var keep []string
			for _, kv := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
				if kv != "tlsmlkem=0" {
					keep = append(keep, kv)
				}
			}
			start, end := c.off(cm.Pos()), c.off(cm.End())
			if len(keep) == 0 {
				ls, le := lineBounds(c.src, start)
				c.fx.addEdit(c.abs, edit{ls, le, ""})
			} else {
				c.fx.addEdit(c.abs, edit{start, end, "//go:debug " + strings.Join(keep, sep)})
			}
			ms := c.fx.module(c.pkg.Module.GoMod, c.goVersion())
			ms.needOn = true
			note := ""
			if !atLeast(c.goVersion(), "1.24") {
				note = "The go directive is below 1.24, so go.mod also gets godebug tlsmlkem=1."
			}
			c.fx.change(f, "Remove tlsmlkem=0 from //go:debug", note)
		}
	}
}
