package fix

import (
	"fmt"

	"golang.org/x/mod/modfile"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
)

// modState collects what a module's go.mod needs.
type modState struct {
	gomod     string // absolute path
	goVersion string
	needOn    bool // a //go:debug tlsmlkem=0 was removed
}

func (fx *fixer) module(gomod, goVersion string) *modState {
	ms := fx.modules[gomod]
	if ms == nil {
		ms = &modState{gomod: gomod, goVersion: goVersion}
		fx.modules[gomod] = ms
	}
	return ms
}

const godebugNote = "This changes only the tlsmlkem default, unlike raising the go directive, which changes other GODEBUG defaults and language semantics too. Building needs a Go 1.24 or newer toolchain."

// finishModules rewrites go.mod files for PQ-GO-TLSMLKEM and PQ-GO-GODEBUG
// findings and for removed //go:debug tlsmlkem=0 directives.
func (fx *fixer) finishModules() {
	seen := map[string]bool{}
	for _, pkg := range fx.p.Packages {
		if m := pkg.Module; m != nil && m.GoMod != "" && !seen[m.GoMod] {
			seen[m.GoMod] = true
			v := m.GoVersion
			if v == "" {
				v = "1.16"
			}
			fx.module(m.GoMod, v)
		}
	}
	for gomod, ms := range fx.modules {
		rel := fx.p.Rel(gomod)
		var tooOld, explicitOff []*finding.Finding
		for k, fs := range fx.want {
			if k.file != rel {
				continue
			}
			for _, f := range fs {
				switch {
				case fx.done[f]:
				case f.RuleID == "PQ-GO-TLSMLKEM":
					tooOld = append(tooOld, f)
				case f.RuleID == "PQ-GO-GODEBUG":
					explicitOff = append(explicitOff, f)
				}
			}
		}
		var allowedOld, allowedOff []*finding.Finding
		for _, f := range tooOld {
			if fx.allowed(f) {
				allowedOld = append(allowedOld, f)
			}
		}
		for _, f := range explicitOff {
			if fx.allowed(f) {
				allowedOff = append(allowedOff, f)
			}
		}
		old := !atLeast(ms.goVersion, "1.24")
		if len(allowedOld) == 0 && len(allowedOff) == 0 && !(ms.needOn && old) {
			continue
		}

		src, err := fx.source(gomod)
		if err != nil {
			for _, f := range append(allowedOld, allowedOff...) {
				fx.skip(f, err.Error())
			}
			continue
		}
		mf, err := modfile.Parse(gomod, src, nil)
		if err != nil {
			for _, f := range append(allowedOld, allowedOff...) {
				fx.skip(f, err.Error())
			}
			continue
		}
		var title string
		switch {
		case old:
			err = mf.AddGodebug("tlsmlkem", "1")
			title = "Set godebug tlsmlkem=1 in go.mod"
		default: // go >= 1.24: the default is already on; drop the override
			err = mf.DropGodebug("tlsmlkem")
			title = "Remove godebug tlsmlkem=0 from go.mod"
		}
		if err != nil {
			for _, f := range append(allowedOld, allowedOff...) {
				fx.skip(f, err.Error())
			}
			continue
		}
		mf.Cleanup()
		out := modfile.Format(mf.Syntax)
		fe := fx.files[gomod]
		if fe == nil {
			fe = &fileEdits{abs: gomod}
			fx.files[gomod] = fe
		}
		fe.gomod = out
		for _, f := range allowedOld {
			fx.change(f, title, fmt.Sprintf("The go directive is %s. %s", ms.goVersion, godebugNote))
		}
		for _, f := range allowedOff {
			note := ""
			if old {
				note = godebugNote
			}
			fx.change(f, title, note)
		}
	}
}
