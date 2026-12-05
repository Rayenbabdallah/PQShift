// Package load type-checks the Go packages pqshift analyzes. Loading is shared so
// one load serves several analyses (scan, impact).
package load

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Options configures package loading.
type Options struct {
	Dir      string   // directory to load packages from (module root or below); default "."
	Patterns []string // package patterns; default "./..."
	Tests    bool     // include _test.go files
}

// Program is a set of loaded, type-checked packages.
type Program struct {
	Root     string // absolute directory the load ran in
	Module   string // main module path, if any
	Packages []*packages.Package
	Errors   []string // load and type-check problems; analyses continue past them
}

// Mode is what pqshift needs: syntax and types for the matched packages (SSA
// construction requires LoadSyntax), plus module information.
const Mode = packages.LoadSyntax | packages.NeedModule

// Load loads the packages described by opts.
func Load(ctx context.Context, opts Options) (*Program, error) {
	dir := opts.Dir
	if dir == "" {
		dir = "."
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	patterns := opts.Patterns
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	cfg := &packages.Config{Context: ctx, Dir: root, Tests: opts.Tests, Mode: Mode}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		return nil, fmt.Errorf("loading packages: %w", err)
	}

	p := &Program{Root: root, Packages: pkgs}
	seen := map[string]bool{}
	for _, pkg := range pkgs {
		for _, e := range pkg.Errors {
			if msg := e.Error(); !seen[msg] {
				seen[msg] = true
				p.Errors = append(p.Errors, msg)
			}
		}
		if m := pkg.Module; m != nil && m.Main && p.Module == "" {
			p.Module = m.Path
		}
	}
	return p, nil
}

// Rel returns file relative to the program root, with forward slashes, or the
// file itself if it lies outside the root.
func (p *Program) Rel(file string) string {
	if r, err := filepath.Rel(p.Root, file); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(file)
}
