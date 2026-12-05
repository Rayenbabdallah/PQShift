// Package verify checks a module after migration work: that it still builds,
// vets and passes its tests, that post-quantum TLS is actually on in its
// binaries, that 'pqshift fix' has nothing left to do, that no new
// quantum-vulnerable crypto appeared since a baseline, and, optionally, that
// live TLS endpoints negotiate a hybrid post-quantum key exchange.
package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/fix"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
	"github.com/Rayenbabdallah/PQShift/internal/load"
	"github.com/Rayenbabdallah/PQShift/internal/scan"
)

// Status is the outcome of a check.
type Status string

const (
	Pass Status = "pass"
	Fail Status = "fail"
	Warn Status = "warn" // worth attention, does not fail verification
	Skip Status = "skip"
	Info Status = "info"
)

// Check is one verification step.
type Check struct {
	Name    string   `json:"name"`
	Status  Status   `json:"status"`
	Summary string   `json:"summary"`
	Details []string `json:"details,omitempty"`
}

// Report is the outcome of Run.
type Report struct {
	Root   string  `json:"root"`
	Module string  `json:"module,omitempty"`
	Checks []Check `json:"checks"`
}

// Failed reports whether any check failed.
func (r *Report) Failed() bool {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return true
		}
	}
	return false
}

// Options configure Run.
type Options struct {
	Dir          string
	Patterns     []string
	Tests        bool     // include _test.go files in the analyses
	GoTest       bool     // run go test
	Baseline     string   // path to a 'pqshift scan -format json' file from before the change
	Probes       []string // host:port TLS endpoints to probe
	Targets      impact.Targets
	Timeout      time.Duration // for each go command
	ProbeTimeout time.Duration
	GoCmd        string // default "go"
}

// maxDetails caps the lines of command output kept in a check.
const maxDetails = 20

// Run runs every check and returns the report. It returns an error only when
// the packages cannot be loaded at all.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.GoCmd == "" {
		opts.GoCmd = "go"
	}
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Minute
	}
	patterns := opts.Patterns
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	prog, err := load.Load(ctx, load.Options{Dir: opts.Dir, Patterns: patterns, Tests: opts.Tests})
	if err != nil {
		return nil, err
	}
	r := &Report{Root: prog.Root, Module: prog.Module}
	add := func(c Check) { r.Checks = append(r.Checks, c) }

	add(typecheck(prog))
	typed := len(prog.Errors) == 0
	gocmd := func(name string, args ...string) Check {
		return runGo(ctx, opts, prog.Root, name, append(args, patterns...)...)
	}
	add(gocmd("build", "build"))
	add(gocmd("vet", "vet"))
	if opts.GoTest {
		add(gocmd("test", "test"))
	} else {
		add(Check{Name: "test", Status: Skip, Summary: "go test not run (-test=false)"})
	}
	add(godebug(ctx, opts, prog.Root, patterns))

	if !typed {
		for _, n := range []string{"fix", "baseline", "impact"} {
			add(Check{Name: n, Status: Skip, Summary: "skipped: the packages do not type-check"})
		}
	} else {
		findings := scan.Analyze(prog).Findings
		add(fixClean(prog, findings))
		add(baseline(opts.Baseline, findings))
		add(impacts(prog, opts.Targets))
	}
	for _, p := range opts.Probes {
		add(Probe(ctx, p, opts.ProbeTimeout))
	}
	return r, nil
}

func typecheck(p *load.Program) Check {
	if len(p.Errors) == 0 {
		return Check{Name: "typecheck", Status: Pass, Summary: fmt.Sprintf("%d package%s type-check%s", len(p.Packages), plural(len(p.Packages)), map[bool]string{true: "s"}[len(p.Packages) == 1])}
	}
	return Check{Name: "typecheck", Status: Fail,
		Summary: fmt.Sprintf("%d type-check error%s", len(p.Errors), plural(len(p.Errors))), Details: limit(p.Errors)}
}

func runGo(ctx context.Context, opts Options, dir, name string, args ...string) Check {
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, opts.GoCmd, args...)
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	line := "go " + strings.Join(args, " ")
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return Check{Name: name, Status: Fail, Summary: fmt.Sprintf("%s timed out after %s", line, opts.Timeout)}
	}
	if err != nil {
		return Check{Name: name, Status: Fail, Summary: line + " failed", Details: limit(lines(out.String()))}
	}
	return Check{Name: name, Status: Pass, Summary: line}
}

// godebug checks the effective GODEBUG defaults of main packages that use
// crypto/tls: tlsmlkem=0 turns off X25519MLKEM768 whatever the code says.
func godebug(ctx context.Context, opts Options, dir string, patterns []string) Check {
	const name = "godebug"
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	format := `{{if eq .Name "main"}}{{.ImportPath}}|{{.DefaultGODEBUG}}|{{range .Deps}}{{if eq . "crypto/tls"}}tls{{end}}{{end}}{{"\n"}}{{end}}`
	cmd := exec.CommandContext(ctx, opts.GoCmd, append([]string{"list", "-f", format}, patterns...)...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return Check{Name: name, Status: Fail, Summary: "go list failed", Details: limit(lines(stderr.String()))}
	}
	var off, secpOff, ok []string
	for _, l := range lines(string(out)) {
		parts := strings.Split(l, "|")
		if len(parts) != 3 || parts[2] != "tls" {
			continue
		}
		settings := map[string]string{}
		for _, kv := range strings.Split(parts[1], ",") {
			if k, v, found := strings.Cut(kv, "="); found {
				settings[k] = v
			}
		}
		switch {
		case settings["tlsmlkem"] == "0":
			off = append(off, parts[0])
		default:
			ok = append(ok, parts[0])
			if settings["tlssecpmlkem"] == "0" {
				secpOff = append(secpOff, parts[0])
			}
		}
	}
	switch {
	case len(off) > 0:
		return Check{Name: name, Status: Fail,
			Summary: fmt.Sprintf("%s to tlsmlkem=0: no post-quantum TLS unless CurvePreferences lists a hybrid", mainPkgs(len(off), "defaults", "default")),
			Details: limit(off)}
	case len(ok) == 0:
		return Check{Name: name, Status: Skip, Summary: "no main packages use crypto/tls"}
	case len(secpOff) > 0:
		return Check{Name: name, Status: Pass,
			Summary: fmt.Sprintf("%s crypto/tls with X25519MLKEM768 on; SecP256r1MLKEM768 and SecP384r1MLKEM1024 are off by default below go 1.26 (tlssecpmlkem=0)", mainPkgs(len(ok), "uses", "use")),
			Details: limit(secpOff)}
	}
	return Check{Name: name, Status: Pass,
		Summary: fmt.Sprintf("%s crypto/tls with hybrid post-quantum key exchange on by default", mainPkgs(len(ok), "uses", "use")),
		Details: []string{"A GODEBUG environment variable at run time can still override these defaults."}}
}

// fixClean checks that 'pqshift fix' would change nothing: the safe rewrites
// are all applied, and fix is idempotent on this code.
func fixClean(p *load.Program, findings []finding.Finding) Check {
	const name = "fix"
	res, err := fix.Run(p, findings, fix.Options{})
	if err != nil {
		return Check{Name: name, Status: Fail, Summary: err.Error()}
	}
	if len(res.Changes) == 0 {
		return Check{Name: name, Status: Pass, Summary: "nothing left for 'pqshift fix' to rewrite"}
	}
	var d []string
	for _, c := range res.Changes {
		d = append(d, fmt.Sprintf("%s  %s", c.Pos, c.Title))
	}
	return Check{Name: name, Status: Fail,
		Summary: fmt.Sprintf("%d safe rewrite%s not applied; run 'pqshift fix -w'", len(res.Changes), plural(len(res.Changes))),
		Details: limit(d)}
}

// findingKey identifies a finding across edits that shift line numbers.
type findingKey struct {
	rule, file, fn, alg string
}

func keyOf(f finding.Finding) findingKey {
	return findingKey{f.RuleID, f.Pos.File, f.Func, f.Algorithm}
}

func bad(f finding.Finding) bool {
	return f.Risk == finding.QuantumVulnerable || f.Risk == finding.ClassicalWeak || f.Risk == finding.Unknown
}

// baseline compares findings with a scan saved before the change. New
// quantum-vulnerable, weak or undecided findings fail; post-quantum ones are progress.
func baseline(path string, now []finding.Finding) Check {
	const name = "baseline"
	if path == "" {
		n := 0
		for _, f := range now {
			if bad(f) && f.Kind != finding.TypeRef {
				n++
			}
		}
		return Check{Name: name, Status: Skip,
			Summary: fmt.Sprintf("no -baseline given; %d quantum-vulnerable or weak crypto sites now", n)}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Check{Name: name, Status: Fail, Summary: err.Error()}
	}
	var doc struct {
		Findings []finding.Finding `json:"findings"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Check{Name: name, Status: Fail, Summary: fmt.Sprintf("%s is not a 'pqshift scan -format json' file: %v", path, err)}
	}
	before, after := map[findingKey]int{}, map[findingKey]int{}
	examples := map[findingKey]finding.Finding{}
	count := func(fs []finding.Finding, m map[findingKey]int, keep bool) (vuln, pq int) {
		for _, f := range fs {
			if f.Kind == finding.TypeRef {
				continue
			}
			switch {
			case bad(f):
				vuln++
				m[keyOf(f)]++
				if keep {
					examples[keyOf(f)] = f
				}
			case f.Risk == finding.QuantumSafe || f.Risk == finding.Hybrid:
				pq++
			}
		}
		return
	}
	vb, pb := count(doc.Findings, before, false)
	va, pa := count(now, after, true)

	var added []string
	fixed := 0
	for k, n := range after {
		if d := n - before[k]; d > 0 {
			f := examples[k]
			added = append(added, fmt.Sprintf("%s  %s %s (%d new)", f.Pos, f.RuleID, f.Label(), d))
		}
	}
	for k, n := range before {
		if d := n - after[k]; d > 0 {
			fixed += d
		}
	}
	sort.Strings(added)
	trend := fmt.Sprintf("quantum-vulnerable or weak sites %d → %d, post-quantum or hybrid %d → %d", vb, va, pb, pa)
	if len(added) > 0 {
		return Check{Name: name, Status: Fail,
			Summary: fmt.Sprintf("%d new quantum-vulnerable or weak crypto site%s since the baseline; %s", len(added), plural(len(added)), trend),
			Details: limit(added)}
	}
	return Check{Name: name, Status: Pass, Summary: fmt.Sprintf("no new quantum-vulnerable crypto; %d fixed; %s", fixed, trend)}
}

// impacts reports the size assumptions that remain. They are expected during a
// migration, so they warn rather than fail.
func impacts(p *load.Program, t impact.Targets) Check {
	res := impact.Analyze(p, t)
	if len(res.Impacts) == 0 {
		return Check{Name: "impact", Status: Pass,
			Summary: fmt.Sprintf("no size assumptions break under %s and %s", t.Sig.Name, t.KEM.Name)}
	}
	var d []string
	for _, imp := range res.Impacts {
		d = append(d, fmt.Sprintf("%s  %s", imp.Sink, imp.RuleID))
	}
	return Check{Name: "impact", Status: Warn,
		Summary: fmt.Sprintf("%d size assumption%s would break under %s and %s; see 'pqshift impact'", len(res.Impacts), plural(len(res.Impacts)), t.Sig.Name, t.KEM.Name),
		Details: limit(d)}
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func limit(xs []string) []string {
	if len(xs) <= maxDetails {
		return xs
	}
	return append(xs[:maxDetails:maxDetails], fmt.Sprintf("... %d more", len(xs)-maxDetails))
}

// mainPkgs phrases "1 main package uses" / "2 main packages use".
func mainPkgs(n int, one, many string) string {
	if n == 1 {
		return "1 main package " + one
	}
	return fmt.Sprintf("%d main packages %s", n, many)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
