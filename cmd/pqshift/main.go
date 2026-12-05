// Command pqshift finds quantum-vulnerable cryptography in Go code and plans its
// migration to post-quantum algorithms.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/fix"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
	"github.com/Rayenbabdallah/PQShift/internal/load"
	"github.com/Rayenbabdallah/PQShift/internal/plan"
	"github.com/Rayenbabdallah/PQShift/internal/report"
	"github.com/Rayenbabdallah/PQShift/internal/rules"
	"github.com/Rayenbabdallah/PQShift/internal/scan"
	"github.com/Rayenbabdallah/PQShift/internal/verify"
)

// version is set at release time with -ldflags "-X main.version=v0.1.0".
// Otherwise it comes from the module version that 'go install' records.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = bi.Main.Version
	}
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usageText = `pqshift finds quantum-vulnerable cryptography in Go code.

Usage:
  pqshift scan [flags] [packages]   inventory crypto use (default packages: ./...)
  pqshift impact [flags] [packages] find code that breaks when keys and signatures grow
  pqshift plan [flags] [packages]   order the migration work by exposure and effort
  pqshift fix [flags] [packages]    apply safe automated rewrites (prints a diff; -w writes)
  pqshift verify [flags] [packages] check the result: build, vet, tests, GODEBUG, baseline, TLS probes
  pqshift rules                     list detection rules
  pqshift version                   print the version

Flags go before package patterns. Run 'pqshift <command> -h' for its flags.
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "impact":
		return cmdImpact(args[1:], stdout, stderr)
	case "plan":
		return cmdPlan(args[1:], stdout, stderr)
	case "fix":
		return cmdFix(args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	case "rules":
		return cmdRules(stdout)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "pqshift", version)
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	}
	fmt.Fprintf(stderr, "pqshift: unknown command %q\n\n%s", args[0], usageText)
	return 2
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("C", ".", "run in `dir` (a module root or a directory inside one)")
	format := fs.String("format", "text", "output `format`: text, json, cbom (CycloneDX 1.6) or sarif (SARIF 2.1.0)")
	out := fs.String("o", "", "write output to `file` instead of stdout")
	minSev := fs.String("min-severity", "", "lowest `severity` to report: info, low, medium, high (default: low for text and sarif, info otherwise)")
	failOn := fs.String("fail-on", "", "exit with status 1 if any finding is at or above `severity`")
	tests := fs.Bool("tests", false, "also scan _test.go files")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pqshift scan [flags] [packages]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	switch *format {
	case "text", "json", "cbom", "sarif":
	default:
		fmt.Fprintf(stderr, "pqshift: unknown format %q (want text, json, cbom or sarif)\n", *format)
		return 2
	}
	min := finding.Info
	if *format == "text" || *format == "sarif" { // inventory-only findings would be noise as code-scanning alerts
		min = finding.Low
	}
	if *minSev != "" {
		s, err := finding.ParseSeverity(*minSev)
		if err != nil {
			fmt.Fprintln(stderr, "pqshift:", err)
			return 2
		}
		min = s
	}
	failAt := finding.Severity(-1)
	if *failOn != "" {
		s, err := finding.ParseSeverity(*failOn)
		if err != nil {
			fmt.Fprintln(stderr, "pqshift:", err)
			return 2
		}
		failAt = s
	}

	res, err := scan.Run(context.Background(), scan.Options{Dir: *dir, Patterns: fs.Args(), Tests: *tests})
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	reportLoadErrors(stderr, res.LoadErrors)
	if res.Packages == 0 {
		fmt.Fprintln(stderr, "pqshift: no packages to scan")
		return 2
	}

	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, "pqshift:", err)
			return 2
		}
		defer f.Close()
		w = f
	}

	rep := &report.Report{ToolVersion: version, Module: res.Module, Root: res.Root,
		Packages: res.Packages, Files: res.Files, Findings: res.Findings, Suppressed: res.Suppressed}
	switch *format {
	case "text":
		err = report.Text(w, rep, min)
	case "json":
		err = report.JSON(w, rep, min)
	case "cbom":
		err = report.CBOM(w, rep, min, report.CBOMOptions{
			SerialNumber: newSerial(),
			Timestamp:    time.Now().UTC().Format(time.RFC3339),
		})
	case "sarif":
		err = report.SARIF(w, rep, min)
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}

	if failAt >= 0 {
		for _, f := range res.Findings {
			if f.Severity >= failAt {
				return 1
			}
		}
	}
	return 0
}

func reportLoadErrors(w io.Writer, errs []string) {
	const max = 5
	for i, e := range errs {
		if i == max {
			fmt.Fprintf(w, "pqshift: warning: %d more package errors\n", len(errs)-max)
			break
		}
		fmt.Fprintln(w, "pqshift: warning:", e)
	}
	if len(errs) > 0 {
		fmt.Fprintln(w, "pqshift: results may be incomplete for packages that failed to type-check")
	}
}

// newSerial returns a random CycloneDX serial number (RFC 4122 version 4 UUID).
func newSerial() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func cmdRules(stdout io.Writer) int {
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tSEVERITY\tRISK\tASSET\tSYMBOLS")
	for _, r := range rules.All() {
		asset := r.Algorithm
		if r.Variant != "" {
			asset += " " + r.Variant
		}
		symbols := strings.Join(r.Symbols, ", ")
		if symbols == "" {
			symbols = "(config analyzer)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Risk, asset, symbols)
	}
	if err := tw.Flush(); err != nil {
		return 2
	}
	return 0
}

func cmdImpact(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("impact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("C", ".", "run in `dir` (a module root or a directory inside one)")
	format := fs.String("format", "text", "output `format`: text, json or sarif")
	out := fs.String("o", "", "write output to `file` instead of stdout")
	sig := fs.String("sig", "ml-dsa-65", "signature `target`: ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-128s, slh-dsa-128f")
	kem := fs.String("kem", "ml-kem-768", "key-establishment `target`: ml-kem-768, ml-kem-1024, x25519mlkem768")
	fail := fs.Bool("fail", false, "exit with status 1 if any impact is found")
	tests := fs.Bool("tests", false, "also analyze _test.go files")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pqshift impact [flags] [packages]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		fmt.Fprintf(stderr, "pqshift: unknown format %q (want text, json or sarif)\n", *format)
		return 2
	}
	targets, err := impact.ParseTargets(*sig, *kem)
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}

	prog, err := load.Load(context.Background(), load.Options{Dir: *dir, Patterns: fs.Args(), Tests: *tests})
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	reportLoadErrors(stderr, prog.Errors)
	if len(prog.Packages) == 0 {
		fmt.Fprintln(stderr, "pqshift: no packages to analyze")
		return 2
	}
	res := impact.Analyze(prog, targets)

	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, "pqshift:", err)
			return 2
		}
		defer f.Close()
		w = f
	}
	rep := &report.ImpactReport{ToolVersion: version, Module: prog.Module, Root: prog.Root, Result: res}
	switch *format {
	case "json":
		err = report.ImpactJSON(w, rep)
	case "sarif":
		err = report.ImpactSARIF(w, rep)
	default:
		err = report.ImpactText(w, rep)
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	if *fail && len(res.Impacts) > 0 {
		return 1
	}
	return 0
}

func cmdPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("C", ".", "run in `dir` (a module root or a directory inside one)")
	format := fs.String("format", "text", "output `format`: text, markdown or json")
	out := fs.String("o", "", "write output to `file` instead of stdout")
	sig := fs.String("sig", "ml-dsa-65", "signature `target`: ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-128s, slh-dsa-128f")
	kem := fs.String("kem", "ml-kem-768", "key-establishment `target`: ml-kem-768, ml-kem-1024, x25519mlkem768")
	date := fs.String("date", "", "plan `date` (YYYY-MM-DD) that deadlines are counted from (default: today)")
	tests := fs.Bool("tests", false, "also analyze _test.go files")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pqshift plan [flags] [packages]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	switch *format {
	case "text", "markdown", "json":
	default:
		fmt.Fprintf(stderr, "pqshift: unknown format %q (want text, markdown or json)\n", *format)
		return 2
	}
	targets, err := impact.ParseTargets(*sig, *kem)
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	now := time.Now()
	if *date != "" {
		d, err := time.Parse(time.DateOnly, *date)
		if err != nil {
			fmt.Fprintf(stderr, "pqshift: bad -date %q (want YYYY-MM-DD)\n", *date)
			return 2
		}
		now = d
	}

	prog, err := load.Load(context.Background(), load.Options{Dir: *dir, Patterns: fs.Args(), Tests: *tests})
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	reportLoadErrors(stderr, prog.Errors)
	if len(prog.Packages) == 0 {
		fmt.Fprintln(stderr, "pqshift: no packages to analyze")
		return 2
	}
	sres := scan.Analyze(prog)
	ires := impact.Analyze(prog, targets)
	pl := plan.Build(sres.Findings, ires.Impacts, plan.Options{Now: now, Targets: targets})

	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, "pqshift:", err)
			return 2
		}
		defer f.Close()
		w = f
	}
	rep := &report.PlanReport{ToolVersion: version, Module: prog.Module, Root: prog.Root, Plan: pl}
	switch *format {
	case "json":
		err = report.PlanJSON(w, rep)
	case "markdown":
		err = report.PlanMarkdown(w, rep)
	default:
		err = report.PlanText(w, rep)
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	return 0
}

func cmdFix(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("C", ".", "run in `dir` (a module root or a directory inside one)")
	write := fs.Bool("w", false, "write the rewrites to the files instead of printing a diff")
	include := fs.String("include", "", "extra rewrite `classes`: compat (removes legacy options), protocol (peers must change too), or all")
	tests := fs.Bool("tests", false, "also rewrite _test.go files")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pqshift fix [flags] [packages]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	classes, err := fix.ParseClasses(*include)
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	prog, err := load.Load(context.Background(), load.Options{Dir: *dir, Patterns: fs.Args(), Tests: *tests})
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	reportLoadErrors(stderr, prog.Errors)
	if len(prog.Packages) == 0 {
		fmt.Fprintln(stderr, "pqshift: no packages to analyze")
		return 2
	}
	if len(prog.Errors) > 0 {
		fmt.Fprintln(stderr, "pqshift: packages that do not type-check are not rewritten")
	}
	res, err := fix.Run(prog, scan.Analyze(prog).Findings, fix.Options{Classes: classes})
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	if *write {
		if err := res.Write(); err != nil {
			fmt.Fprintln(stderr, "pqshift:", err)
			return 2
		}
	} else if err := res.Diff(stdout); err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}

	// The summary goes to stderr so the diff on stdout stays a clean patch.
	for _, c := range res.Changes {
		fmt.Fprintf(stderr, "fixed    %s  %s [%s]\n", c.Pos, c.Title, c.Class)
		if c.Note != "" {
			fmt.Fprintf(stderr, "         %s\n", c.Note)
		}
	}
	for _, s := range res.Skipped {
		fmt.Fprintf(stderr, "skipped  %s  %s: %s\n", s.Pos, s.RuleID, s.Reason)
	}
	verb := "would change"
	if *write {
		verb = "changed"
	}
	need := "findings need"
	if res.Manual == 1 {
		need = "finding needs"
	}
	fmt.Fprintf(stderr, "%d rewrite%s, %s %d file%s, %d skipped. %d %s code changes: see 'pqshift plan'.\n",
		len(res.Changes), plural(len(res.Changes)), verb, len(res.Files), plural(len(res.Files)), len(res.Skipped),
		res.Manual, need)
	return 0
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("C", ".", "run in `dir` (a module root or a directory inside one)")
	format := fs.String("format", "text", "output `format`: text or json")
	out := fs.String("o", "", "write output to `file` instead of stdout")
	base := fs.String("baseline", "", "a 'pqshift scan -format json' `file` from before the change; new quantum-vulnerable crypto fails")
	gotest := fs.Bool("test", true, "run go test")
	timeout := fs.Duration("timeout", 10*time.Minute, "time limit for each go command")
	sig := fs.String("sig", "ml-dsa-65", "signature `target` for the impact check")
	kem := fs.String("kem", "ml-kem-768", "key-establishment `target` for the impact check")
	tests := fs.Bool("tests", false, "include _test.go files in the analyses")
	var probes []string
	fs.Func("probe", "TLS endpoint `host[:port]` that must negotiate hybrid post-quantum key exchange (repeatable)", func(s string) error {
		probes = append(probes, s)
		return nil
	})
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pqshift verify [flags] [packages]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(stderr, "pqshift: unknown format %q (want text or json)\n", *format)
		return 2
	}
	targets, err := impact.ParseTargets(*sig, *kem)
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	rep, err := verify.Run(context.Background(), verify.Options{
		Dir: *dir, Patterns: fs.Args(), Tests: *tests, GoTest: *gotest, Baseline: *base,
		Probes: probes, Targets: targets, Timeout: *timeout,
	})
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, "pqshift:", err)
			return 2
		}
		defer f.Close()
		w = f
	}
	if *format == "json" {
		err = report.VerifyJSON(w, version, rep)
	} else {
		err = report.VerifyText(w, version, rep)
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqshift:", err)
		return 2
	}
	if rep.Failed() {
		return 1
	}
	return 0
}
