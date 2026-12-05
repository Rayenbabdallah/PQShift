package report

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/Rayenbabdallah/PQShift/internal/verify"
)

// VerifyText writes a verification report, one line per check.
func VerifyText(w io.Writer, version string, r *verify.Report) error {
	p := &printer{w: w}
	target := r.Module
	if target == "" {
		target = r.Root
	}
	p.printf("pqshift %s verify · %s\n\n", version, target)
	counts := map[verify.Status]int{}
	for _, c := range r.Checks {
		counts[c.Status]++
		p.printf("%-5s %-10s %s\n", strings.ToUpper(string(c.Status)), c.Name, c.Summary)
		if c.Status != verify.Pass && c.Status != verify.Skip || c.Name == "godebug" {
			for _, d := range c.Details {
				p.printf("%17s%s\n", "", d)
			}
		}
	}
	var parts []string
	for _, s := range []verify.Status{verify.Pass, verify.Fail, verify.Warn, verify.Skip, verify.Info} {
		if n := counts[s]; n > 0 {
			parts = append(parts, strconv.Itoa(n)+" "+string(s))
		}
	}
	verdict := "verified"
	if r.Failed() {
		verdict = "FAILED"
	}
	p.printf("\n%s: %s\n", verdict, strings.Join(parts, ", "))
	return p.err
}

// VerifyJSON writes the verification report as JSON.
func VerifyJSON(w io.Writer, version string, r *verify.Report) error {
	doc := struct {
		Tool    string         `json:"tool"`
		Version string         `json:"version"`
		Passed  bool           `json:"passed"`
		Report  *verify.Report `json:"report"`
	}{"pqshift", version, !r.Failed(), r}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
