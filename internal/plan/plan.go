// Package plan turns scan findings and impact results into an ordered migration
// plan: work items grouped by package and workstream, ranked by exposure, sized
// by effort, with deadlines, dependencies and rollout notes.
//
// Ordering follows exposure first. Key establishment comes before signatures
// because of harvest-now-decrypt-later: traffic recorded today can be decrypted
// once a cryptographically relevant quantum computer exists, while a signature
// can only be forged from then on. Within a phase, cheaper items come first, so
// the plan front-loads the most risk removed per unit of work.
//
// Effort is a transparent heuristic, not a measurement. Every point carries a
// reason, and the point values are exported in the JSON output so they can be
// recalibrated.
package plan

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/impact"
)

// Phase is a stage of the migration. Phases are ordered by exposure.
type Phase int

const (
	PhaseTLS      Phase = iota + 1 // turn on hybrid post-quantum TLS (configuration)
	PhaseKE                        // replace quantum-vulnerable key establishment in code
	PhaseSig                       // replace quantum-vulnerable signatures
	PhaseClassify                  // public keys whose use is not known statically
	PhaseWeak                      // retire classically weak primitives
)

// PhaseInfo describes a phase.
type PhaseInfo struct {
	Phase    Phase  `json:"phase"`
	Name     string `json:"name"`
	Exposure string `json:"exposure"`
	Why      string `json:"why"`
}

var phases = map[Phase]PhaseInfo{
	PhaseTLS: {PhaseTLS, "Turn on post-quantum TLS", "harvest-now-decrypt-later",
		"Recorded TLS traffic can be decrypted once a quantum computer exists. These are configuration changes, and Go negotiates the hybrid group with peers that support it."},
	PhaseKE: {PhaseKE, "Replace quantum-vulnerable key establishment", "harvest-now-decrypt-later",
		"Anything encrypted under these keys today can be recorded now and decrypted later."},
	PhaseSig: {PhaseSig, "Replace quantum-vulnerable signatures", "forgery",
		"Signatures can be forged once a quantum computer exists. Long-lived signatures, certificates and trust anchors take years to roll over."},
	PhaseClassify: {PhaseClassify, "Classify public keys of unknown use", "unknown",
		"These keys are quantum-vulnerable, but whether they sign or establish keys decides their urgency and replacement."},
	PhaseWeak: {PhaseWeak, "Retire weak classical primitives", "classical",
		"Weak or disallowed even without a quantum computer; NIST disallows them by 2030."},
}

// Phases returns the phase descriptions in order.
func Phases() []PhaseInfo {
	out := make([]PhaseInfo, 0, len(phases))
	for p := PhaseTLS; p <= PhaseWeak; p++ {
		out = append(out, phases[p])
	}
	return out
}

// Effort is a T-shirt size derived from effort points.
type Effort string

const (
	EffortS  Effort = "S"
	EffortM  Effort = "M"
	EffortL  Effort = "L"
	EffortXL Effort = "XL"
)

// Points are the effort weights. They are a starting heuristic and are reported
// with every plan so results can be reproduced and recalibrated.
type Points struct {
	Config      int `json:"config"`      // a configuration value (tls.Config field, go.mod, //go:debug)
	Toolchain   int `json:"toolchain"`   // raising the go directive (other GODEBUG defaults change too)
	Call        int `json:"call"`        // a crypto call or value to replace
	Type        int `json:"type"`        // a declaration whose crypto type changes
	Classify    int `json:"classify"`    // a site whose algorithm must be determined first
	Certificate int `json:"certificate"` // certificate issuance: CA and relying-party support
	Local       int `json:"local"`       // a size assumption in code (array, copy, length check, slice)
	Transport   int `json:"transport"`   // a practical transport limit (cookie, header, datagram)
	Wire        int `json:"wire"`        // a wire format peers parse (length prefix, fixed offsets)
	Storage     int `json:"storage"`     // a storage schema or validation rule (column, validate tag)
	MaxS        int `json:"maxS"`        // upper bounds of the sizes; above MaxL is XL
	MaxM        int `json:"maxM"`
	MaxL        int `json:"maxL"`
}

// DefaultPoints are the weights pqshift uses.
var DefaultPoints = Points{
	Config: 1, Toolchain: 2, Call: 2, Type: 1, Classify: 1, Certificate: 8,
	Local: 3, Transport: 5, Wire: 8, Storage: 8,
	MaxS: 4, MaxM: 12, MaxL: 30,
}

func (p Points) size(n int) Effort {
	switch {
	case n <= p.MaxS:
		return EffortS
	case n <= p.MaxM:
		return EffortM
	case n <= p.MaxL:
		return EffortL
	}
	return EffortXL
}

// Site is one finding the item covers.
type Site struct {
	RuleID string           `json:"ruleId"`
	Label  string           `json:"asset"`
	Kind   finding.Kind     `json:"kind"`
	Risk   finding.Risk     `json:"risk"`
	Pos    finding.Position `json:"position"`
	Func   string           `json:"function,omitempty"`
}

// Sink is one impact the item has to fix along with its sites.
type Sink struct {
	RuleID     string           `json:"ruleId"`
	Class      string           `json:"class"` // local, transport, wire, storage
	Pos        finding.Position `json:"position"`
	Limit      int              `json:"limit"`
	Size       int              `json:"postQuantumSize"`
	HardCoded  bool             `json:"hardCodesClassicalSize"`
	Assumption string           `json:"assumption"`
	Source     finding.Position `json:"source"`
}

// Item is one unit of migration work: a workstream in one package.
type Item struct {
	ID         string           `json:"id"` // "2.1": phase 2, first item
	Phase      Phase            `json:"phase"`
	Title      string           `json:"title"`
	Package    string           `json:"package"`
	Algorithms []string         `json:"algorithms"`
	Severity   finding.Severity `json:"severity"`
	Effort     Effort           `json:"effort"`
	Points     int              `json:"effortPoints"`
	Reasons    []string         `json:"effortReasons"`
	Mechanical bool             `json:"mechanical"` // configuration only: a candidate for automated rewriting
	Deadline   string           `json:"deadline,omitempty"`
	Reference  string           `json:"reference,omitempty"`
	DependsOn  []string         `json:"dependsOn,omitempty"`
	Touches    []string         `json:"alsoTouches,omitempty"` // files outside the item's own that its sinks are in
	Fix        []string         `json:"fix"`
	Rollout    []string         `json:"rollout,omitempty"`
	Sites      []Site           `json:"sites"`
	Sinks      []Sink           `json:"sinks,omitempty"`

	stream    stream
	titleAlgs []string // algorithms of the item's own workstream, for the title
	files     map[string]bool
	funcs     map[string]bool
	fed       string // earliest federal deadline
	disall    int    // earliest disallowed-after year
}

// Readiness counts crypto sites (findings other than type references) by risk.
type Readiness struct {
	Sites             int `json:"sites"`
	PostQuantum       int `json:"postQuantum"` // quantum-safe or hybrid
	QuantumVulnerable int `json:"quantumVulnerable"`
	ClassicalWeak     int `json:"classicalWeak"`
	Unknown           int `json:"unknown"`
}

// Plan is the migration plan.
type Plan struct {
	Date      string          `json:"date"`
	Targets   impact.Targets  `json:"-"`
	Readiness Readiness       `json:"readiness"`
	Phases    []PhaseInfo     `json:"phases"`
	Items     []*Item         `json:"items"`
	Points    Points          `json:"effortPoints"`
	Effort    map[Effort]int  `json:"effortTotals"`
	Orphans   []impact.Impact `json:"unattachedImpacts,omitempty"`
	now       time.Time
}

// Options configure Build.
type Options struct {
	Now     time.Time // the plan date; deadlines are counted from it
	Targets impact.Targets
	Points  *Points // nil: DefaultPoints
}

// stream is a workstream; items group findings by (package, stream).
type stream int

const (
	sNone stream = iota // post-quantum already: inventory only
	sGo                 // Go toolchain defaults (go.mod, //go:debug)
	sTLS                // tls.Config
	sKE                 // key establishment in code
	sSig                // signatures
	sKeys               // public keys of unknown use
	sWeak               // classically weak primitives
)

var streamPhase = map[stream]Phase{sGo: PhaseTLS, sTLS: PhaseTLS, sKE: PhaseKE, sSig: PhaseSig, sKeys: PhaseClassify, sWeak: PhaseWeak}

func classify(f *finding.Finding) stream {
	switch {
	case f.Risk == finding.QuantumSafe || f.Risk == finding.Hybrid:
		return sNone
	case strings.HasPrefix(f.RuleID, "PQ-GO-"):
		return sGo
	case strings.HasPrefix(f.RuleID, "PQ-TLS-"):
		return sTLS
	case f.Risk == finding.ClassicalWeak:
		return sWeak
	}
	switch f.Primitive {
	case finding.KeyAgree, finding.KEM, finding.PKE:
		return sKE
	case finding.Signature:
		return sSig
	}
	return sKeys
}

// sinkClass groups impact rules by what fixing them involves.
var sinkClass = map[string]string{
	"PQ-IMPACT-ARRAY": "local", "PQ-IMPACT-COPY": "local", "PQ-IMPACT-LENCHECK": "local",
	"PQ-IMPACT-LENMAX": "local", "PQ-IMPACT-SLICE": "local",
	"PQ-IMPACT-LENPREFIX": "wire", "PQ-IMPACT-OFFSET": "wire",
	"PQ-IMPACT-COOKIE": "transport", "PQ-IMPACT-HEADER": "transport", "PQ-IMPACT-DATAGRAM": "transport",
	"PQ-IMPACT-COLUMN": "storage", "PQ-IMPACT-VALIDATE": "storage",
}

type itemKey struct {
	pkg    string
	stream stream
}

// Build makes a plan from scan findings and impact results of the same program.
func Build(findings []finding.Finding, impacts []impact.Impact, opts Options) *Plan {
	pts := DefaultPoints
	if opts.Points != nil {
		pts = *opts.Points
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	pl := &Plan{
		Date: opts.Now.Format(time.DateOnly), Targets: opts.Targets, Phases: Phases(),
		Points: pts, Effort: map[Effort]int{}, now: opts.Now,
	}

	items := map[itemKey]*Item{}
	get := func(pkg string, s stream) *Item {
		k := itemKey{pkg, s}
		it := items[k]
		if it == nil {
			it = &Item{Package: pkg, Phase: streamPhase[s], stream: s, files: map[string]bool{}, funcs: map[string]bool{}}
			items[k] = it
		}
		return it
	}

	// Findings, in a stable order: the scan sorts by severity, we want position.
	fs := slices.Clone(findings)
	sort.SliceStable(fs, func(i, j int) bool { return lessPos(fs[i].Pos, fs[j].Pos) })

	// Public keys of unknown use join the package's key-establishment or
	// signature item when one exists, so they are migrated with their users.
	var deferred []*finding.Finding
	at := map[finding.Position]*Item{} // finding position (line granularity) -> item
	for i := range fs {
		f := &fs[i]
		if f.Kind != finding.TypeRef {
			pl.Readiness.count(f)
		}
		s := classify(f)
		switch s {
		case sNone:
			continue
		case sKeys:
			deferred = append(deferred, f)
			continue
		}
		it := get(f.Package, s)
		it.add(f)
		at[lineOf(f.Pos)] = it
	}
	for _, f := range deferred {
		ke, sig := items[itemKey{f.Package, sKE}], items[itemKey{f.Package, sSig}]
		var it *Item
		switch {
		case ke != nil && f.Func != "" && ke.funcs[f.Func]:
			it = ke
		case sig != nil && f.Func != "" && sig.funcs[f.Func]:
			it = sig
		case ke != nil && sig == nil:
			it = ke
		case sig != nil && ke == nil:
			it = sig
		case ke != nil: // used for both in this package: take the higher exposure
			it = ke
		default:
			it = get(f.Package, sKeys)
		}
		it.add(f)
		at[lineOf(f.Pos)] = it
	}

	// Impacts attach to the item that owns their source call site.
	for _, imp := range impacts {
		it := at[lineOf(imp.Source)]
		if it == nil {
			it = byFile(items, imp)
		}
		if it == nil {
			pl.Orphans = append(pl.Orphans, imp)
			continue
		}
		it.Sinks = append(it.Sinks, Sink{
			RuleID: imp.RuleID, Class: sinkClass[imp.RuleID], Pos: imp.Sink, Limit: imp.Limit,
			Size: imp.Size, HardCoded: imp.HardCoded, Assumption: imp.Assumption, Source: imp.Source,
		})
	}

	for _, it := range items {
		it.finish(pts, opts.Targets)
		pl.Items = append(pl.Items, it)
	}
	sort.Slice(pl.Items, func(i, j int) bool {
		a, b := pl.Items[i], pl.Items[j]
		if a.Phase != b.Phase {
			return a.Phase < b.Phase
		}
		if a.stream != b.stream { // toolchain before tls.Config: one unblocks the other
			return a.stream < b.stream
		}
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Points != b.Points {
			return a.Points < b.Points
		}
		return a.Package < b.Package
	})
	n := map[Phase]int{}
	for _, it := range pl.Items {
		n[it.Phase]++
		it.ID = fmt.Sprintf("%d.%d", it.Phase, n[it.Phase])
		pl.Effort[it.Effort]++
	}

	// tls.Config fixes only take effect once Go's post-quantum default is on.
	var goItems []string
	for _, it := range pl.Items {
		if it.stream == sGo {
			goItems = append(goItems, it.ID)
		}
	}
	for _, it := range pl.Items {
		if it.stream == sTLS {
			it.DependsOn = goItems
		}
	}
	return pl
}

func (r *Readiness) count(f *finding.Finding) {
	r.Sites++
	switch f.Risk {
	case finding.QuantumSafe, finding.Hybrid:
		r.PostQuantum++
	case finding.QuantumVulnerable:
		r.QuantumVulnerable++
	case finding.ClassicalWeak:
		r.ClassicalWeak++
	default:
		r.Unknown++
	}
}

// byFile attaches an impact whose source has no scan finding on its line (a
// source the scan rules model differently) to an item in the same file,
// preferring the workstream that matches the replacement.
func byFile(items map[itemKey]*Item, imp impact.Impact) *Item {
	want := sSig
	if !strings.HasSuffix(imp.Target, "signature") && !strings.HasSuffix(imp.Target, "certificate") {
		want = sKE
	}
	var best *Item
	for _, it := range items {
		if !it.files[imp.Source.File] {
			continue
		}
		if best == nil || (it.stream == want && best.stream != want) ||
			(it.stream == best.stream && it.Package < best.Package) {
			best = it
		}
	}
	return best
}

func lineOf(p finding.Position) finding.Position { return finding.Position{File: p.File, Line: p.Line} }

func (it *Item) add(f *finding.Finding) {
	it.Sites = append(it.Sites, Site{RuleID: f.RuleID, Label: f.Label(), Kind: f.Kind, Risk: f.Risk, Pos: f.Pos, Func: f.Func})
	it.files[f.Pos.File] = true
	if f.Func != "" {
		it.funcs[f.Func] = true
	}
	it.Severity = max(it.Severity, f.Severity)
	if !slices.Contains(it.Algorithms, f.Algorithm) {
		it.Algorithms = append(it.Algorithms, f.Algorithm)
	}
	folded := classify(f) == sKeys && it.stream != sKeys
	if !folded {
		name := strings.TrimSuffix(f.Algorithm, " signature")
		if !slices.Contains(it.titleAlgs, name) {
			it.titleAlgs = append(it.titleAlgs, name)
		}
	}
	if f.Recommendation != "" && !folded && !slices.Contains(it.Fix, f.Recommendation) {
		it.Fix = append(it.Fix, f.Recommendation)
	}
	if t := f.NIST; t != nil {
		if t.FederalDeadline != "" && (it.fed == "" || t.FederalDeadline < it.fed) {
			it.fed = t.FederalDeadline
			it.Reference = t.Reference
		}
		if t.DisallowedAfter != 0 && (it.disall == 0 || t.DisallowedAfter < it.disall) {
			it.disall = t.DisallowedAfter
			if it.fed == "" {
				it.Reference = t.Reference
			}
		}
	}
}

// finish computes the title, effort, deadline, rollout notes and touched files.
func (it *Item) finish(p Points, t impact.Targets) {
	sort.SliceStable(it.Sinks, func(i, j int) bool {
		if it.Sinks[i].Pos != it.Sinks[j].Pos {
			return lessPos(it.Sinks[i].Pos, it.Sinks[j].Pos)
		}
		return it.Sinks[i].RuleID < it.Sinks[j].RuleID
	})
	sort.SliceStable(it.Sites, func(i, j int) bool { return lessPos(it.Sites[i].Pos, it.Sites[j].Pos) })
	algs := joinAnd(niceList(it.titleAlgs))
	// DNSSEC has no post-quantum algorithm to switch to yet, so its work is
	// preparation (rollover readiness), not replacement with the signature target.
	dnssec, onlyDNSSEC := false, len(it.Sites) > 0
	for _, s := range it.Sites {
		if strings.HasPrefix(s.RuleID, "PQ-DNSSEC-") {
			dnssec = true
		} else if s.Kind != finding.TypeRef {
			onlyDNSSEC = false
		}
	}
	onlyDNSSEC = onlyDNSSEC && dnssec
	switch it.stream {
	case sGo:
		it.Title = "Turn Go's hybrid post-quantum TLS default back on"
	case sTLS:
		it.Title = "Allow hybrid ML-KEM key exchange in crypto/tls configuration"
	case sKE:
		it.Title = fmt.Sprintf("Replace %s key establishment with %s", algs, t.KEM.Name)
	case sSig:
		it.Title = fmt.Sprintf("Replace %s signatures with %s", algs, t.Sig.Name)
		if onlyDNSSEC {
			it.Title = "Prepare DNSSEC signing for a post-quantum algorithm"
		}
	case sKeys:
		it.Title = fmt.Sprintf("Find out what the %s keys are used for", algs)
	case sWeak:
		it.Title = fmt.Sprintf("Retire %s", algs)
	}

	// Effort.
	var config, toolchain, calls, types, unknown, cert int
	seen := map[finding.Position]bool{}
	for _, s := range it.Sites {
		l := lineOf(s.Pos)
		if seen[l] {
			continue
		}
		seen[l] = true
		switch {
		case s.RuleID == "PQ-GO-TLSMLKEM":
			toolchain++
		case s.Kind == finding.Config, it.stream == sTLS && s.Kind != finding.TypeRef:
			config++
		case s.Kind == finding.TypeRef:
			types++
		default:
			calls++
		}
		if s.Risk == finding.Unknown && s.Kind != finding.Config {
			unknown++
		}
		if s.RuleID == "PQ-X509-SIGN" {
			cert++
		}
	}
	classes := map[string]int{}
	hard := 0
	for _, s := range it.Sinks {
		classes[s.Class]++
		if s.HardCoded {
			hard++
		}
	}
	add := func(n, per int, format string) {
		if n > 0 {
			it.Points += n * per
			it.Reasons = append(it.Reasons, fmt.Sprintf(format, n, plural(n)))
		}
	}
	add(toolchain, p.Toolchain, "%d go directive%s to raise")
	add(config, p.Config, "%d configuration value%s")
	add(calls, p.Call, "%d call site%s to replace")
	add(types, p.Type, "%d declaration%s whose key type changes")
	add(unknown, p.Classify, "%d site%s whose algorithm is decided at runtime")
	add(cert, p.Certificate, "%d certificate issuance site%s (CA and relying-party support)")
	add(classes["local"], p.Local, "%d size assumption%s in code")
	add(classes["transport"], p.Transport, "%d transport limit%s (cookie, header or datagram)")
	add(classes["wire"], p.Wire, "%d wire-format field%s that peers parse")
	add(classes["storage"], p.Storage, "%d storage schema limit%s")
	it.Effort = p.size(it.Points)
	it.Mechanical = calls == 0 && types == 0 && len(it.Sinks) == 0

	// Deadline.
	switch {
	case it.fed != "":
		it.Deadline = it.fed
	case it.disall != 0:
		it.Deadline = fmt.Sprintf("%d-12-31", it.disall)
	}

	// Files outside the item's own that its sinks touch.
	touch := map[string]bool{}
	for _, s := range it.Sinks {
		if !it.files[s.Pos.File] {
			touch[s.Pos.File] = true
		}
	}
	it.Touches = sortedKeys(touch)

	// Rollout notes.
	note := func(s string) { it.Rollout = append(it.Rollout, s) }
	switch it.stream {
	case sGo:
		note("Raising the go directive changes other GODEBUG defaults as well; check the changes listed at go.dev/doc/godebug before you deploy.")
	case sTLS:
		note("Peers need no coordination: TLS 1.3 negotiates the group, and peers without ML-KEM fall back to a classical one.")
	case sKE:
		note(fmt.Sprintf("Prefer a hybrid (X25519 + %s) so security never drops below today's while %s matures.", t.KEM.Name, t.KEM.Name))
	case sSig:
		if !onlyDNSSEC {
			note(fmt.Sprintf("Roll out verifiers first: accept %s alongside the current algorithm, then switch signers.", t.Sig.Name))
		}
		if dnssec {
			note("DNSSEC: validators must support an algorithm before zones sign with it, so ship validation support first and roll the zone's algorithm after.")
		}
		if cert > 0 {
			note("Certificates: confirm ML-DSA (or composite) support with your CA and with every relying party.")
		}
	case sKeys:
		note("Once classified, migrate these keys with the package's key-establishment or signature work.")
	case sWeak:
		note("Stored digests or ciphertexts need a migration path: rehash or re-encrypt on next access, or accept both during a transition.")
	}
	if classes["wire"] > 0 {
		note("Wire formats change: version the format or negotiate it, because old and new peers will coexist.")
	}
	if classes["storage"] > 0 {
		note("Storage changes: migrate the schema before the first post-quantum value is written.")
	}
	if classes["transport"] > 0 {
		note("Transport limits: measure the post-quantum sizes against proxies, browsers and the network path in staging.")
	}
	if hard > 0 {
		verb := "hard-codes"
		if hard != 1 {
			verb = "hard-code"
		}
		note(fmt.Sprintf("%d limit%s %s the classical size; derive sizes from the algorithm's constants so the next change is cheaper.",
			hard, plural(hard), verb))
	}
}

// Due describes a deadline relative to the plan date, e.g. "2030-12-31 (4.1 years)".
func (pl *Plan) Due(deadline string) string {
	d, err := time.Parse(time.DateOnly, deadline)
	if err != nil {
		return deadline
	}
	years := d.Sub(pl.now).Hours() / 24 / 365.25
	if years < 0 {
		return deadline + " (passed)"
	}
	return fmt.Sprintf("%s (%.1f years)", deadline, years)
}

// PhaseDeadline is the earliest deadline among a phase's items.
func (pl *Plan) PhaseDeadline(p Phase) string {
	d := ""
	for _, it := range pl.Items {
		if it.Phase == p && it.Deadline != "" && (d == "" || it.Deadline < d) {
			d = it.Deadline
		}
	}
	return d
}

// ItemsIn returns the items of one phase.
func (pl *Plan) ItemsIn(p Phase) []*Item {
	var out []*Item
	for _, it := range pl.Items {
		if it.Phase == p {
			out = append(out, it)
		}
	}
	return out
}

// Dir is the package's last path element, for compact display.
func (it *Item) Dir() string { return path.Base(it.Package) }

func niceList(xs []string) []string {
	out := slices.Clone(xs)
	slices.Sort(out)
	return out
}

func joinAnd(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	case 2:
		return xs[0] + " and " + xs[1]
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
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
