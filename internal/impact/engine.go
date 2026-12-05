package impact

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/Rayenbabdallah/PQShift/internal/finding"
	"github.com/Rayenbabdallah/PQShift/internal/load"
	"github.com/Rayenbabdallah/PQShift/internal/rules"
)

// taint describes a value derived from a crypto source.
type taint struct {
	src       *source
	size      int   // lower bound on the post-quantum size, after encodings
	classical []int // possible classical sizes, after encodings
	exact     bool  // the value is exactly the crypto object (not concatenated, size known)
	enc       string
}

type taintKey struct {
	src   *source
	size  int
	exact bool
	enc   string
}

type source struct {
	call   *ssa.Call
	fn     *ssa.Function
	symbol string
	spec   sourceSpec
	target string
}

// step identifies a (value, taint) fact; pred links each fact to the one it came from.
type step struct {
	v ssa.Value
	t *taint
}

type impactKey struct {
	pos  token.Pos
	kind sinkKind
	src  *source
}

const maxTaintsPerValue = 16

type engine struct {
	p       *load.Program
	prog    *ssa.Program
	targets Targets

	taints map[taintKey]*taint
	val    map[ssa.Value][]*taint // the value is (derived from) the crypto object
	cell   map[ssa.Value][]*taint // the pointer's target holds the crypto object
	field  map[*types.Var][]*taint
	ret    map[*ssa.Function]map[int][]*taint

	valDone, cellDone     map[ssa.Value]int
	valQueued, cellQueued map[ssa.Value]bool
	valWork, cellWork     []ssa.Value
	pred                  map[step]step

	callers   map[*ssa.Function][]*ssa.Call
	fieldUses map[*types.Var][]ssa.Value
	ours      map[*ssa.Package]bool // packages whose function bodies are analyzed

	nsources int
	impacts  map[impactKey]*Impact
}

func newEngine(p *load.Program, prog *ssa.Program, t Targets, ours map[*ssa.Package]bool) *engine {
	return &engine{
		p: p, prog: prog, targets: t, ours: ours,
		taints: map[taintKey]*taint{},
		val:    map[ssa.Value][]*taint{}, cell: map[ssa.Value][]*taint{},
		field: map[*types.Var][]*taint{}, ret: map[*ssa.Function]map[int][]*taint{},
		valDone: map[ssa.Value]int{}, cellDone: map[ssa.Value]int{},
		valQueued: map[ssa.Value]bool{}, cellQueued: map[ssa.Value]bool{},
		pred:    map[step]step{},
		callers: map[*ssa.Function][]*ssa.Call{}, fieldUses: map[*types.Var][]ssa.Value{},
		impacts: map[impactKey]*Impact{},
	}
}

// analyzed reports whether calls to fn are followed into its body. Synthetic
// functions (promoted-method wrappers, bound methods) and library code are
// modeled by the tables in model.go instead.
func (e *engine) analyzed(fn *ssa.Function) bool {
	return fn != nil && fn.Blocks != nil && fn.Pkg != nil && e.ours[fn.Pkg] && fn.Synthetic == ""
}

// index records call sites of analyzed functions and every use of each struct field.
func (e *engine) index(fns []*ssa.Function) {
	for _, fn := range fns {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch in := instr.(type) {
				case *ssa.FieldAddr:
					if fv := fieldOfPtr(in.X.Type(), in.Field); fv != nil {
						e.fieldUses[fv] = append(e.fieldUses[fv], in)
					}
				case *ssa.Field:
					if st, ok := in.X.Type().Underlying().(*types.Struct); ok {
						fv := st.Field(in.Field)
						e.fieldUses[fv] = append(e.fieldUses[fv], in)
					}
				case *ssa.Call:
					if callee := in.Common().StaticCallee(); e.analyzed(callee) {
						e.callers[callee] = append(e.callers[callee], in)
					}
				}
			}
		}
	}
}

// seed finds calls to source APIs and taints their results.
func (e *engine) seed(fns []*ssa.Function) {
	for _, fn := range fns {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				key := calleeKey(call.Common())
				spec, ok := sources[key]
				if !ok {
					continue
				}
				size, exact, desc := e.targets.pqSize(spec)
				src := &source{call: call, fn: fn, symbol: key, spec: spec, target: desc}
				t := e.intern(taint{src: src, size: size, classical: spec.classical, exact: exact})
				e.nsources++
				if call.Common().Signature().Results().Len() == 1 {
					e.addVal(call, t, step{})
				} else {
					e.extract(call, spec.result, t, step{})
				}
			}
		}
	}
}

func calleeKey(c *ssa.CallCommon) string {
	if c.IsInvoke() {
		return rules.ObjectKey(c.Method)
	}
	fn := c.StaticCallee()
	if fn == nil {
		return ""
	}
	if fn.Origin() != nil {
		fn = fn.Origin()
	}
	if obj := fn.Object(); obj != nil {
		return rules.ObjectKey(obj)
	}
	return ""
}

func (e *engine) intern(t taint) *taint {
	k := taintKey{t.src, t.size, t.exact, t.enc}
	if p := e.taints[k]; p != nil {
		return p
	}
	p := &t
	e.taints[k] = p
	return p
}

func (e *engine) inexact(t *taint) *taint {
	if !t.exact {
		return t
	}
	n := *t
	n.exact = false
	return e.intern(n)
}

func (e *engine) encode(t *taint, enc encoding) *taint {
	n := *t
	n.size = enc.apply(t.size)
	n.classical = make([]int, len(t.classical))
	for i, c := range t.classical {
		n.classical[i] = enc.apply(c)
	}
	n.exact = t.exact && enc.exact
	if n.enc == "" {
		n.enc = enc.name
	} else {
		n.enc += "+" + enc.name
	}
	return e.intern(n)
}

func add(facts map[ssa.Value][]*taint, v ssa.Value, t *taint) bool {
	ts := facts[v]
	if len(ts) >= maxTaintsPerValue {
		return false
	}
	for _, x := range ts {
		if x == t {
			return false
		}
	}
	facts[v] = append(ts, t)
	return true
}

func (e *engine) addVal(v ssa.Value, t *taint, from step) {
	if v == nil || !add(e.val, v, t) {
		return
	}
	e.pred[step{v, t}] = from
	if !e.valQueued[v] {
		e.valQueued[v] = true
		e.valWork = append(e.valWork, v)
	}
}

func (e *engine) addCell(p ssa.Value, t *taint, from step) {
	if p == nil || !add(e.cell, p, t) {
		return
	}
	e.pred[step{p, t}] = from
	if !e.cellQueued[p] {
		e.cellQueued[p] = true
		e.cellWork = append(e.cellWork, p)
	}
}

func (e *engine) run() {
	for len(e.valWork)+len(e.cellWork) > 0 {
		if n := len(e.valWork); n > 0 {
			v := e.valWork[n-1]
			e.valWork = e.valWork[:n-1]
			e.valQueued[v] = false
			e.processVal(v)
			continue
		}
		n := len(e.cellWork)
		p := e.cellWork[n-1]
		e.cellWork = e.cellWork[:n-1]
		e.cellQueued[p] = false
		e.processCell(p)
	}
}

func (e *engine) processVal(v ssa.Value) {
	ts := e.val[v][e.valDone[v]:]
	e.valDone[v] = len(e.val[v])
	refs := v.Referrers()
	if refs == nil {
		return
	}
	for _, instr := range *refs {
		for _, t := range ts {
			e.flowVal(v, t, instr)
		}
	}
}

func (e *engine) flowVal(v ssa.Value, t *taint, instr ssa.Instruction) {
	from := step{v, t}
	switch in := instr.(type) {
	case *ssa.Store:
		if in.Val == v {
			e.store(in, t, from)
		}
	case *ssa.Call:
		e.call(in, in.Common(), v, t, from, in)
	case *ssa.Go:
		e.call(nil, in.Common(), v, t, from, in)
	case *ssa.Defer:
		e.call(nil, in.Common(), v, t, from, in)
	case *ssa.ChangeType:
		e.addVal(in, t, from)
	case *ssa.Convert:
		e.addVal(in, t, from)
	case *ssa.MultiConvert:
		e.addVal(in, t, from)
	case *ssa.MakeInterface:
		e.addVal(in, t, from)
	case *ssa.ChangeInterface:
		e.addVal(in, t, from)
	case *ssa.TypeAssert:
		if in.CommaOk {
			e.extract(in, 0, t, from)
		} else {
			e.addVal(in, t, from)
		}
	case *ssa.Phi:
		e.addVal(in, t, from)
	case *ssa.Slice:
		if in.X == v {
			e.slice(in, t, from)
		}
	case *ssa.SliceToArrayPointer:
		if n, ok := arrayLenOfPtr(in.Type()); ok {
			e.report(sinkArray, n, true, in, valuePos(in), t, from, "")
		}
	case *ssa.BinOp:
		if in.Op == token.ADD && isString(in.Type()) {
			e.addVal(in, e.inexact(t), from)
		}
	case *ssa.Return:
		for i, r := range in.Results {
			if r == v {
				e.addRet(in.Parent(), i, t, from)
			}
		}
	case *ssa.MakeClosure:
		if fn, ok := in.Fn.(*ssa.Function); ok {
			for i, b := range in.Bindings {
				if b == v && i < len(fn.FreeVars) {
					e.addVal(fn.FreeVars[i], t, from)
				}
			}
		}
	}
}

func (e *engine) processCell(p ssa.Value) {
	ts := e.cell[p][e.cellDone[p]:]
	e.cellDone[p] = len(e.cell[p])
	refs := p.Referrers()
	if refs == nil {
		return
	}
	for _, instr := range *refs {
		for _, t := range ts {
			from := step{p, t}
			switch in := instr.(type) {
			case *ssa.UnOp:
				if in.Op == token.MUL && in.X == p {
					e.addVal(in, t, from)
				}
			case *ssa.Phi:
				e.addCell(in, t, from)
			case *ssa.Call:
				c := in.Common()
				if fn := c.StaticCallee(); e.analyzed(fn) && !c.IsInvoke() && len(fn.Params) == len(c.Args) {
					for i, a := range c.Args {
						if a == p {
							e.addCell(fn.Params[i], t, from)
						}
					}
				}
			case *ssa.MakeClosure:
				if fn, ok := in.Fn.(*ssa.Function); ok {
					for i, b := range in.Bindings {
						if b == p && i < len(fn.FreeVars) {
							e.addCell(fn.FreeVars[i], t, from)
						}
					}
				}
			}
		}
	}
}

func (e *engine) store(in *ssa.Store, t *taint, from step) {
	switch a := in.Addr.(type) {
	case *ssa.FieldAddr:
		fv := fieldOfPtr(a.X.Type(), a.Field)
		if fv == nil {
			return
		}
		pos := a.Pos()
		if !pos.IsValid() {
			pos = in.Pos()
		}
		e.fieldSinks(a, fv, in, pos, t, from)
		e.addField(fv, t, a, from)
	case *ssa.IndexAddr:
		// Element of a slice or array (e.g. [][]byte): not tracked.
	default:
		e.addCell(in.Addr, t, from)
	}
}

func (e *engine) addField(fv *types.Var, t *taint, at *ssa.FieldAddr, from step) {
	for _, x := range e.field[fv] {
		if x == t {
			return
		}
	}
	if len(e.field[fv]) >= maxTaintsPerValue {
		return
	}
	e.field[fv] = append(e.field[fv], t)
	e.pred[step{at, t}] = from
	via := step{at, t}
	for _, u := range e.fieldUses[fv] {
		switch u := u.(type) {
		case *ssa.FieldAddr:
			if refs := u.Referrers(); refs != nil {
				for _, r := range *refs {
					if load, ok := r.(*ssa.UnOp); ok && load.Op == token.MUL {
						e.addVal(load, t, via)
					}
				}
			}
		case *ssa.Field:
			e.addVal(u, t, via)
		}
	}
}

func (e *engine) call(result *ssa.Call, c *ssa.CallCommon, v ssa.Value, t *taint, from step, instr ssa.Instruction) {
	if b, ok := c.Value.(*ssa.Builtin); ok {
		switch b.Name() {
		case "len":
			if result != nil {
				e.lenSinks(result, v, t, from)
			}
		case "copy":
			if len(c.Args) == 2 && c.Args[1] == v {
				if n, ok := constLen(c.Args[0]); ok {
					e.report(sinkCopy, n, false, instr, instr.Pos(), t, from, "")
				}
			}
		case "append":
			if result != nil {
				e.addVal(result, e.inexact(t), from)
			}
		case "ssa:wrapnilchk":
			if result != nil {
				e.addVal(result, t, from)
			}
		}
		return
	}

	if fn := c.StaticCallee(); e.analyzed(fn) && !c.IsInvoke() {
		if len(fn.Params) == len(c.Args) {
			for i, a := range c.Args {
				if a == v {
					e.addVal(fn.Params[i], t, from)
				}
			}
		}
		return
	}

	key := calleeKey(c)
	if tr, ok := transfers[key]; ok && result != nil && tr.arg < len(c.Args) && c.Args[tr.arg] == v {
		nt := t
		if tr.enc != nil {
			nt = e.encode(t, *tr.enc)
		}
		e.addVal(result, nt, from)
	}
	s, ok := callSinks[key]
	if !ok {
		s, ok = callSinks[receiverKey(c)]
	}
	if ok && s.arg < len(c.Args) && c.Args[s.arg] == v {
		e.report(s.kind, int64(s.limit), false, instr, instr.Pos(), t, from, s.detail)
	}
}

// receiverKey names a static method call by the receiver's type at the call
// site. Promoted methods are declared on the embedded type (net.UDPConn.Write is
// really net.conn.Write), so the callee's own key would miss them.
func receiverKey(c *ssa.CallCommon) string {
	fn := c.StaticCallee()
	if fn == nil || c.IsInvoke() || fn.Signature.Recv() == nil || len(c.Args) == 0 {
		return ""
	}
	// The builder passes &x.embedded as the receiver; walk back to x.
	recv := c.Args[0]
	for {
		fa, ok := recv.(*ssa.FieldAddr)
		if !ok {
			break
		}
		if fv := fieldOfPtr(fa.X.Type(), fa.Field); fv == nil || !fv.Embedded() {
			break
		}
		recv = fa.X
	}
	t := recv.Type()
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return ""
	}
	return rules.NormalizePath(named.Obj().Pkg().Path()) + "." + named.Obj().Name() + "." + fn.Name()
}

func (e *engine) addRet(fn *ssa.Function, i int, t *taint, from step) {
	if e.ret[fn] == nil {
		e.ret[fn] = map[int][]*taint{}
	}
	for _, x := range e.ret[fn][i] {
		if x == t {
			return
		}
	}
	e.ret[fn][i] = append(e.ret[fn][i], t)
	single := fn.Signature.Results().Len() == 1
	for _, call := range e.callers[fn] {
		if single {
			e.addVal(call, t, from)
		} else {
			e.extract(call, i, t, from)
		}
	}
}

func (e *engine) extract(tuple ssa.Value, index int, t *taint, from step) {
	refs := tuple.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		if ex, ok := r.(*ssa.Extract); ok && ex.Index == index {
			e.addVal(ex, t, from)
		}
	}
}

func (e *engine) slice(in *ssa.Slice, t *taint, from step) {
	lo, loConst := constInt(in.Low)
	hi, hiConst := constInt(in.High)
	switch {
	case hiConst:
		e.report(sinkSlice, hi, false, in, in.Pos(), t, from, sliceExpr(in))
		return // the result is no longer the crypto object
	case loConst && lo > 0:
		if containsInt(t.classical, int(lo)) {
			e.report(sinkOffset, lo, true, in, in.Pos(), t, from, sliceExpr(in))
		}
		return
	case in.Low == nil && in.High == nil:
		e.addVal(in, t, from)
	default:
		e.addVal(in, e.inexact(t), from)
	}
}

func sliceExpr(in *ssa.Slice) string {
	b := func(v ssa.Value) string {
		if v == nil {
			return ""
		}
		if n, ok := constInt(v); ok {
			return strconv.FormatInt(n, 10)
		}
		return "i"
	}
	return "[" + b(in.Low) + ":" + b(in.High) + "]"
}

// lenSinks inspects uses of len(x) for a tainted x.
func (e *engine) lenSinks(lenCall *ssa.Call, x ssa.Value, t *taint, from step) {
	refs := lenCall.Referrers()
	if refs == nil {
		return
	}
	multiByte := lenShifted(x)
	for _, r := range *refs {
		switch r := r.(type) {
		case *ssa.BinOp:
			op := r.Op
			var c int64
			var ok bool
			switch {
			case r.X == lenCall:
				c, ok = constInt(r.Y)
			case r.Y == lenCall:
				c, ok = constInt(r.X)
				op = flip(op)
			}
			if !ok || c <= 0 { // len(x) == 0 is an emptiness check, not a size assumption
				continue
			}
			expr := fmt.Sprintf("len %s %d", op, c)
			switch op {
			case token.EQL, token.NEQ:
				e.report(sinkLenExact, c, true, r, r.Pos(), t, from, expr)
			case token.GTR:
				e.report(sinkLenMax, c, false, r, r.Pos(), t, from, expr)
			case token.GEQ:
				e.report(sinkLenMax, c-1, false, r, r.Pos(), t, from, expr)
			}
		case *ssa.Convert:
			if multiByte {
				continue // byte(len(x)) is the low byte of a wider length field
			}
			if b, ok := r.Type().Underlying().(*types.Basic); ok {
				if max := intMax(b.Kind()); max > 0 {
					e.report(sinkLenPrefix, max, false, r, r.Pos(), t, from, b.Name())
				}
			}
		}
	}
}

// lenShifted reports whether some len(x) is shifted right by 8 or more, as in a
// big-endian length field: b[0] = byte(len(x) >> 8); b[1] = byte(len(x)).
func lenShifted(x ssa.Value) bool {
	refs := x.Referrers()
	if refs == nil {
		return false
	}
	for _, r := range *refs {
		call, ok := r.(*ssa.Call)
		if !ok {
			continue
		}
		if b, ok := call.Common().Value.(*ssa.Builtin); !ok || b.Name() != "len" {
			continue
		}
		lrefs := call.Referrers()
		if lrefs == nil {
			continue
		}
		for _, u := range *lrefs {
			if op, ok := u.(*ssa.BinOp); ok && op.Op == token.SHR && op.X == call {
				if n, ok := constInt(op.Y); ok && n >= 8 {
					return true
				}
			}
		}
	}
	return false
}

func flip(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GTR
	case token.GTR:
		return token.LSS
	case token.LEQ:
		return token.GEQ
	case token.GEQ:
		return token.LEQ
	}
	return op
}

func intMax(k types.BasicKind) int64 {
	switch k {
	case types.Uint8:
		return 255
	case types.Int8:
		return 127
	case types.Uint16:
		return 65535
	case types.Int16:
		return 32767
	}
	return 0
}

var (
	reSize   = regexp.MustCompile(`\bsize:(\d+)`)
	reColumn = regexp.MustCompile(`(?i)\b(var)?(char|binary)\((\d+)\)`)
	reLen    = regexp.MustCompile(`\blen=(\d+)`)
	reMax    = regexp.MustCompile(`\bmax=(\d+)`)
)

// fieldSinks checks a store into a struct field against the field's declared limits.
func (e *engine) fieldSinks(a *ssa.FieldAddr, fv *types.Var, store *ssa.Store, pos token.Pos, t *taint, from step) {
	ptr, _ := a.X.Type().Underlying().(*types.Pointer)
	if ptr == nil {
		return
	}
	if named, ok := types.Unalias(ptr.Elem()).(*types.Named); ok && named.Obj().Pkg() != nil {
		key := rules.NormalizePath(named.Obj().Pkg().Path()) + "." + named.Obj().Name() + "." + fv.Name()
		if s, ok := fieldSinks[key]; ok {
			e.report(sinkCookie, int64(s.limit), false, store, pos, t, from, s.detail)
		}
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok {
		return
	}
	tag := reflect.StructTag(st.Tag(a.Field))
	for _, k := range []string{"gorm", "sql", "xorm", "pg", "bun", "db"} {
		v := tag.Get(k)
		if v == "" {
			continue
		}
		detail := fmt.Sprintf("%s:%q", k, v)
		if m := reSize.FindStringSubmatch(v); m != nil {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			e.report(sinkColumn, n, false, store, pos, t, from, detail)
		}
		if m := reColumn.FindStringSubmatch(v); m != nil {
			n, _ := strconv.ParseInt(m[3], 10, 64)
			e.report(sinkColumn, n, strings.EqualFold(m[2], "binary") && m[1] == "", store, pos, t, from, detail)
		}
	}
	for _, k := range []string{"validate", "binding"} {
		v := tag.Get(k)
		if v == "" {
			continue
		}
		detail := fmt.Sprintf("%s:%q", k, v)
		if m := reLen.FindStringSubmatch(v); m != nil {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			e.report(sinkValidate, n, true, store, pos, t, from, detail)
		}
		if m := reMax.FindStringSubmatch(v); m != nil {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			e.report(sinkValidate, n, false, store, pos, t, from, detail)
		}
	}
}

// report records an impact if the post-quantum size violates the sink's limit.
func (e *engine) report(kind sinkKind, limit int64, exactLimit bool, instr ssa.Instruction, pos token.Pos,
	t *taint, from step, detail string) {
	lim := int(limit)
	var breaks bool
	if exactLimit && t.exact {
		breaks = t.size != lim
	} else {
		breaks = t.size > lim
	}
	if !breaks || !classicalPasses(t, lim, exactLimit) {
		return
	}
	key := impactKey{pos, kind, t.src}
	if _, dup := e.impacts[key]; dup {
		return
	}
	fn := instr.Parent()
	info := sinkInfo[kind]
	e.impacts[key] = &Impact{
		RuleID:     info.id,
		Severity:   finding.High,
		Sink:       e.position(pos, fn),
		SinkFunc:   funcLabel(fn),
		Assumption: assumption(kind, lim, detail),
		Detail:     detail,
		Limit:      lim,
		ExactLimit: exactLimit,
		Source:     e.position(t.src.call.Pos(), t.src.fn),
		SourceFunc: funcLabel(t.src.fn),
		Symbol:     t.src.symbol,
		Asset:      t.src.spec.asset,
		Classical:  t.classical,
		Target:     t.src.target,
		Size:       t.size,
		SizeExact:  t.exact,
		Encoding:   t.enc,
		HardCoded:  containsInt(t.classical, lim),
		Path:       e.path(from),
		Fix:        info.fix,
	}
}

// classicalPasses reports whether some classical size of the asset satisfies
// the sink's limit. When none does, the classical program would already fail
// at the sink, so the flow is infeasible (typically a field-insensitive merge,
// such as a generic Body []byte shared by several algorithms) or a bug that
// predates the migration; either way it is not a post-quantum impact.
func classicalPasses(t *taint, lim int, exactLimit bool) bool {
	if len(t.classical) == 0 {
		return true
	}
	for _, c := range t.classical {
		if exactLimit && t.exact {
			if c == lim {
				return true
			}
		} else if c <= lim {
			return true
		}
	}
	return false
}

// path reconstructs the source positions a fact passed through.
func (e *engine) path(s step) []finding.Position {
	var rev []finding.Position
	for i := 0; s.v != nil && i < 200; i++ {
		var fn *ssa.Function
		if instr, ok := s.v.(ssa.Instruction); ok {
			fn = instr.Parent()
		}
		if p := s.v.Pos(); p.IsValid() {
			rev = append(rev, e.position(p, fn))
		}
		s = e.pred[s]
	}
	var out []finding.Position
	for i := len(rev) - 1; i >= 0; i-- {
		p := rev[i]
		if n := len(out); n > 0 && out[n-1].File == p.File && out[n-1].Line == p.Line {
			continue
		}
		out = append(out, p)
	}
	return out
}

func funcLabel(fn *ssa.Function) string {
	if fn == nil {
		return ""
	}
	if recv := fn.Signature.Recv(); recv != nil {
		return "(" + types.TypeString(recv.Type(), func(*types.Package) string { return "" }) + ")." + fn.Name()
	}
	return fn.Name()
}

// valuePos returns v's position or, for instructions the builder leaves without
// one (such as the slice-to-array conversion [N]byte(s)), the first position
// among its uses.
func valuePos(v ssa.Value) token.Pos {
	if p := v.Pos(); p.IsValid() {
		return p
	}
	if refs := v.Referrers(); refs != nil {
		for _, r := range *refs {
			if p := r.Pos(); p.IsValid() {
				return p
			}
		}
	}
	return token.NoPos
}

func constInt(v ssa.Value) (int64, bool) {
	c, ok := v.(*ssa.Const)
	if !ok || c.Value == nil || c.Value.Kind() != constant.Int {
		return 0, false
	}
	return constant.Int64Val(c.Value)
}

// constLen returns the statically known length of a copy destination.
func constLen(dst ssa.Value) (int64, bool) {
	switch d := dst.(type) {
	case *ssa.MakeSlice:
		return constInt(d.Len)
	case *ssa.Slice:
		var lo int64
		if d.Low != nil {
			l, ok := constInt(d.Low)
			if !ok {
				return 0, false
			}
			lo = l
		}
		if d.High != nil {
			h, ok := constInt(d.High)
			if !ok {
				return 0, false
			}
			return h - lo, true
		}
		if n, ok := arrayLenOfPtr(d.X.Type()); ok {
			return n - lo, true
		}
		// make([]byte, N) is often lowered to a slice of a new [N]byte, and the
		// destination may slice that again (buf[32:]).
		if n, ok := constLen(d.X); ok {
			return n - lo, true
		}
	}
	return 0, false
}

func arrayLenOfPtr(t types.Type) (int64, bool) {
	p, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return 0, false
	}
	a, ok := p.Elem().Underlying().(*types.Array)
	if !ok {
		return 0, false
	}
	return a.Len(), true
}

func fieldOfPtr(t types.Type, i int) *types.Var {
	p, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return nil
	}
	st, ok := p.Elem().Underlying().(*types.Struct)
	if !ok || i >= st.NumFields() {
		return nil
	}
	return st.Field(i)
}

func isString(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}
