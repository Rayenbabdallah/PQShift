package suppress

import "testing"

func TestParse(t *testing.T) {
	src := []byte(`package p

func f() {
	a() //pqshift:ignore PQ-RSA-KEYGEN -- test key
	//pqshift:ignore -- legacy interop
	b()
	c() // pqshift:ignore PQ-IMPACT-*, PQ-WEAK-HASH
	d()
	s := "//pqshift:ignoreall" // not a directive: no word boundary
}
`)
	f := Parse(src)
	cases := []struct {
		line   int
		rule   string
		want   bool
		reason string
	}{
		{4, "PQ-RSA-KEYGEN", true, "test key"},
		{4, "PQ-RSA-SIGN", false, ""},
		{5, "PQ-ANY", true, "legacy interop"},
		{6, "PQ-ANY", true, "legacy interop"}, // the line after an own-line directive
		{7, "PQ-IMPACT-COPY", true, "suppressed by //pqshift:ignore"},
		{7, "PQ-WEAK-HASH", true, "suppressed by //pqshift:ignore"},
		{7, "PQ-WEAK-CIPHER", false, ""},
		{8, "PQ-IMPACT-COPY", false, ""}, // a trailing directive covers only its own line
		{9, "PQ-ANY", false, ""},
	}
	for _, c := range cases {
		got, reason := f.Match(c.line, c.rule)
		if got != c.want || reason != c.reason {
			t.Errorf("line %d %s = %v %q, want %v %q", c.line, c.rule, got, reason, c.want, c.reason)
		}
	}
}

func TestGoMod(t *testing.T) {
	f := Parse([]byte("module m\n\ngo 1.22 // pqshift:ignore PQ-GO-TLSMLKEM -- no TLS in production binaries\n"))
	if ok, reason := f.Match(3, "PQ-GO-TLSMLKEM"); !ok || reason != "no TLS in production binaries" {
		t.Errorf("go.mod directive = %v %q", ok, reason)
	}
}
