// Package suppress reads //pqshift:ignore comments.
//
//	key, _ := rsa.GenerateKey(rand.Reader, 2048) //pqshift:ignore PQ-RSA-KEYGEN -- test fixture
//
//	//pqshift:ignore -- legacy interop, tracked in JIRA-123
//	sum := md5.Sum(data)
//
// A directive applies to its own line, or, when it is the only thing on its
// line, to the next line. With no rule IDs it suppresses every rule; a rule ID
// ending in "*" matches by prefix (PQ-IMPACT-*). Text after "--" is the
// justification. Directives work in .go files and in go.mod.
package suppress

import (
	"bufio"
	"bytes"
	"os"
	"regexp"
	"strings"
	"sync"
)

// directiveRE finds the directive in a line comment: "//pqshift:ignore" or "// pqshift:ignore".
var directiveRE = regexp.MustCompile(`//\s?pqshift:ignore\b(.*)$`)

type directive struct {
	rules  []string // empty: all rules
	reason string
}

func (d directive) matches(rule string) bool {
	if len(d.rules) == 0 {
		return true
	}
	for _, r := range d.rules {
		if r == rule || (strings.HasSuffix(r, "*") && strings.HasPrefix(rule, strings.TrimSuffix(r, "*"))) {
			return true
		}
	}
	return false
}

// File holds the directives of one file, by the line they apply to.
type File struct {
	lines map[int][]directive
}

// Parse reads the directives in src.
func Parse(src []byte) *File {
	f := &File{lines: map[int][]directive{}}
	sc := bufio.NewScanner(bytes.NewReader(src))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		m := directiveRE.FindStringSubmatchIndex(text)
		if m == nil {
			continue
		}
		d := parseArgs(text[m[2]:m[3]])
		f.lines[line] = append(f.lines[line], d)
		if strings.TrimSpace(text[:m[0]]) == "" { // a comment on its own line covers the next line too
			f.lines[line+1] = append(f.lines[line+1], d)
		}
	}
	return f
}

func parseArgs(s string) directive {
	var d directive
	ids, reason, _ := strings.Cut(s, "--")
	d.reason = strings.TrimSpace(reason)
	for _, id := range strings.FieldsFunc(ids, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		d.rules = append(d.rules, id)
	}
	return d
}

// Match reports whether rule is suppressed on line, and the justification.
func (f *File) Match(line int, rule string) (bool, string) {
	if f == nil {
		return false, ""
	}
	for _, d := range f.lines[line] {
		if d.matches(rule) {
			if d.reason == "" {
				return true, "suppressed by //pqshift:ignore"
			}
			return true, d.reason
		}
	}
	return false, ""
}

// Cache loads and parses files on demand. It is safe for concurrent use.
type Cache struct {
	mu    sync.Mutex
	files map[string]*File
}

// NewCache returns an empty cache.
func NewCache() *Cache { return &Cache{files: map[string]*File{}} }

// Match reports whether rule is suppressed at path:line.
func (c *Cache) Match(path string, line int, rule string) (bool, string) {
	c.mu.Lock()
	f, ok := c.files[path]
	if !ok {
		if src, err := os.ReadFile(path); err == nil && bytes.Contains(src, []byte("pqshift:ignore")) {
			f = Parse(src)
		}
		c.files[path] = f // nil when the file has no directives
	}
	c.mu.Unlock()
	return f.Match(line, rule)
}
