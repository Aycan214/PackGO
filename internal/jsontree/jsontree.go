// Package jsontree reads JSON into a tree that remembers the line of every
// value, so a finding can point at the exact place in package.json or a lock
// file. Lenient mode also accepts comments and trailing commas (tsconfig.json,
// bun.lock, .eslintrc).
//
// The files come from projects nobody has checked, so depth and size are
// limited and a repeated key is kept as written: the last one wins on lookup,
// as in JavaScript.
package jsontree

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Kind is the type of a value.
type Kind uint8

const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

// Node is one JSON value.
type Node struct {
	Kind Kind
	Line int // 1-based
	// Start and End are the byte offsets of the value in the input.
	Start, End int
	Str        string // the text of a string or number
	True       bool
	Members    []Member // of an object, in order
	Items      []*Node  // of an array
	index      map[string]int
}

// Member is one key of an object.
type Member struct {
	Key   string
	Line  int // of the key
	Start int // offset of the key's opening quote
	Value *Node
}

const maxDepth = 512

type parser struct {
	src     string
	pos     int
	line    int
	lenient bool
}

// Parse reads strict JSON.
func Parse(data []byte) (*Node, error) { return parse(data, false) }

// ParseLenient reads JSON with comments and trailing commas.
func ParseLenient(data []byte) (*Node, error) { return parse(data, true) }

func parse(data []byte, lenient bool) (*Node, error) {
	src := string(data)
	p := &parser{src: src, line: 1, lenient: lenient}
	if strings.HasPrefix(src, "\ufeff") {
		p.pos = len("\ufeff")
	}
	if err := p.space(); err != nil {
		return nil, err
	}
	n, err := p.value(0)
	if err != nil {
		return nil, err
	}
	if err := p.space(); err != nil {
		return nil, err
	}
	if p.pos != len(p.src) {
		return nil, p.errorf("unexpected text after the value")
	}
	return n, nil
}

func (p *parser) errorf(format string, a ...any) error {
	return fmt.Errorf("line %d: %s", p.line, fmt.Sprintf(format, a...))
}

func (p *parser) space() error {
	for p.pos < len(p.src) {
		switch c := p.src[p.pos]; {
		case c == '\n':
			p.line++
			p.pos++
		case c == ' ' || c == '\t' || c == '\r':
			p.pos++
		case c == '/' && p.lenient && p.pos+1 < len(p.src) && p.src[p.pos+1] == '/':
			i := strings.IndexByte(p.src[p.pos:], '\n')
			if i < 0 {
				p.pos = len(p.src)
				return nil
			}
			p.pos += i
		case c == '/' && p.lenient && p.pos+1 < len(p.src) && p.src[p.pos+1] == '*':
			i := strings.Index(p.src[p.pos+2:], "*/")
			if i < 0 {
				return p.errorf("comment is never closed")
			}
			p.line += strings.Count(p.src[p.pos:p.pos+2+i], "\n")
			p.pos += i + 4
		default:
			return nil
		}
	}
	return nil
}

func (p *parser) value(depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, p.errorf("nested too deeply")
	}
	if p.pos >= len(p.src) {
		return nil, p.errorf("unexpected end of file")
	}
	n := &Node{Line: p.line, Start: p.pos}
	var err error
	switch c := p.src[p.pos]; {
	case c == '{':
		n.Kind = Object
		err = p.object(n, depth)
	case c == '[':
		n.Kind = Array
		err = p.array(n, depth)
	case c == '"':
		n.Kind = String
		n.Str, err = p.str()
	case c == '-' || (c >= '0' && c <= '9'):
		n.Kind = Number
		n.Str, err = p.number()
	default:
		switch rest := p.src[p.pos:]; {
		case strings.HasPrefix(rest, "true"):
			n.Kind, n.True, p.pos = Bool, true, p.pos+4
		case strings.HasPrefix(rest, "false"):
			n.Kind, p.pos = Bool, p.pos+5
		case strings.HasPrefix(rest, "null"):
			p.pos += 4
		default:
			r, _ := utf8.DecodeRuneInString(rest)
			return nil, p.errorf("unexpected %q", r)
		}
	}
	n.End = p.pos
	return n, err
}

func (p *parser) object(n *Node, depth int) error {
	p.pos++
	for first := true; ; first = false {
		if err := p.space(); err != nil {
			return err
		}
		if p.pos >= len(p.src) {
			return p.errorf("object is never closed")
		}
		if p.src[p.pos] == '}' && (first || p.lenient || !p.afterComma()) {
			p.pos++
			return nil
		}
		if p.src[p.pos] != '"' {
			return p.errorf("expected a key in quotes")
		}
		m := Member{Line: p.line, Start: p.pos}
		var err error
		if m.Key, err = p.str(); err != nil {
			return err
		}
		if err := p.space(); err != nil {
			return err
		}
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return p.errorf("expected ':' after the key %q", m.Key)
		}
		p.pos++
		if err := p.space(); err != nil {
			return err
		}
		if m.Value, err = p.value(depth + 1); err != nil {
			return err
		}
		n.Members = append(n.Members, m)
		more, err := p.comma('}')
		if err != nil || !more {
			return err
		}
	}
}

func (p *parser) array(n *Node, depth int) error {
	p.pos++
	for first := true; ; first = false {
		if err := p.space(); err != nil {
			return err
		}
		if p.pos >= len(p.src) {
			return p.errorf("array is never closed")
		}
		if p.src[p.pos] == ']' && (first || p.lenient || !p.afterComma()) {
			p.pos++
			return nil
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return err
		}
		n.Items = append(n.Items, v)
		more, err := p.comma(']')
		if err != nil || !more {
			return err
		}
	}
}

// afterComma reports whether the last character that isn't space is a comma.
func (p *parser) afterComma() bool {
	return strings.HasSuffix(strings.TrimRight(p.src[:p.pos], " \t\r\n"), ",")
}

// comma reads what follows a member: a comma (more is true) or the end.
func (p *parser) comma(end byte) (more bool, err error) {
	if err := p.space(); err != nil {
		return false, err
	}
	switch {
	case p.pos >= len(p.src):
		return false, p.errorf("unexpected end of file")
	case p.src[p.pos] == ',':
		p.pos++
		return true, nil
	case p.src[p.pos] == end:
		p.pos++
		return false, nil
	}
	r, _ := utf8.DecodeRuneInString(p.src[p.pos:])
	return false, p.errorf("expected ',' or %q, found %q", end, r)
}

func (p *parser) number() (string, error) {
	i := p.pos
	for p.pos < len(p.src) && strings.IndexByte("+-.eE0123456789", p.src[p.pos]) >= 0 {
		p.pos++
	}
	s := p.src[i:p.pos]
	if _, err := strconv.ParseFloat(s, 64); err != nil && !errors.Is(err, strconv.ErrRange) {
		return "", p.errorf("bad number %q", s)
	}
	return s, nil
}

func (p *parser) str() (string, error) {
	p.pos++ // the opening quote
	start := p.pos
	for i := p.pos; i < len(p.src); i++ {
		switch c := p.src[i]; {
		case c == '"': // nothing to unescape
			p.pos = i + 1
			return p.src[start:i], nil
		case c == '\\':
			return p.escaped(start)
		case c < ' ' && !(c == '\t' && p.lenient):
			return "", p.errorf("control character in a string")
		}
	}
	return "", p.errorf("string is never closed")
}

func (p *parser) escaped(start int) (string, error) {
	var b strings.Builder
	i := start
	hex := func(at int) (rune, bool) {
		if at+4 > len(p.src) {
			return 0, false
		}
		v, err := strconv.ParseUint(p.src[at:at+4], 16, 32)
		return rune(v), err == nil
	}
	for i < len(p.src) {
		c := p.src[i]
		switch {
		case c == '"':
			p.pos = i + 1
			return b.String(), nil
		case c < ' ' && !(c == '\t' && p.lenient):
			return "", p.errorf("control character in a string")
		case c != '\\':
			b.WriteByte(c)
			i++
			continue
		}
		if i+1 >= len(p.src) {
			break
		}
		i += 2
		switch e := p.src[i-1]; e {
		case '"', '\\', '/':
			b.WriteByte(e)
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'u':
			r, ok := hex(i)
			if !ok {
				return "", p.errorf("bad \\u escape")
			}
			i += 4
			if utf16.IsSurrogate(r) {
				low, ok := rune(0), false
				if strings.HasPrefix(p.src[i:], `\u`) {
					low, ok = hex(i + 2)
				}
				if dec := utf16.DecodeRune(r, low); ok && dec != utf8.RuneError {
					r = dec
					i += 6
				} else {
					r = utf8.RuneError
				}
			}
			b.WriteRune(r)
		default:
			return "", p.errorf("bad escape \\%c", e)
		}
	}
	return "", p.errorf("string is never closed")
}

// Get returns the value of a key, or nil. It works on nil and on values that
// are not objects, so lookups can be chained.
func (n *Node) Get(key string) *Node {
	if m := n.Member(key); m != nil {
		return m.Value
	}
	return nil
}

// Member returns the last member with this key, or nil.
func (n *Node) Member(key string) *Member {
	if n == nil || n.Kind != Object {
		return nil
	}
	if len(n.Members) > 16 {
		if n.index == nil {
			n.index = make(map[string]int, len(n.Members))
			for i, m := range n.Members {
				n.index[m.Key] = i
			}
		}
		if i, ok := n.index[key]; ok {
			return &n.Members[i]
		}
		return nil
	}
	for i := len(n.Members) - 1; i >= 0; i-- {
		if n.Members[i].Key == key {
			return &n.Members[i]
		}
	}
	return nil
}

// Text is the string value, or "" for anything else.
func (n *Node) Text() string {
	if n == nil || n.Kind != String {
		return ""
	}
	return n.Str
}

// IsTrue reports whether the value is the literal true.
func (n *Node) IsTrue() bool { return n != nil && n.Kind == Bool && n.True }

// IsObject reports whether the value is an object.
func (n *Node) IsObject() bool { return n != nil && n.Kind == Object }

// Entries returns the members of an object, or nothing.
func (n *Node) Entries() []Member {
	if n == nil {
		return nil
	}
	return n.Members
}

// List returns the items of an array, or nothing.
func (n *Node) List() []*Node {
	if n == nil {
		return nil
	}
	return n.Items
}

// Strings returns the strings in an array; a single string counts as a list
// of one.
func (n *Node) Strings() []string {
	if n == nil {
		return nil
	}
	if n.Kind == String {
		return []string{n.Str}
	}
	var out []string
	for _, i := range n.Items {
		if i.Kind == String {
			out = append(out, i.Str)
		}
	}
	return out
}

// Walk calls f for every string in the tree, keys included.
func (n *Node) Walk(f func(s string, line int, key bool)) {
	if n == nil {
		return
	}
	switch n.Kind {
	case String:
		f(n.Str, n.Line, false)
	case Array:
		for _, i := range n.Items {
			i.Walk(f)
		}
	case Object:
		for _, m := range n.Members {
			f(m.Key, m.Line, true)
			m.Value.Walk(f)
		}
	}
}
