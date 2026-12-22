// Package jsimports finds the packages that JavaScript and TypeScript code
// imports. It has a lexer of its own instead of a full parser: it never fails
// on new syntax, reads thousands of files per second and runs nothing.
package jsimports

import (
	"strings"
	"unicode/utf8"
)

type tokenKind uint8

const (
	tIdent tokenKind = iota
	tPunct
	tString
	tTemplate // a template literal, or its text before the first ${
	tNumber
	tRegex
)

type token struct {
	kind tokenKind
	text string // the value of strings, the name of identifiers
	line int
	// open: a template literal that has ${…} parts.
	open bool
}

type comment struct {
	text string
	line int
}

type lexer struct {
	src      string
	pos      int
	line     int
	tokens   []token
	comments []comment
	// braces holds, for every open ${ of a template, the depth of { in it.
	braces []int
	// long are the lines of template literals that take more than one.
	long []Lines
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= utf8.RuneSelf
}

func isIdent(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

func lex(src string, line int) *lexer {
	l := &lexer{src: src, line: line, tokens: make([]token, 0, len(src)/6)}
	if strings.HasPrefix(src, "#!") {
		if l.pos = strings.IndexByte(src, '\n'); l.pos < 0 {
			return l
		}
	}
	for l.pos < len(l.src) {
		l.next()
	}
	return l
}

func (l *lexer) emit(k tokenKind, text string, line int) {
	l.tokens = append(l.tokens, token{kind: k, text: text, line: line})
}

func (l *lexer) next() {
	c := l.src[l.pos]
	switch {
	case c == '\n':
		l.line++
		l.pos++
	case c == ' ' || c == '\t' || c == '\r':
		l.pos++
	case isIdentStart(c):
		i := l.pos
		for l.pos < len(l.src) && isIdent(l.src[l.pos]) {
			l.pos++
		}
		l.emit(tIdent, l.src[i:l.pos], l.line)
	case c >= '0' && c <= '9':
		for l.pos < len(l.src) && (isIdent(l.src[l.pos]) || l.src[l.pos] == '.') {
			l.pos++
		}
		l.emit(tNumber, "", l.line)
	case c == '"' || c == '\'':
		l.str(c)
	case c == '`':
		l.pos++
		l.template(l.pos-1, true)
	case c == '/':
		l.slash()
	case c == '{':
		if n := len(l.braces); n > 0 {
			l.braces[n-1]++
		}
		l.punct()
	case c == '}':
		if n := len(l.braces); n > 0 {
			if l.braces[n-1] == 0 { // the end of ${…}: back in the template
				l.braces = l.braces[:n-1]
				l.pos++
				l.template(l.pos-1, false)
				return
			}
			l.braces[n-1]--
		}
		l.punct()
	default:
		l.punct()
	}
}

func (l *lexer) punct() {
	l.emit(tPunct, l.src[l.pos:l.pos+1], l.line)
	l.pos++
}

// str reads a quoted string. A string can't contain a line break, so a quote
// that isn't closed on its line was not one: the ' in JSX text such as
// <p>Don't</p>.
func (l *lexer) str(quote byte) {
	start, line := l.pos, l.line
	if start > 0 && isIdent(l.src[start-1]) && len(l.tokens) > 0 {
		// Nor can a string follow a word directly, except in minified code
		// after a keyword: from"x". So the ' in it's is text too.
		if p := l.tokens[len(l.tokens)-1]; p.kind != tIdent || !(beforeRegex[p.text] || p.text == "from" || p.text == "import" || p.text == "as" || p.text == "get" || p.text == "set" || p.text == "static" || p.text == "async" || p.text == "export" || p.text == "const") {
			l.pos++
			return
		}
	}
	escaped := false
	for i := l.pos + 1; i < len(l.src); i++ {
		switch l.src[i] {
		case quote:
			l.pos = i + 1
			text := l.src[start+1 : i]
			if escaped {
				text = unescape(text)
			}
			l.emit(tString, text, line)
			return
		case '\\':
			escaped = true
			i++
			if i < len(l.src) && l.src[i] == '\r' && i+1 < len(l.src) && l.src[i+1] == '\n' {
				i++
			}
			if i < len(l.src) && l.src[i] == '\n' {
				l.line++
			}
		case '\n':
			l.line = line
			l.pos = start + 1
			return
		}
	}
	l.line = line
	l.pos = start + 1
}

// template reads the text of a template literal up to its end or to ${.
func (l *lexer) template(start int, first bool) {
	line := l.line
	i := l.pos
	for ; i < len(l.src); i++ {
		switch l.src[i] {
		case '\\':
			i++
			if i < len(l.src) && l.src[i] == '\n' {
				l.line++
			}
			continue
		case '\n':
			l.line++
			continue
		case '`':
			text := l.src[l.pos:i]
			l.pos = i + 1
			l.lines(line)
			if first {
				l.emit(tTemplate, unescape(text), line)
			}
			return
		case '$':
			if i+1 < len(l.src) && l.src[i+1] == '{' {
				if first {
					l.tokens = append(l.tokens, token{kind: tTemplate, text: unescape(l.src[l.pos:i]), line: line, open: true})
				}
				l.pos = i + 2
				l.lines(line)
				l.braces = append(l.braces, 0)
				return
			}
		}
	}
	// Never closed, so it was not a template: a backtick in JSX text or in a
	// regular expression this lexer took for a division.
	l.line = line
	l.pos = start + 1
}

func (l *lexer) lines(from int) {
	if l.line > from {
		l.long = append(l.long, Lines{from, l.line})
	}
}

var beforeRegex = map[string]bool{"return": true, "typeof": true, "case": true, "in": true, "of": true, "delete": true, "void": true, "throw": true, "new": true, "else": true, "do": true, "await": true, "yield": true, "instanceof": true, "default": true, "extends": true}

func (l *lexer) slash() {
	rest := l.src[l.pos:]
	switch {
	case strings.HasPrefix(rest, "//"):
		// Not in JSX text or attributes: http://… there follows a colon.
		end := strings.IndexByte(rest, '\n')
		if end < 0 {
			end = len(rest)
		}
		l.comments = append(l.comments, comment{rest[:end], l.line})
		l.pos += end
		return
	case strings.HasPrefix(rest, "/*"):
		end := strings.Index(rest[2:], "*/")
		if end < 0 {
			l.punct()
			return
		}
		text := rest[:end+4]
		l.comments = append(l.comments, comment{text, l.line})
		l.line += strings.Count(text, "\n")
		l.pos += len(text)
		return
	}
	if l.regexAllowed() {
		class := false
		for i := l.pos + 1; i < len(l.src); i++ {
			switch c := l.src[i]; {
			case c == '\n':
				l.punct()
				return
			case c == '\\':
				i++
			case c == '[':
				class = true
			case c == ']':
				class = false
			case c == '/' && !class:
				for i++; i < len(l.src) && isIdent(l.src[i]); i++ {
				}
				l.pos = i
				l.emit(tRegex, "", l.line)
				return
			}
		}
	}
	l.punct()
}

// regexAllowed decides whether a "/" starts a regular expression or divides.
func (l *lexer) regexAllowed() bool {
	if len(l.tokens) == 0 {
		return true
	}
	next := byte(0)
	if l.pos+1 < len(l.src) {
		next = l.src[l.pos+1]
	}
	switch p := l.tokens[len(l.tokens)-1]; p.kind {
	case tIdent:
		return beforeRegex[p.text]
	case tPunct:
		switch p.text {
		case ")", "]":
			return false
		case "<": // </div>
			return l.src[l.pos-1] != '<'
		case "}", "\"", "'":
			return next != '>' // <a b={c}/>
		}
		return true
	}
	return false
}

func unescape(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\r', '\n': // a line continuation
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
