// Package yaml reads the part of YAML that infrastructure files are written
// in, and remembers where each value stands.
package yaml

import "strings"

// Entry is one scalar in a document: the value of a key, or one item of a
// list of scalars.
type Entry struct {
	// Parent joins the keys above this one with dots. List positions are left
	// out, so every item of spec.servers shares a parent.
	Parent string
	Key    string
	// Value is the literal value. It is empty when the value is not a literal:
	// an alias, a template expression, a flow mapping or a string with escapes.
	Value string
	// Line and Column locate the value, counted from 1.
	Line, Column int
	// Block is set for a literal block scalar ("key: |"). Its lines start at
	// Line and are stripped of Column-1 characters of indentation.
	Block bool
}

// Path returns the keys that lead to the value, joined with dots.
func (e Entry) Path() string {
	if e.Parent == "" {
		return e.Key
	}
	return e.Parent + "." + e.Key
}

// Document is one YAML document, in file order.
type Document []Entry

// Get returns the first entry at path.
func (d Document) Get(path string) (Entry, bool) {
	for _, e := range d {
		if e.Path() == path {
			return e, true
		}
	}
	return Entry{}, false
}

// frame is an open mapping key and the column it starts in.
type frame struct {
	indent int
	key    string
}

// parser reads block mappings and lists, one-line scalars, literal blocks and
// flow lists. It never fails. What it does not understand yields no entry or
// an entry without a value, so a Helm template is read as far as its literals
// go.
type parser struct {
	lines []string
	stack []frame
	doc   Document
	docs  []Document
}

// Parse returns the documents in src that hold at least one value.
func Parse(src string) []Document {
	p := &parser{lines: strings.Split(src, "\n")}
	for i := range p.lines {
		p.lines[i] = strings.TrimSuffix(p.lines[i], "\r")
	}
	for i := 0; i < len(p.lines); {
		i = p.line(i)
	}
	p.endDocument()
	return p.docs
}

func (p *parser) endDocument() {
	if len(p.doc) > 0 {
		p.docs = append(p.docs, p.doc)
	}
	p.doc, p.stack = nil, nil
}

// line reads the line at index i and returns the index of the next one to
// read.
func (p *parser) line(i int) int {
	text := p.lines[i]
	if strings.HasPrefix(text, "---") || strings.HasPrefix(text, "...") {
		p.endDocument()
		return i + 1
	}
	at := indentOf(text)
	rest := text[at:]
	if rest == "" || rest[0] == '#' || strings.HasPrefix(rest, "{{") {
		return i + 1
	}

	dash := -1 // the column of the last list marker on the line
	for rest == "-" || strings.HasPrefix(rest, "- ") {
		// A list may start in the same column as the key that holds it, so
		// only deeper keys, those of the item before, are closed.
		p.close(at + 1)
		dash = at
		skip := 1 + indentOf(rest[1:])
		at += skip
		rest = rest[skip:]
	}
	if rest == "" || rest[0] == '#' {
		return i + 1
	}

	key, n := splitKey(rest)
	if n == 0 {
		if dash < 0 {
			return i + 1 // the continuation of a plain scalar
		}
		return p.scalar(i, at, dash)
	}
	p.close(at)
	p.stack = append(p.stack, frame{at, key})
	start := at + n
	start += indentOf(text[start:])
	return p.scalar(i, start, at)
}

// close drops the open keys that start at or after column indent.
func (p *parser) close(indent int) {
	for len(p.stack) > 0 && p.stack[len(p.stack)-1].indent >= indent {
		p.stack = p.stack[:len(p.stack)-1]
	}
}

// add records a value that starts at byte offset at of line i.
func (p *parser) add(i, at int, value string, block bool) {
	if len(p.stack) == 0 {
		return
	}
	keys := make([]string, len(p.stack))
	for j, f := range p.stack {
		keys[j] = f.key
	}
	last := len(keys) - 1
	p.doc = append(p.doc, Entry{
		Parent: strings.Join(keys[:last], "."), Key: keys[last],
		Value: value, Line: i + 1, Column: at + 1, Block: block,
	})
}

// scalar reads the value that starts at byte offset at of line i and belongs
// to a key or list marker in column indent. It returns the next line to read.
func (p *parser) scalar(i, at, indent int) int {
	v := p.lines[i][at:]
	if v == "" || v[0] == '#' {
		return i + 1 // a nested mapping or list follows
	}
	switch v[0] {
	case '|', '>':
		return p.blockScalar(i, indent, v[0] == '|')
	case '[':
		return p.flowList(i, at)
	case '"', '\'':
		value, _, ok := quoted(v)
		for next := i; !ok; {
			// The string goes on. Skip its lines, they are not keys.
			next++
			if next >= len(p.lines) {
				return i + 1 // never closed, so probably not a string
			}
			if strings.IndexByte(p.lines[next], v[0]) >= 0 {
				p.add(i, at, "", false)
				return next + 1
			}
		}
		p.add(i, at, value, false)
	default:
		p.add(i, at, plain(v), false)
	}
	return i + 1
}

// blockScalar reads the lines below a "|" or ">" header.
func (p *parser) blockScalar(i, indent int, literal bool) int {
	first, margin := 0, 0 // the first line with text and its indentation
	var text []string
	next := i + 1
	for ; next < len(p.lines); next++ {
		l := p.lines[next]
		n := indentOf(l)
		if n == len(l) {
			if margin > 0 {
				text = append(text, "")
			}
			continue
		}
		if n <= indent {
			break
		}
		if margin == 0 {
			first, margin = next, n
		}
		text = append(text, l[min(n, margin):])
	}
	if literal && margin > 0 {
		p.add(first, margin, strings.Join(text, "\n"), true)
	}
	return next
}

// flowList reads a list of scalars in brackets, on one line or several.
func (p *parser) flowList(i, at int) int {
	at++
	for line := i; line < len(p.lines); line, at = line+1, 0 {
		text := p.lines[line]
		for {
			at += indentOf(text[at:])
			if at < len(text) && text[at] == ',' {
				at++
				continue
			}
			if at >= len(text) || text[at] == '#' {
				break
			}
			if text[at] == ']' {
				return line + 1
			}
			value, n, ok := quoted(text[at:])
			if !ok {
				n = strings.IndexAny(text[at:], ",]")
				if n < 0 {
					n = len(text) - at
				}
				value = plain(text[at : at+n])
			}
			p.add(line, at, value, false)
			at += n
		}
	}
	return i + 1 // never closed
}

func indentOf(s string) int {
	return len(s) - len(strings.TrimLeft(s, " "))
}

// splitKey splits "key: value" and returns the key and the length of the key
// with its colon, or 0 when s does not start with a key.
func splitKey(s string) (string, int) {
	if key, n, ok := quoted(s); ok {
		if n < len(s) && s[n] == ':' && (n+1 == len(s) || s[n+1] == ' ') {
			return key, n + 1
		}
		return "", 0
	}
	if strings.ContainsRune(`"'[]{}|>&*!%@`, rune(s[0])) {
		return "", 0
	}
	n := strings.Index(s, ": ")
	if n < 0 {
		if !strings.HasSuffix(s, ":") {
			return "", 0
		}
		n = len(s) - 1
	}
	if strings.Contains(s[:n], " #") {
		return "", 0
	}
	return strings.TrimRight(s[:n], " "), n + 1
}

// quoted reads the quoted string at the start of s. n is its length with the
// quotes. A string with escapes is found but returned empty.
func quoted(s string) (value string, n int, ok bool) {
	if s == "" || s[0] != '"' && s[0] != '\'' {
		return "", 0, false
	}
	escaped := false
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '\\' && s[0] == '"':
			escaped = true
			i++
		case s[i] == s[0] && s[0] == '\'' && i+1 < len(s) && s[i+1] == '\'':
			escaped = true
			i++
		case s[i] == s[0]:
			if !escaped {
				value = literal(s[1:i])
			}
			return value, i + 1, true
		}
	}
	return "", 0, false
}

// plain returns the value of an unquoted scalar without its comment.
func plain(s string) string {
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsRune("&*!{", rune(s[0])) {
		return ""
	}
	return literal(s)
}

// literal drops values that a template fills in.
func literal(s string) string {
	if strings.Contains(s, "{{") {
		return ""
	}
	return s
}
