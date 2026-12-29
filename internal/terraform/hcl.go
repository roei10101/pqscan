package terraform

import (
	"regexp"
	"strings"
)

// resource is one resource block of a Terraform file.
type resource struct {
	kind string // e.g. "aws_kms_key"
	// attrs holds the arguments by name. Arguments of nested blocks are
	// prefixed with the block type: "version_template.algorithm".
	attrs map[string]attr
}

// attr is an argument as written. An argument that is set but not literal
// (a variable, a condition) has no value.
type attr struct {
	value  string
	offset int
}

// block is an open block while the file is read. res is nil outside a
// resource.
type block struct {
	res    *resource
	prefix string
}

// parse returns the resources in src. It understands as much HCL as is
// needed to tell which block an argument belongs to: comments, strings with
// interpolation, heredocs and nested brackets. Input that is not valid HCL
// yields fewer resources, never an error.
func parse(src string) []*resource {
	var out []*resource
	stack := []block{{}}
	for i := 0; i < len(src); {
		if j := skipComment(src, i); j > i {
			i = j
			continue
		}
		c := src[i]
		switch {
		case c == '}':
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			i++
		case isIdent(c):
			start := i
			for i < len(src) && isIdent(src[i]) {
				i++
			}
			name := src[start:i]
			i = skipBlank(src, i)
			top := stack[len(stack)-1]
			if i < len(src) && src[i] == '=' {
				begin := skipBlank(src, i+1)
				i = skipExpr(src, begin)
				if top.res != nil {
					top.res.set(top.prefix+name, attr{literal(src[begin:i]), start})
				}
				continue
			}
			labels, open := header(src, i)
			if open < 0 {
				continue
			}
			i = open + 1
			switch {
			case len(stack) == 1 && name == "resource" && len(labels) == 2:
				r := &resource{kind: labels[0], attrs: map[string]attr{}}
				out = append(out, r)
				stack = append(stack, block{res: r})
			case top.res != nil:
				stack = append(stack, block{top.res, top.prefix + name + "."})
			default:
				stack = append(stack, block{})
			}
		case c == '"':
			i = skipString(src, i)
		default:
			i++
		}
	}
	return out
}

// set keeps the first value of a repeated nested block.
func (r *resource) set(name string, a attr) {
	if _, ok := r.attrs[name]; !ok {
		r.attrs[name] = a
	}
}

var headerRE = regexp.MustCompile(`^(?:[ \t]*(?:"[^"\n]*"|[A-Za-z_][\w-]*))*[ \t]*\{`)

// header reads the labels and the opening brace of a block whose type ends
// at i. open is -1 when no block starts here.
func header(src string, i int) (labels []string, open int) {
	line := src[i:]
	if n := strings.IndexByte(line, '\n'); n >= 0 {
		line = line[:n]
	}
	m := headerRE.FindString(line)
	if m == "" {
		return nil, -1
	}
	for _, l := range strings.Fields(strings.TrimSuffix(m, "{")) {
		labels = append(labels, strings.Trim(l, `"`))
	}
	return labels, i + len(m) - 1
}

// skipExpr returns the offset just after the expression that starts at i: at
// the end of the line, or at the closing brace of a one-line block. Line
// breaks inside brackets do not end an expression.
func skipExpr(src string, i int) int {
	depth := 0
	for i < len(src) {
		if j := skipComment(src, i); j > i {
			if depth == 0 {
				return i
			}
			i = j
			continue
		}
		switch src[i] {
		case '"':
			i = skipString(src, i)
			continue
		case '<':
			if j := skipHeredoc(src, i); j > i {
				i = j
				continue
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case '\n':
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return i
}

// skipComment returns the offset after a comment that starts at i, or i. The
// line break after a line comment is left in place, as it ends an argument.
func skipComment(src string, i int) int {
	rest := src[i:]
	switch {
	case strings.HasPrefix(rest, "#"), strings.HasPrefix(rest, "//"):
		if n := strings.IndexByte(rest, '\n'); n >= 0 {
			return i + n
		}
		return len(src)
	case strings.HasPrefix(rest, "/*"):
		if n := strings.Index(rest[2:], "*/"); n >= 0 {
			return i + n + 4
		}
		return len(src)
	}
	return i
}

// skipString returns the offset after the quoted string that starts at i.
// Interpolations may hold quotes of their own: "${var.keys["signing"]}". An
// unterminated string ends with its line.
func skipString(src string, i int) int {
	depth := 0 // open braces of the interpolation
	for i++; i < len(src); i++ {
		switch src[i] {
		case '\\':
			i++
		case '\n':
			return i
		case '{':
			if depth > 0 || src[i-1] == '$' || src[i-1] == '%' {
				depth++
			}
		case '}':
			if depth > 0 {
				depth--
			}
		case '"':
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(src)
}

var heredocRE = regexp.MustCompile(`^<<-?([A-Za-z_][\w-]*)[ \t\r]*\n`)

// skipHeredoc returns the offset after the heredoc that starts at i, or i.
func skipHeredoc(src string, i int) int {
	if !strings.HasPrefix(src[i:], "<<") {
		return i
	}
	m := heredocRE.FindStringSubmatch(src[i:])
	if m == nil {
		return i
	}
	for pos := i + len(m[0]); pos < len(src); {
		line, next := src[pos:], len(src)
		if n := strings.IndexByte(line, '\n'); n >= 0 {
			line, next = line[:n], pos+n+1
		}
		if strings.TrimSpace(line) == m[1] {
			return pos + len(line)
		}
		pos = next
	}
	return len(src)
}

var literalRE = regexp.MustCompile(`^(?:"([^"\\$%]*)"|(\d+))$`)

// literal returns the value of a plain string or number, or "".
func literal(expr string) string {
	m := literalRE.FindStringSubmatch(strings.TrimSpace(expr))
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

func skipBlank(src string, i int) int {
	for i < len(src) && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	return i
}

func isIdent(c byte) bool {
	return c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
