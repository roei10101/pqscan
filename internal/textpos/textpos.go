// Package textpos maps byte offsets in a file to human line and column
// numbers.
package textpos

import (
	"bytes"
	"sort"
	"strings"
	"unicode/utf8"
)

// Index answers position queries for one file. Build it once per file and
// reuse it for every match.
type Index struct {
	content []byte
	// starts holds the byte offset at which each line begins.
	starts []int
}

// New indexes content.
func New(content []byte) *Index {
	starts := []int{0}
	for i, b := range content {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return &Index{content: content, starts: starts}
}

// Pos returns the 1-based line and column of a byte offset. Columns count
// Unicode code points, matching the SARIF "unicodeCodePoints" column kind.
func (x *Index) Pos(offset int) (line, col int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(x.content) {
		offset = len(x.content)
	}
	i := sort.SearchInts(x.starts, offset+1) - 1
	return i + 1, utf8.RuneCount(x.content[x.starts[i]:offset]) + 1
}

// Line returns the text of a 1-based line without its line terminator, or ""
// if the line does not exist.
func (x *Index) Line(n int) string {
	if n < 1 || n > len(x.starts) {
		return ""
	}
	start := x.starts[n-1]
	end := len(x.content)
	if n < len(x.starts) {
		end = x.starts[n] - 1
	}
	return string(bytes.TrimSuffix(x.content[start:end], []byte("\r")))
}

// maxSnippet bounds snippet length so minified files cannot flood a report.
const maxSnippet = 160

// Snippet returns the trimmed text of a line, shortened to a readable length.
func (x *Index) Snippet(n int) string {
	s := strings.TrimSpace(x.Line(n))
	if utf8.RuneCountInString(s) <= maxSnippet {
		return s
	}
	r := []rune(s)
	return string(r[:maxSnippet-1]) + "…"
}
