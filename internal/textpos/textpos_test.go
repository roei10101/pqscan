package textpos

import (
	"strings"
	"testing"
)

func TestPos(t *testing.T) {
	x := New([]byte("ab\ncdé f\n\nx"))
	for _, tc := range []struct {
		off, line, col int
	}{
		{0, 1, 1},
		{1, 1, 2},
		{3, 2, 1},
		{8, 2, 5}, // after the two-byte é the column counts runes, not bytes
		{10, 3, 1},
		{11, 4, 1},
		{-5, 1, 1},
		{999, 4, 2},
	} {
		line, col := x.Pos(tc.off)
		if line != tc.line || col != tc.col {
			t.Errorf("Pos(%d) = %d:%d, want %d:%d", tc.off, line, col, tc.line, tc.col)
		}
	}
}

func TestLine(t *testing.T) {
	x := New([]byte("first\r\nsecond\nlast"))
	for n, want := range map[int]string{0: "", 1: "first", 2: "second", 3: "last", 4: ""} {
		if got := x.Line(n); got != want {
			t.Errorf("Line(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestSnippetTruncates(t *testing.T) {
	x := New([]byte("   " + strings.Repeat("a", 500) + "   "))
	s := x.Snippet(1)
	if !strings.HasSuffix(s, "…") || len([]rune(s)) != maxSnippet {
		t.Errorf("snippet not truncated: %d runes", len([]rune(s)))
	}
	if got := New([]byte("  short  ")).Snippet(1); got != "short" {
		t.Errorf("got %q", got)
	}
}
