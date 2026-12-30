package kubernetes

import (
	"fmt"
	"strings"
	"testing"
)

// dump writes a document as "path=value@line:column" lines.
func dump(d document) string {
	var b strings.Builder
	for _, e := range d {
		fmt.Fprintf(&b, "%s=%s@%d:%d\n", e.path(), strings.ReplaceAll(e.value, "\n", "|"), e.line, e.column)
	}
	return b.String()
}

func TestParse(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{"nested mappings", "a:\n  b: 1\n  c:\n    d: x y\ne: 2", []string{"a.b=1@2:6", "a.c.d=x y@4:8", "e=2@5:4"}},
		{"indented list", "a:\n  - x\n  - y\nb: 1", []string{"a=x@2:5", "a=y@3:5", "b=1@4:4"}},
		{"list in the key's column", "a:\n  l:\n  - x\n  - y\n  m: 1", []string{"a.l=x@3:5", "a.l=y@4:5", "a.m=1@5:6"}},
		{"list of mappings", "s:\n- p: 1\n  q:\n    r: 2\n- p: 3", []string{"s.p=1@2:6", "s.q.r=2@4:8", "s.p=3@5:6"}},
		{"dash on its own line", "s:\n  -\n    p: 1", []string{"s.p=1@3:8"}},
		{"nested lists", "s:\n- - x\n  - y", []string{"s=x@2:5", "s=y@3:5"}},
		{"quotes", "'a b': 'x # y'\n\"c\": \"z\" # note", []string{"a b=x # y@1:8", "c=z@2:6"}},
		{"keys with punctuation", "nginx.ingress.kubernetes.io/ssl: v\nurl: http://x:80/", []string{"nginx.ingress.kubernetes.io/ssl=v@1:34", "url=http://x:80/@2:6"}},
		{"comments", "# a: 1\nb: 2 # c: 3\nd: # e\n  f: 4", []string{"b=2@2:4", "d.f=4@4:6"}},
		{"flow list", "a: [x, \"y\", 'z'] # c\nb: 1", []string{"a=x@1:5", "a=y@1:8", "a=z@1:13", "b=1@2:4"}},
		{"flow list over lines", "a: [\n  x, # c\n  y,\n]\nb: 1", []string{"a=x@2:3", "a=y@3:3", "b=1@5:4"}},
		{"literal block", "a:\n  f: |\n    one\n      two: 2\n\n    three\n  g: 1", []string{"a.f=one|  two: 2||three@3:5", "a.g=1@7:6"}},
		{"block header with options", "f: |2-\n  x: 1\ng: 1", []string{"f=x: 1@2:3", "g=1@3:4"}},
		{"block that starts with a blank line", "f: |\n\n  x: 1", []string{"f=x: 1@3:3"}},
		{"folded block is skipped", "f: >-\n  x: 1\ng: 1", []string{"g=1@3:4"}},
		{"block in a list", "a:\n- |\n  x: 1\n- y", []string{"a=x: 1@3:3", "a=y@4:3"}},
		{"plain scalar over lines", "a: one\n  two\nb: 1", []string{"a=one@1:4", "b=1@3:4"}},
		{"quoted scalar over lines", "a: \"one\n  k: v\n  end\"\nb: 1", []string{"a=@1:4", "b=1@4:4"}},
		{"values that are not literals", "a: *x\nb: {c: 1}\nd: \"x\\ny\"\ne: {{ .Values.e }}\nf: x-{{ .f }}", []string{"a=@1:4", "b=@2:4", "d=@3:4", "e=@4:4", "f=@5:4"}},
		{"template lines", "a:\n{{- if .x }}\n  b: 1\n  {{- end }}\n  c: 2", []string{"a.b=1@3:6", "a.c=2@5:6"}},
		{"windows line endings", "a:\r\n  b: x\r\n", []string{"a.b=x@2:6"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			docs := parse(tt.src)
			if len(docs) != 1 {
				t.Fatalf("got %d documents, want 1", len(docs))
			}
			if got, want := dump(docs[0]), strings.Join(tt.want, "\n")+"\n"; got != want {
				t.Errorf("got:\n%swant:\n%s", got, want)
			}
		})
	}
}

func TestParseDocuments(t *testing.T) {
	docs := parse("---\na: 1\n---\n# nothing\n---\nb: |\n  --- kept\n--- # next\nc: 3\n")
	var got []string
	for _, d := range docs {
		got = append(got, strings.TrimSpace(dump(d)))
	}
	if s := strings.Join(got, " / "); s != "a=1@2:4 / b=--- kept@7:3 / c=3@9:4" {
		t.Errorf("got %s", s)
	}
}

// The parser meets whatever is called .yaml, so it must not panic or place a
// value outside the file.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"a: [x, 'y'\n]", "- - a: |\n    b", "\"a\": 'b", "a: >\n\n", "-", ":", "'': x", "a: [\"", "{{", "- [", "a:\n -  "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		lines := strings.Split(src, "\n")
		for _, d := range parse(src) {
			for _, e := range d {
				if e.line < 1 || e.line > len(lines) || e.column < 1 || e.column > len(lines[e.line-1])+1 {
					t.Fatalf("%+v is outside the source %q", e, src)
				}
			}
		}
	})
}
