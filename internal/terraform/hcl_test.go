package terraform

import (
	"strings"
	"testing"
)

func TestParseAssignsArgumentsToTheirBlock(t *testing.T) {
	src := `
# resource "commented" "out" { a = 1 }
/* resource "also" "commented" { } */
provider "aws" { region = "eu-west-1" }

resource "one" "x" {
  plain   = "v" // trailing comment
  number  = 4096
  dynamic = var.size
  joined  = "${var.names["a"]}-}"
  tags = {
    plain = "not an argument"
  }
  list = [
    "a", # }
    "b",
  ]
  policy = <<-EOT
    }
    plain = "text"
  EOT
  nested {
    inner { deep = "d" }
    plain = "n"
  }
  after = "still in one"
}
resource "two" "y" { only = "z" }
`
	got := parse(src)
	if len(got) != 2 || got[0].kind != "one" || got[1].kind != "two" {
		t.Fatalf("got %d resources, want one and two", len(got))
	}
	want := map[string]string{
		"plain": "v", "number": "4096", "dynamic": "", "joined": "", "tags": "", "list": "", "policy": "",
		"nested.inner.deep": "d", "nested.plain": "n", "after": "still in one",
	}
	for name, value := range want {
		if a, ok := got[0].attrs[name]; !ok || a.value != value {
			t.Errorf("%s = %q (set: %v), want %q", name, a.value, ok, value)
		}
	}
	if len(got[0].attrs) != len(want) {
		t.Errorf("attrs = %v, want only %v", got[0].attrs, want)
	}
	if a := got[1].attrs["only"]; a.value != "z" || !strings.HasPrefix(src[a.offset:], "only = ") {
		t.Errorf("only = %q at %d", a.value, a.offset)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`resource "a" "b" { c = "${d["e"]}" }`, "resource \"a\" \"b\" {\n c = <<E\n}\nE\n}", `a = "\`, "}}{{", "a = <<", "/*", `x "`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		for _, r := range parse(src) {
			for name, a := range r.attrs {
				last := name[strings.LastIndexByte(name, '.')+1:]
				if !strings.HasPrefix(src[a.offset:], last) {
					t.Fatalf("%s is not at offset %d", name, a.offset)
				}
			}
		}
	})
}
