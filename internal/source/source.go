// Package source detects quantum-vulnerable and weak cryptography in
// application source code by matching calls into well-known crypto APIs.
//
// Matching is lexical, not type-aware. Patterns are anchored on package or
// class names (rsa.GenerateKey, KeyPairGenerator.getInstance("EC")) so a
// match almost always is a real use of the API; the trade-off is that
// aliased imports and keys chosen at run time are not seen.
package source

import (
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/textpos"
)

// Language identifies a family of source files that share crypto APIs.
type Language string

// Supported languages.
const (
	Go         Language = "go"
	Python     Language = "python"
	JVM        Language = "jvm"
	JavaScript Language = "javascript"
	C          Language = "c"
	Rust       Language = "rust"
	CSharp     Language = "csharp"
	Ruby       Language = "ruby"
	PHP        Language = "php"
	Swift      Language = "swift"
)

var extensions = map[string]Language{}

// rule pairs a pattern with a function that turns a match into findings.
// build receives the submatches and may return nothing to discard a match,
// for example when a key size turns out to be strong.
type rule struct {
	re    *regexp.Regexp
	build func(m []string) []finding.Finding
}

var rules = map[Language][]rule{}

// register adds a language's file extensions and rules. It is called from
// the init function of each language file.
func register(lang Language, exts []string, rs ...rule) {
	for _, e := range exts {
		extensions[e] = lang
	}
	rules[lang] = append(rules[lang], rs...)
}

// simple returns a rule that always yields one finding.
func simple(pattern, ruleID, algorithm, message string) rule {
	return rule{
		re: regexp.MustCompile(pattern),
		build: func([]string) []finding.Finding {
			return []finding.Finding{finding.New(ruleID, algorithm, message)}
		},
	}
}

// Detector scans source files.
type Detector struct{}

// Name implements the scanner's detector interface.
func (Detector) Name() string { return "source" }

// Match reports whether the file is a supported source file.
func (Detector) Match(path string) bool {
	_, ok := extensions[strings.ToLower(filepath.Ext(path))]
	return ok
}

// Scan returns the findings in one source file.
func (Detector) Scan(display string, content []byte) []finding.Finding {
	lang := extensions[strings.ToLower(filepath.Ext(display))]
	return scan(lang, display, content)
}

func scan(lang Language, display string, content []byte) []finding.Finding {
	var out []finding.Finding
	var idx *textpos.Index
	for _, r := range rules[lang] {
		for _, loc := range r.re.FindAllSubmatchIndex(content, -1) {
			fs := r.build(submatches(content, loc))
			if len(fs) == 0 {
				continue
			}
			if idx == nil {
				idx = textpos.New(content)
			}
			line, col := idx.Pos(loc[0])
			for _, f := range fs {
				f.File, f.Line, f.Column = display, line, col
				f.Snippet = idx.Snippet(line)
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Column < out[j].Column
	})
	return out
}

func submatches(content []byte, loc []int) []string {
	m := make([]string, len(loc)/2)
	for i := range m {
		if loc[2*i] >= 0 {
			m[i] = string(content[loc[2*i]:loc[2*i+1]])
		}
	}
	return m
}

// minModulus is the smallest RSA or finite-field DH modulus, in bits, that
// still provides 112 bits of classical security.
const minModulus = 2048

// modulusFinding classifies an RSA or DH key by size. A literal size below
// minModulus is reported as a weak key; otherwise the normal rule applies.
// bits is 0 when the size is not a literal.
func modulusFinding(ruleID, family string, bits int, message string) finding.Finding {
	if bits > 0 && bits < minModulus {
		return finding.New(finding.RuleWeakKeySize, family+"-"+strconv.Itoa(bits),
			family+" modulus of "+strconv.Itoa(bits)+" bits is below the 2048-bit minimum")
	}
	algo := family
	if bits > 0 {
		algo += "-" + strconv.Itoa(bits)
	}
	return finding.New(ruleID, algo, message)
}

var intLiteral = regexp.MustCompile(`^\s*(\d+)\s*$`)

// literalInt returns the value of s if it is a plain decimal literal.
func literalInt(s string) int {
	m := intLiteral.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}
