// Package config checks TLS server and library configuration files (nginx,
// Apache httpd, HAProxy, OpenSSL and the Java security properties) and
// OpenSSH configuration for classical-only key exchange, static RSA key
// exchange and broken ciphers.
package config

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/textpos"
)

type kind int

const (
	groupList kind = iota
	cipherList
	sshKexList
	sshCipherList
	sshMACList
	sshSignatureList
)

// check judges the value of a directive called name.
func (k kind) check(name, value string) []finding.Finding {
	switch k {
	case groupList:
		return CheckGroups(name, value)
	case cipherList:
		return CheckCiphers(name, value)
	case sshKexList:
		return CheckSSHKex(name, value)
	case sshCipherList:
		return CheckSSHCiphers(name, value)
	case sshMACList:
		return CheckSSHMACs(name, value)
	case sshSignatureList:
		return CheckSSHSignatures(name, value)
	}
	return nil
}

// directive is one configuration setting that pqscan understands. The first
// capture group of re must be the setting's value.
type directive struct {
	name string
	kind kind
	re   *regexp.Regexp
}

var directives = []directive{
	{"nginx ssl_ecdh_curve", groupList, regexp.MustCompile(`\bssl_ecdh_curve\s+([^;]+);`)},
	{"nginx ssl_ciphers", cipherList, regexp.MustCompile(`\bssl_ciphers\s+([^;]+);`)},
	{"Apache SSLOpenSSLConfCmd", groupList, regexp.MustCompile(`\bSSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(\S+)`)},
	{"Apache SSLCipherSuite", cipherList, regexp.MustCompile(`\bSSLCipherSuite\s+(?:(?:SSL|TLSv1\.3)\s+)?(\S+)`)},
	{"HAProxy curves", groupList, regexp.MustCompile(`(?:\bssl-default-(?:bind|server)-curves|\scurves)\s+(\S+)`)},
	{"HAProxy ciphers", cipherList, regexp.MustCompile(`(?:\bssl-default-(?:bind|server)-ciphers|\sciphers)\s+(\S+)`)},
	{"OpenSSL Groups", groupList, regexp.MustCompile(`(?m)^[ \t]*(?:Groups|Curves)[ \t]*=[ \t]*(.+)$`)},
	{"OpenSSL CipherString", cipherList, regexp.MustCompile(`(?m)^[ \t]*CipherString[ \t]*=[ \t]*(.+)$`)},
	{"Java jdk.tls.namedGroups", groupList, regexp.MustCompile(`\bjdk\.tls\.namedGroups\s*=\s*(.+)`)},
}

var (
	configExts  = map[string]bool{".conf": true, ".cnf": true, ".cfg": true, ".cf": true, ".properties": true, ".security": true}
	configNames = map[string]bool{"java.security": true, "nginx.conf": true, "httpd.conf": true, "haproxy.cfg": true, "openssl.cnf": true}
)

// Detector scans configuration files.
type Detector struct{}

// Name implements the scanner's detector interface.
func (Detector) Name() string { return "config" }

// Match reports whether the file looks like a supported configuration file.
func (Detector) Match(path string) bool {
	if isSSHConfig(path) {
		return true
	}
	base := strings.ToLower(filepath.Base(path))
	base = strings.TrimSuffix(base, ".template")
	return configNames[base] || configExts[filepath.Ext(base)]
}

// Scan returns the findings in one configuration file.
func (Detector) Scan(display string, content []byte) []finding.Finding {
	var out []finding.Finding
	var idx *textpos.Index
	list := directives
	if isSSHConfig(display) {
		list = sshDirectives
	}
	for _, d := range list {
		for _, loc := range d.re.FindAllSubmatchIndex(content, -1) {
			if idx == nil {
				idx = textpos.New(content)
			}
			line, col := idx.Pos(loc[2])
			if isComment(idx.Line(line)) {
				continue
			}
			value := unquote(string(content[loc[2]:loc[3]]))
			for _, f := range d.kind.check(d.name, value) {
				f.File, f.Line, f.Column = display, line, col
				f.Snippet = idx.Snippet(line)
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

func isComment(line string) bool {
	t := strings.TrimSpace(line)
	return strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";")
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	return strings.Trim(v, `"'`)
}

var listSep = regexp.MustCompile(`[:,\s]+`)

func split(v string) []string {
	var out []string
	for _, t := range listSep.Split(v, -1) {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// CheckGroups reports a group list that contains no ML-KEM hybrid. Values
// that defer to the library default ("auto", "DEFAULT") are left alone,
// because recent OpenSSL and Go defaults already include X25519MLKEM768.
// The list may be separated by colons, commas or spaces. directive names
// the setting in the finding's message.
func CheckGroups(directive, value string) []finding.Finding {
	groups := split(value)
	if len(groups) == 0 {
		return nil
	}
	for _, g := range groups {
		norm := strings.ToUpper(strings.NewReplacer("_", "", "-", "").Replace(g))
		if strings.Contains(norm, "MLKEM") || norm == "AUTO" || norm == "DEFAULT" {
			return nil
		}
	}
	return []finding.Finding{finding.New(finding.RuleTLSClassicalGroups, strings.Join(groups, ":"),
		directive+" offers only classical key exchange groups")}
}

// OpenSSL suite names without a key-exchange prefix ("AES128-GCM-SHA256")
// use static RSA key exchange.
var opensslRSAKex = regexp.MustCompile(`^(?:AES\d*|CAMELLIA\d*|ARIA\d*|SEED|IDEA)-`)

// CheckCiphers reports suites with static RSA key exchange and broken
// ciphers in an OpenSSL-style cipher list. Exclusions (!x, -x) are skipped. Keyword expansions such as HIGH
// are not resolved, so this only sees suites named explicitly.
func CheckCiphers(directive, value string) []finding.Finding {
	var rsaKex, weak []string
	for _, tok := range split(value) {
		if strings.HasPrefix(tok, "!") || strings.HasPrefix(tok, "-") {
			continue
		}
		tok = strings.TrimPrefix(tok, "+")
		up := strings.ToUpper(tok)
		switch {
		case strings.Contains(up, "RC4"), strings.Contains(up, "DES"), strings.Contains(up, "NULL") && up != "ANULL",
			strings.Contains(up, "EXPORT"), strings.HasPrefix(up, "EXP-"), up == "LOW":
			weak = append(weak, tok)
		case up == "RSA", up == "KRSA", strings.HasPrefix(up, "TLS_RSA_WITH_"), opensslRSAKex.MatchString(up):
			rsaKex = append(rsaKex, tok)
		}
	}
	var out []finding.Finding
	if len(rsaKex) > 0 {
		out = append(out, finding.NewTLS(finding.RuleRSAKeyTransport, list(rsaKex),
			directive+" enables static RSA key exchange (no forward secrecy, quantum-vulnerable)"))
	}
	if len(weak) > 0 {
		out = append(out, finding.NewTLS(finding.RuleWeakCipher, list(weak),
			directive+" enables broken or legacy ciphers"))
	}
	return out
}

// list joins suite names, keeping long lists readable.
func list(items []string) string {
	const maxItems = 3
	if len(items) <= maxItems {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:maxItems], ", ") + ", …"
}
