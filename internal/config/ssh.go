package config

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// sshDirectives are the algorithm lists of ssh_config(5) and
// sshd_config(5).
var sshDirectives = []directive{
	{"SSH KexAlgorithms", sshKexList, sshOption(`KexAlgorithms`)},
	{"SSH Ciphers", sshCipherList, sshOption(`Ciphers`)},
	{"SSH MACs", sshMACList, sshOption(`MACs`)},
	{"SSH HostKeyAlgorithms", sshSignatureList, sshOption(`HostKeyAlgorithms`)},
	{"SSH PubkeyAcceptedAlgorithms", sshSignatureList, sshOption(`PubkeyAccepted(?:Algorithms|KeyTypes)`)},
	{"SSH HostbasedAcceptedAlgorithms", sshSignatureList, sshOption(`HostbasedAccepted(?:Algorithms|KeyTypes)`)},
	{"SSH CASignatureAlgorithms", sshSignatureList, sshOption(`CASignatureAlgorithms`)},
}

// sshOption matches one option line. Keywords are case-insensitive and are
// separated from the value by blanks, one "=" or both.
func sshOption(keyword string) *regexp.Regexp {
	return regexp.MustCompile(`(?mi)^[ \t]*` + keyword + `(?:[ \t]*=[ \t]*|[ \t]+)("[^"\r\n]*"|[^\s#]+)`)
}

// isSSHConfig reports whether file is an OpenSSH client or server
// configuration: ssh_config, sshd_config, their .d drop-ins, or
// ~/.ssh/config.
func isSSHConfig(file string) bool {
	dir, base := path.Split(filepath.ToSlash(file))
	switch parent := path.Base(dir); parent {
	case "ssh_config.d", "sshd_config.d":
		return path.Ext(base) == ".conf"
	case ".ssh":
		if base == "config" {
			return true
		}
	}
	return base == "ssh_config" || base == "sshd_config"
}

// sshDefaultHybrids are the post-quantum methods in the KexAlgorithms
// defaults of current OpenSSH releases.
var sshDefaultHybrids = []string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
}

func isSSHHybrid(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "mlkem") || strings.Contains(name, "sntrup") || strings.Contains(name, "kyber")
}

// sshList splits an OpenSSH algorithm list. op is the leading '+' (append
// to the defaults), '-' (remove from them) or '^' (move to their front), or
// 0 when the list replaces the defaults.
func sshList(value string) (op byte, names []string) {
	if value != "" && strings.IndexByte("+-^", value[0]) >= 0 {
		op, value = value[0], value[1:]
	}
	return op, split(value)
}

// CheckSSHKex reports a key exchange list that leaves no post-quantum
// hybrid, and the methods in it that use a 1024-bit group or SHA-1. Lists
// that start with '+' or '^' keep OpenSSH's defaults, which include a
// hybrid, so only a full list or a '-' list can lose it. directive names
// the setting in the finding's message.
func CheckSSHKex(directive, value string) []finding.Finding {
	op, names := sshList(value)
	if len(names) == 0 {
		return nil
	}
	if op == '-' {
		if !removesAll(names, sshDefaultHybrids) {
			return nil
		}
		return []finding.Finding{finding.New(finding.RuleSSHClassicalKex, "-"+list(names),
			directive+" removes every post-quantum hybrid from the defaults")}
	}

	var out []finding.Finding
	if op == 0 && !slices.ContainsFunc(names, isSSHHybrid) {
		out = append(out, finding.New(finding.RuleSSHClassicalKex, list(names),
			directive+" offers only classical key exchange"))
	}
	if weak := matching(names, func(n string) bool { return n == "diffie-hellman-group1-sha1" }); len(weak) > 0 {
		out = append(out, finding.NewSSH(finding.RuleWeakKeySize, list(weak),
			directive+" allows key exchange in a 1024-bit group"))
	}
	if weak := matching(names, usesSHA1); len(weak) > 0 {
		out = append(out, finding.NewSSH(finding.RuleWeakHash, list(weak),
			directive+" allows key exchange with SHA-1"))
	}
	return out
}

// CheckSSHCiphers reports 3DES and RC4 in an SSH cipher list.
func CheckSSHCiphers(directive, value string) []finding.Finding {
	return checkSSHNames(directive, value, finding.RuleWeakCipher, "enables broken or legacy ciphers",
		func(n string) bool {
			return strings.HasPrefix(n, "3des") || strings.HasPrefix(n, "arcfour") || strings.HasPrefix(n, "des-") || n == "none"
		})
}

// CheckSSHMACs reports MACs built on MD5 or SHA-1.
func CheckSSHMACs(directive, value string) []finding.Finding {
	return checkSSHNames(directive, value, finding.RuleWeakHash, "enables MACs based on MD5 or SHA-1",
		func(n string) bool { return strings.HasPrefix(n, "hmac-md5") || strings.HasPrefix(n, "hmac-sha1") })
}

// CheckSSHSignatures reports DSA and RSA with SHA-1 in a list of host key
// or public key signature algorithms. OpenSSH has no post-quantum signature
// algorithm in its defaults, so classical ones are not reported here; the
// keys themselves are.
func CheckSSHSignatures(directive, value string) []finding.Finding {
	out := checkSSHNames(directive, value, finding.RuleDSA, "accepts DSA signatures",
		func(n string) bool { return strings.HasPrefix(n, "ssh-dss") })
	return append(out, checkSSHNames(directive, value, finding.RuleWeakHash, "accepts RSA signatures with SHA-1",
		func(n string) bool { return n == "ssh-rsa" || strings.HasPrefix(n, "ssh-rsa-cert") })...)
}

// checkSSHNames reports the names in value that weak selects, unless the
// list removes them.
func checkSSHNames(directive, value, rule, what string, weak func(string) bool) []finding.Finding {
	op, names := sshList(value)
	if op == '-' {
		return nil
	}
	hits := matching(names, weak)
	if len(hits) == 0 {
		return nil
	}
	return []finding.Finding{finding.NewSSH(rule, list(hits), directive+" "+what)}
}

func matching(names []string, match func(string) bool) []string {
	var out []string
	for _, n := range names {
		if match(strings.ToLower(n)) {
			out = append(out, n)
		}
	}
	return out
}

func usesSHA1(kex string) bool { return strings.HasSuffix(kex, "-sha1") }

// removesAll reports whether the patterns of a '-' list, which may use the
// wildcards * and ?, cover every one of names.
func removesAll(patterns, names []string) bool {
	for _, n := range names {
		covered := slices.ContainsFunc(patterns, func(p string) bool {
			ok, err := path.Match(p, n)
			return err == nil && ok
		})
		if !covered {
			return false
		}
	}
	return true
}
