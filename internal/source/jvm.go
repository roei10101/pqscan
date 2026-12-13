package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// JVM languages share the Java Cryptography Architecture, where algorithms
// are selected by name: KeyPairGenerator.getInstance("EC"). Matching the
// string argument covers Java, Kotlin, Scala and Groovy alike.

// jcaKeyAlgorithm maps a JCA key or key-agreement algorithm name to a rule.
func jcaKeyAlgorithm(name string) (ruleID, algo string, ok bool) {
	switch strings.ToUpper(name) {
	case "RSA", "RSASSA-PSS":
		return finding.RuleRSAKey, "RSA", true
	case "EC":
		return finding.RuleECKey, "EC", true
	case "ECDH":
		return finding.RuleECDH, "ECDH", true
	case "X25519", "X448", "XDH":
		return finding.RuleECDH, "ECDH " + strings.ToUpper(name), true
	case "DH", "DIFFIEHELLMAN":
		return finding.RuleFFDH, "DH", true
	case "DSA":
		return finding.RuleDSA, "DSA", true
	case "ED25519", "ED448", "EDDSA":
		return finding.RuleEdDSA, name, true
	}
	return "", "", false
}

// jcaSignature maps a JCA signature algorithm such as "SHA256withECDSA".
func jcaSignature(name string) []finding.Finding {
	upper := strings.ToUpper(name)
	var out []finding.Finding
	switch {
	case strings.HasSuffix(upper, "WITHRSA"), strings.HasPrefix(upper, "RSASSA-PSS"), strings.HasSuffix(upper, "WITHRSA/PSS"):
		out = append(out, finding.New(finding.RuleRSASignature, "RSA", name+" signature"))
	case strings.HasSuffix(upper, "WITHECDSA"), strings.HasSuffix(upper, "WITHECDSAINP1363FORMAT"):
		out = append(out, finding.New(finding.RuleECDSA, "ECDSA", name+" signature"))
	case strings.HasSuffix(upper, "WITHDSA"), strings.HasSuffix(upper, "WITHDSAINP1363FORMAT"):
		out = append(out, finding.New(finding.RuleDSA, "DSA", name+" signature"))
	case upper == "ED25519" || upper == "ED448" || upper == "EDDSA":
		out = append(out, finding.New(finding.RuleEdDSA, name, name+" signature"))
	}
	switch {
	case strings.HasPrefix(upper, "MD5WITH"), strings.HasPrefix(upper, "MD2WITH"):
		out = append(out, finding.New(finding.RuleWeakHash, "MD5", name+" uses an MD-family digest"))
	case strings.HasPrefix(upper, "SHA1WITH"):
		out = append(out, finding.New(finding.RuleWeakHash, "SHA-1", name+" uses SHA-1"))
	}
	return out
}

func init() {
	register(JVM, []string{".java", ".kt", ".kts", ".scala", ".groovy"},
		rule{
			re: regexp.MustCompile(`\b(?:KeyPairGenerator|KeyAgreement)\.getInstance\(\s*"([\w-]+)"`),
			build: func(m []string) []finding.Finding {
				id, algo, ok := jcaKeyAlgorithm(m[1])
				if !ok {
					return nil
				}
				return []finding.Finding{finding.New(id, algo, m[1]+" via JCA")}
			},
		},
		rule{
			re: regexp.MustCompile(`\bCipher\.getInstance\(\s*"([^"/]+)[^"]*"`),
			build: func(m []string) []finding.Finding {
				switch name := strings.ToUpper(m[1]); name {
				case "RSA":
					return []finding.Finding{finding.New(finding.RuleRSAKeyTransport, "RSA", "RSA encryption via JCA Cipher")}
				case "ECIES":
					return []finding.Finding{finding.New(finding.RuleECDH, "ECIES", "ECIES encryption relies on ECDH")}
				case "DES", "DESEDE", "TRIPLEDES", "RC4", "ARCFOUR":
					return []finding.Finding{weakCipher(name)}
				}
				return nil
			},
		},
		rule{
			re: regexp.MustCompile(`\bSignature\.getInstance\(\s*"([\w/-]+)"`),
			build: func(m []string) []finding.Finding {
				return jcaSignature(m[1])
			},
		},
		rule{
			// "SHA" is the JCA alias for SHA-1.
			re: regexp.MustCompile(`\bMessageDigest\.getInstance\(\s*"(MD5|MD2|SHA-?1|SHA)"`),
			build: func(m []string) []finding.Finding {
				if strings.HasPrefix(m[1], "MD") {
					return []finding.Finding{weakHash("md5")}
				}
				return []finding.Finding{weakHash("sha1")}
			},
		},
	)
}
