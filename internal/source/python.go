package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// Covers the two libraries that account for nearly all Python crypto code:
// pyca/cryptography and PyCryptodome, plus hashlib from the standard library.

var (
	pyKeySize        = regexp.MustCompile(`\bkey_size\s*=\s*(\d+)`)
	pyNotForSecurity = regexp.MustCompile(`usedforsecurity\s*=\s*False`)
)

// pyModulus extracts an RSA or DH size from a call's argument list, either
// from key_size= or from the positional slot the API uses for it.
func pyModulus(args string, position int) int {
	if m := pyKeySize.FindStringSubmatch(args); m != nil {
		return literalInt(m[1])
	}
	parts := strings.Split(args, ",")
	if position < len(parts) && !strings.Contains(parts[position], "=") {
		return literalInt(parts[position])
	}
	return 0
}

func init() {
	register(Python, []string{".py"},
		rule{
			// cryptography: rsa.generate_private_key(public_exponent, key_size)
			re: regexp.MustCompile(`\brsa\.generate_private_key\(([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", pyModulus(m[1], 1), "RSA key generation")}
			},
		},
		rule{
			// PyCryptodome: RSA.generate(bits)
			re: regexp.MustCompile(`\bRSA\.generate\(([^),]*)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", literalInt(m[1]), "RSA key generation")}
			},
		},
		simple(`\bpadding\.OAEP\(`, finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP encryption"),
		simple(`\bPKCS1_OAEP\.new\(`, finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP encryption"),
		simple(`\bpadding\.PSS\(`, finding.RuleRSASignature, "RSA-PSS", "RSA-PSS signature"),
		simple(`\b(?:pss|pkcs1_15)\.new\(`, finding.RuleRSASignature, "RSA", "RSA signature"),
		simple(`\bec\.ECDH\(\)`, finding.RuleECDH, "ECDH", "ECDH key agreement"),
		simple(`\bec\.ECDSA\(`, finding.RuleECDSA, "ECDSA", "ECDSA signature"),
		simple(`\b(?:ec\.generate_private_key|ECC\.generate)\(`, finding.RuleECKey, "EC", "elliptic-curve key generation"),
		rule{
			re: regexp.MustCompile(`\b(X25519|X448)PrivateKey\.(?:generate|from_private_bytes)\(`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{finding.New(finding.RuleECDH, "ECDH "+m[1], m[1]+" key agreement")}
			},
		},
		rule{
			re: regexp.MustCompile(`\b(Ed25519|Ed448)PrivateKey\.(?:generate|from_private_bytes)\(`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{finding.New(finding.RuleEdDSA, m[1], m[1]+" key generation")}
			},
		},
		rule{
			re: regexp.MustCompile(`\bdh\.generate_parameters\(([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleFFDH, "DH", pyModulus(m[1], 1), "finite-field Diffie-Hellman parameters")}
			},
		},
		simple(`\b(?:dsa\.generate_private_key|DSA\.generate)\(`, finding.RuleDSA, "DSA", "DSA key generation"),
		rule{
			// hashlib.md5(data, usedforsecurity=False) declares a non-security
			// use such as a cache key, so it is not reported.
			re: regexp.MustCompile(`\bhashlib\.(md5|sha1)\(([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				if pyNotForSecurity.MatchString(m[2]) {
					return nil
				}
				return []finding.Finding{weakHash(m[1])}
			},
		},
		rule{
			re: regexp.MustCompile(`\bhashlib\.new\(\s*['"](md5|sha1)['"]`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakHash(m[1])}
			},
		},
		rule{
			re: regexp.MustCompile(`\b(?:hashes\.(MD5|SHA1)\(|(MD5|SHA1)\.new\()`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakHash(m[1] + m[2])}
			},
		},
		rule{
			re: regexp.MustCompile(`\b(?:algorithms\.(TripleDES|ARC4)\(|(DES3|DES|ARC4)\.new\()`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakCipher(m[1] + m[2])}
			},
		},
	)
}

// weakHash normalizes a library-specific hash name into a finding.
func weakHash(name string) finding.Finding {
	algo := "SHA-1"
	if strings.EqualFold(name, "md5") {
		algo = "MD5"
	}
	return finding.New(finding.RuleWeakHash, algo, algo+" hash")
}

// weakCipher normalizes a library-specific cipher name into a finding.
func weakCipher(name string) finding.Finding {
	var algo string
	switch strings.ToUpper(name) {
	case "TRIPLEDES", "DES3", "DESEDE", "DES-EDE3":
		algo = "3DES"
	case "ARC4", "RC4", "ARCFOUR":
		algo = "RC4"
	default:
		algo = "DES"
	}
	return finding.New(finding.RuleWeakCipher, algo, algo+" cipher")
}
