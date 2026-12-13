package source

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// Covers Node's crypto module and the Web Crypto API, for JavaScript and
// TypeScript alike.

func init() {
	register(JavaScript, []string{".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"},
		rule{
			re: regexp.MustCompile(`\bgenerateKeyPair(?:Sync)?\(\s*['"]([\w-]+)['"]`),
			build: func(m []string) []finding.Finding {
				var id, algo string
				switch strings.ToLower(m[1]) {
				case "rsa", "rsa-pss":
					id, algo = finding.RuleRSAKey, "RSA"
				case "ec":
					id, algo = finding.RuleECKey, "EC"
				case "ed25519", "ed448":
					id, algo = finding.RuleEdDSA, m[1]
				case "x25519", "x448":
					id, algo = finding.RuleECDH, "ECDH "+strings.ToUpper(m[1])
				case "dsa":
					id, algo = finding.RuleDSA, "DSA"
				case "dh":
					id, algo = finding.RuleFFDH, "DH"
				default:
					return nil
				}
				return []finding.Finding{finding.New(id, algo, m[1]+" key pair generation")}
			},
		},
		rule{
			// modulusLength is only used by RSA, RSA-PSS and DSA key options, so
			// a small literal here is always a weak modulus. Strong sizes are
			// already covered by the generateKeyPair rule.
			re: regexp.MustCompile(`\bmodulusLength\s*:\s*(\d+)`),
			build: func(m []string) []finding.Finding {
				bits, err := strconv.Atoi(m[1])
				if err != nil || bits >= minModulus {
					return nil
				}
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", bits, "")}
			},
		},
		simple(`\b(?:publicEncrypt|privateDecrypt)\(`, finding.RuleRSAKeyTransport, "RSA", "RSA encryption"),
		simple(`\b(?:privateEncrypt|publicDecrypt)\(`, finding.RuleRSASignature, "RSA", "raw RSA signing primitive"),
		simple(`\bcreateECDH\(`, finding.RuleECDH, "ECDH", "ECDH key agreement"),
		simple(`\b(?:createDiffieHellman|createDiffieHellmanGroup|getDiffieHellman)\(`,
			finding.RuleFFDH, "DH", "finite-field Diffie-Hellman"),
		rule{
			// Web Crypto algorithm identifiers, e.g. { name: "ECDSA", namedCurve: "P-256" }.
			re: regexp.MustCompile(`\bname\s*:\s*['"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"]`),
			build: func(m []string) []finding.Finding {
				var id string
				switch m[1] {
				case "RSA-OAEP":
					id = finding.RuleRSAKeyTransport
				case "RSASSA-PKCS1-v1_5", "RSA-PSS":
					id = finding.RuleRSASignature
				case "ECDSA":
					id = finding.RuleECDSA
				case "Ed25519":
					id = finding.RuleEdDSA
				default:
					id = finding.RuleECDH
				}
				return []finding.Finding{finding.New(id, m[1], m[1]+" via Web Crypto")}
			},
		},
		rule{
			re: regexp.MustCompile(`\bcreateHash\(\s*['"](md5|sha1)['"]`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakHash(m[1])}
			},
		},
		rule{
			re: regexp.MustCompile(`(?i)\bcreate(?:Cipher|Decipher)iv\(\s*['"](des-ede3|des|rc4)[\w-]*['"]`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakCipher(m[1])}
			},
		},
	)
}
