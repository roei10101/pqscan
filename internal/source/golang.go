package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

func init() {
	register(Go, []string{".go"},
		rule{
			re: regexp.MustCompile(`\brsa\.(?:GenerateKey|GenerateMultiPrimeKey)\(([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				args := strings.Split(m[1], ",")
				bits := literalInt(args[len(args)-1])
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", bits, "RSA key generation")}
			},
		},
		simple(`\brsa\.(?:EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15|DecryptPKCS1v15SessionKey)\b`,
			finding.RuleRSAKeyTransport, "RSA", "RSA encryption"),
		simple(`\brsa\.(?:SignPSS|SignPKCS1v15|VerifyPSS|VerifyPKCS1v15)\b`,
			finding.RuleRSASignature, "RSA", "RSA signature"),
		simple(`\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\b`,
			finding.RuleECDSA, "ECDSA", "ECDSA key generation or signature"),
		simple(`\bed25519\.(?:GenerateKey|NewKeyFromSeed|Sign|Verify|VerifyWithOptions)\b`,
			finding.RuleEdDSA, "Ed25519", "Ed25519 key generation or signature"),
		rule{
			re: regexp.MustCompile(`\becdh\.(P256|P384|P521|X25519)\(\)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{finding.New(finding.RuleECDH, "ECDH "+m[1], "ECDH over "+m[1])}
			},
		},
		simple(`\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\b`,
			finding.RuleECDH, "ECDH X25519", "X25519 key agreement"),
		simple(`\bdsa\.(?:GenerateKey|GenerateParameters|Sign|Verify)\b`,
			finding.RuleDSA, "DSA", "DSA key generation or signature"),
		simple(`\bmd5\.(?:New|Sum)\b`, finding.RuleWeakHash, "MD5", "MD5 hash"),
		simple(`\bsha1\.(?:New|Sum)\b`, finding.RuleWeakHash, "SHA-1", "SHA-1 hash"),
		simple(`\bdes\.NewCipher\b`, finding.RuleWeakCipher, "DES", "DES cipher"),
		simple(`\bdes\.NewTripleDESCipher\b`, finding.RuleWeakCipher, "3DES", "Triple DES cipher"),
		simple(`\brc4\.NewCipher\b`, finding.RuleWeakCipher, "RC4", "RC4 cipher"),
		rule{
			re: regexp.MustCompile(`\btls\.TLS_RSA_WITH_\w+`),
			build: func([]string) []finding.Finding {
				return []finding.Finding{finding.NewTLS(finding.RuleRSAKeyTransport, "TLS RSA key exchange",
					"TLS cipher suite with static RSA key exchange (also lacks forward secrecy)")}
			},
		},
		rule{
			// An explicit CurvePreferences list replaces Go's defaults, which
			// include X25519MLKEM768 since Go 1.24. Leaving the hybrid out
			// therefore turns post-quantum key exchange off.
			re: regexp.MustCompile(`CurvePreferences:\s*\[\]tls\.CurveID\{([^}]*)\}`),
			build: func(m []string) []finding.Finding {
				if strings.Contains(strings.ToUpper(m[1]), "MLKEM") {
					return nil
				}
				return []finding.Finding{finding.New(finding.RuleTLSClassicalGroups, "TLS classical groups",
					"tls.Config.CurvePreferences lists only classical curves, disabling Go's default X25519MLKEM768")}
			},
		},
	)
}
