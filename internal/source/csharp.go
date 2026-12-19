package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// C# and other .NET code goes through System.Security.Cryptography, where
// each algorithm is a class with a static Create factory (RSA.Create,
// ECDsa.Create) plus older provider classes (RSACryptoServiceProvider,
// ECDsaCng). Patterns are anchored on those class names, and on the
// padding and hash name types (RSAEncryptionPadding, HashAlgorithmName)
// that pick the scheme at the call site.

// dotnetCurves maps ECCurve.NamedCurves members to curve names.
var dotnetCurves = map[string]string{
	"nistP256": "P-256", "nistP384": "P-384", "nistP521": "P-521",
}

func init() {
	register(CSharp, []string{".cs"},
		rule{
			// RSA.Create(3072), new RSACryptoServiceProvider(1024), new RSACng(2048)
			re: regexp.MustCompile(`\b(?:RSA\.Create|new\s+RSA(?:CryptoServiceProvider|Cng|OpenSsl))\(\s*([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", literalInt(m[1]), "RSA key generation")}
			},
		},
		simple(`\bRSAEncryptionPadding\.Oaep\w*`, finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP encryption"),
		simple(`\bRSAEncryptionPadding\.Pkcs1\b`, finding.RuleRSAKeyTransport, "RSA", "RSA PKCS #1 v1.5 encryption"),
		simple(`\bRSASignaturePadding\.Pss\b`, finding.RuleRSASignature, "RSA-PSS", "RSA-PSS signature"),
		simple(`\bRSASignaturePadding\.Pkcs1\b`, finding.RuleRSASignature, "RSA", "RSA signature"),
		simple(`\b(?:ECDsa\.Create|new\s+ECDsa(?:Cng|OpenSsl))\(`, finding.RuleECDSA, "ECDSA", "ECDSA key or signature"),
		rule{
			re: regexp.MustCompile(`\b(?:ECDiffieHellman\.Create|new\s+ECDiffieHellman(?:Cng|OpenSsl))\(\s*(?:ECCurve\.NamedCurves\.(\w+))?`),
			build: func(m []string) []finding.Finding {
				if curve, ok := dotnetCurves[m[1]]; ok {
					return []finding.Finding{finding.New(finding.RuleECDH, "ECDH "+curve, "ECDH over "+curve)}
				}
				return []finding.Finding{finding.New(finding.RuleECDH, "ECDH", "ECDH key agreement")}
			},
		},
		simple(`\b(?:DSA\.Create|new\s+DSA(?:CryptoServiceProvider|Cng|OpenSsl))\(`, finding.RuleDSA, "DSA", "DSA key generation"),
		rule{
			// MD5.Create(), SHA1.HashData(...), new SHA1Managed()
			re: regexp.MustCompile(`\b(?:(MD5|SHA1)\.(?:Create|HashData)|new\s+(MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng))\(`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakHash(m[1] + m[2])}
			},
		},
		rule{
			// Signatures and key derivation name their digest separately.
			re: regexp.MustCompile(`\bHashAlgorithmName\.(MD5|SHA1)\b`),
			build: func(m []string) []finding.Finding {
				algo := "SHA-1"
				if m[1] == "MD5" {
					algo = "MD5"
				}
				return []finding.Finding{finding.New(finding.RuleWeakHash, algo, algo+" selected by HashAlgorithmName")}
			},
		},
		rule{
			re: regexp.MustCompile(`\b(?:(TripleDES|DES)\.Create|new\s+(TripleDES|DES)(?:CryptoServiceProvider|Cng))\(`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakCipher(strings.ToUpper(m[1] + m[2]))}
			},
		},
	)
}
