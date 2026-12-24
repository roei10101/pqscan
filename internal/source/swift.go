package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// Swift code reaches cryptography through CryptoKit (or its open-source
// twin swift-crypto), the Security framework and CommonCrypto. CryptoSwift
// is covered for the parts Apple's frameworks leave out.
//
// CryptoKit keys are matched where one is created, not where the type is
// only named, so a key passed through several functions counts once.

// swiftCurves maps CryptoKit namespaces to curve names.
var swiftCurves = map[string]string{"P256": "P-256", "P384": "P-384", "P521": "P-521"}

func init() {
	register(Swift, []string{".swift"},
		rule{
			// P256.Signing.PrivateKey(), SecureEnclave.P256.KeyAgreement.PrivateKey(...)
			re: regexp.MustCompile(`\b(P256|P384|P521|Curve25519)\.(Signing|KeyAgreement)\.(?:Private|Public)Key\(`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{cryptoKitKey(m[1], m[2])}
			},
		},
		rule{
			// The hybrid suite, HPKE.Ciphersuite.XWingMLKEM768X25519_..., is fine.
			re: regexp.MustCompile(`\bHPKE\.Ciphersuite\.(P256|P384|P521|Curve25519)_`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{cryptoKitKey(m[1], "KeyAgreement")}
			},
		},
		rule{
			// swift-crypto: _RSA.Signing.PrivateKey(keySize: .bits2048)
			re: regexp.MustCompile(`\b_?RSA\.(Signing|Encryption|BlindSigning)\.(?:Private|Public)Key\((?:\s*keySize:\s*\.bits(\d+))?`),
			build: func(m []string) []finding.Finding {
				if m[1] == "Encryption" {
					return []finding.Finding{modulusFinding(finding.RuleRSAKeyTransport, "RSA", literalInt(m[2]), "RSA encryption key")}
				}
				return []finding.Finding{modulusFinding(finding.RuleRSASignature, "RSA", literalInt(m[2]), "RSA signing key")}
			},
		},
		rule{
			// Attributes for SecKeyCreateRandomKey. The size may come before or
			// after the type, but only counts inside the same dictionary.
			re: regexp.MustCompile(`(?:` + swiftKeySize + `[^\[\]]*?)?\bkSecAttrKeyTypeRSA\b(?:[^\[\]]*?` + swiftKeySize + `)?`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", literalInt(m[1]+m[2]), "RSA key (Security framework)")}
			},
		},
		simple(`\bkSecAttrKeyTypeEC(?:SECPrimeRandom)?\b`, finding.RuleECKey, "EC", "elliptic-curve key (Security framework)"),
		rule{
			// SecKeyAlgorithm members: .rsaEncryptionOAEPSHA256AESGCM
			re: regexp.MustCompile(`\.rsaEncryption(OAEP|PKCS1|Raw)\w*`),
			build: func(m []string) []finding.Finding {
				if m[1] == "OAEP" {
					return []finding.Finding{finding.New(finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP encryption")}
				}
				return []finding.Finding{finding.New(finding.RuleRSAKeyTransport, "RSA", "RSA encryption")}
			},
		},
		rule{
			// .rsaSignatureMessagePKCS1v15SHA256, .ecdsaSignatureDigestX962SHA1
			re: regexp.MustCompile(`\.(rsa|ecdsa)Signature(\w*)`),
			build: func(m []string) []finding.Finding {
				f := finding.New(finding.RuleECDSA, "ECDSA", "ECDSA signature")
				if m[1] == "rsa" {
					f = finding.New(finding.RuleRSASignature, "RSA", "RSA signature")
					if strings.Contains(m[2], "PSS") {
						f = finding.New(finding.RuleRSASignature, "RSA-PSS", "RSA-PSS signature")
					}
				}
				if strings.HasSuffix(m[2], "SHA1") {
					return []finding.Finding{f, weakHash("sha1")}
				}
				return []finding.Finding{f}
			},
		},
		simple(`\.(?:ecdhKeyExchange|eciesEncryption)\w+`, finding.RuleECDH, "ECDH", "ECDH key agreement (Security framework)"),
		simple(`\bSecKey(?:Encrypt|Decrypt)\(`, finding.RuleRSAKeyTransport, "RSA", "RSA encryption"),
		rule{
			// CryptoSwift: RSA(keySize: 2048)
			re: regexp.MustCompile(`\bRSA\(\s*keySize:\s*(\d+)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", literalInt(m[1]), "RSA key generation")}
			},
		},
		rule{
			// CryptoKit: Insecure.MD5.hash(data:), HMAC<Insecure.SHA1>.
			// CommonCrypto: CC_MD5(...), kCCHmacAlgSHA1. CryptoSwift: data.md5().
			re: regexp.MustCompile(`\bInsecure\.(MD5|SHA1)\b|\b(?:CC_|kCCHmacAlg|kCCPRFHmacAlg)(MD5|SHA1)(?:_Init)?\b|\.(md5|sha1)\(\)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakHash(m[1] + m[2] + m[3])}
			},
		},
		rule{
			re: regexp.MustCompile(`\bkCCAlgorithm(3DES|DES|RC4)\b`),
			build: func(m []string) []finding.Finding {
				if m[1] == "3DES" {
					return []finding.Finding{weakCipher("DES3")}
				}
				return []finding.Finding{weakCipher(m[1])}
			},
		},
	)
}

// swiftKeySize captures a literal key size in an attribute dictionary. The
// key is a CFString, so it is usually cast: kSecAttrKeySizeInBits as String,
// String(kSecAttrKeySizeInBits).
const swiftKeySize = `\bkSecAttrKeySizeInBits(?:\s+as\s+(?:String|NSString)|\))?\s*:\s*(\d+)`

// cryptoKitKey classifies a key by its CryptoKit namespace and purpose.
func cryptoKitKey(namespace, purpose string) finding.Finding {
	curve, nist := swiftCurves[namespace]
	switch {
	case purpose == "KeyAgreement" && nist:
		return finding.New(finding.RuleECDH, "ECDH "+curve, "ECDH over "+curve)
	case purpose == "KeyAgreement":
		return finding.New(finding.RuleECDH, "ECDH X25519", "X25519 key agreement")
	case nist:
		return finding.New(finding.RuleECDSA, "ECDSA "+curve, "ECDSA over "+curve)
	default:
		return finding.New(finding.RuleEdDSA, "Ed25519", "Ed25519 key or signature")
	}
}
