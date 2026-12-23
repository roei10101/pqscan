package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// PHP reaches cryptography through global functions: openssl_*, sodium_*,
// hash() and the md5()/sha1() built-ins. phpseclib 3 is covered too, because
// it is the usual choice where the extensions fall short.
//
// Function names are case-insensitive in PHP, but only md5 and sha1 are
// matched that way: the prefixed ones are always written in lower case.

// phpCurves maps the curve names of the openssl extension and phpseclib,
// in lower case, to the names used in reports.
var phpCurves = map[string]string{
	"prime256v1": "P-256", "secp256r1": "P-256", "nistp256": "P-256",
	"secp384r1": "P-384", "nistp384": "P-384",
	"secp521r1": "P-521", "nistp521": "P-521",
	"secp256k1": "secp256k1",
}

var (
	phpKeyType = regexp.MustCompile(`['"]private_key_type['"]\s*=>\s*(?:\\?OPENSSL_KEYTYPE_(\w+))?`)
	phpKeyBits = regexp.MustCompile(`['"]private_key_bits['"]\s*=>\s*(\d+)`)
	phpCurve   = regexp.MustCompile(`['"]curve_name['"]\s*=>\s*['"](\w+)['"]`)
)

func init() {
	register(PHP, []string{".php", ".phtml"},
		rule{
			// The options of openssl_pkey_new. The array is often built away
			// from the call, so the match is on its keys: from the first one
			// to the end of the array.
			re: regexp.MustCompile(`['"](?:private_key_bits|private_key_type|curve_name)['"]\s*=>[^\])]*`),
			build: func(m []string) []finding.Finding {
				return phpKeyOptions(m[0])
			},
		},
		rule{
			// openssl_public_encrypt($data, $out, $key, OPENSSL_PKCS1_OAEP_PADDING)
			re: regexp.MustCompile(`\bopenssl_(?:public_encrypt|private_decrypt)\s*\(([^;]*)`),
			build: func(m []string) []finding.Finding {
				if strings.Contains(m[1], "OPENSSL_PKCS1_OAEP_PADDING") {
					return []finding.Finding{finding.New(finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP encryption")}
				}
				return []finding.Finding{finding.New(finding.RuleRSAKeyTransport, "RSA", "RSA encryption")}
			},
		},
		simple(`\bopenssl_(?:seal|open)\s*\(`, finding.RuleRSAKeyTransport, "RSA", "RSA key transport (envelope encryption)"),
		simple(`\bopenssl_(?:private_encrypt|public_decrypt)\s*\(`, finding.RuleRSASignature, "RSA", "raw RSA signature operation"),
		simple(`\bopenssl_dh_compute_key\s*\(`, finding.RuleFFDH, "DH", "finite-field Diffie-Hellman key agreement"),
		simple(`\bsodium_crypto_(?:box|kx|scalarmult)(?:_[a-z_]+)?\s*\(`, finding.RuleECDH, "ECDH X25519", "X25519 key agreement (libsodium)"),
		simple(`\bsodium_crypto_sign(?:_[a-z0-9_]+)?\s*\(`, finding.RuleEdDSA, "Ed25519", "Ed25519 key or signature (libsodium)"),
		rule{
			// phpseclib 3: RSA::createKey(2048), RSA::createKey()
			re: regexp.MustCompile(`\bRSA::createKey\s*\(\s*(\d+)?`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", literalInt(m[1]), "RSA key generation")}
			},
		},
		rule{
			// phpseclib 3: EC::createKey('Ed25519')
			re: regexp.MustCompile(`\bEC::createKey\s*\(\s*(?:['"](\w+)['"])?`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{phpCurveFinding(m[1])}
			},
		},
		simple(`\bDSA::createKey\s*\(`, finding.RuleDSA, "DSA", "DSA key generation"),
		simple(`\bDH::createKey\s*\(`, finding.RuleFFDH, "DH", "finite-field Diffie-Hellman key"),
		rule{
			// md5($x), sha1_file($path). The optional prefix catches methods,
			// declarations and namespaced functions of the same name, which
			// are something else. No space is allowed before the parenthesis:
			// that is how comments say "HMAC-SHA1 (20 bytes)".
			re: regexp.MustCompile(`(->\s*|::\s*|\$|\w\\|\b(?i:function\s+&?|new\s+))?\b(?i:(md5|sha1)(?:_file)?)\(`),
			build: func(m []string) []finding.Finding {
				if m[1] != "" {
					return nil
				}
				return []finding.Finding{weakHash(m[2])}
			},
		},
		rule{
			// hash('sha1', $x), hash_hmac("md5", $x, $key)
			re: regexp.MustCompile(`(->\s*|::\s*)?\bhash(?:_hmac|_init|_file|_hmac_file|_pbkdf2|_hkdf)?\s*\(\s*['"](?i:(md5|sha1))['"]`),
			build: func(m []string) []finding.Finding {
				if m[1] != "" {
					return nil
				}
				return []finding.Finding{weakHash(m[2])}
			},
		},
		rule{
			// The algorithm argument of openssl_sign and openssl_verify.
			re: regexp.MustCompile(`\bOPENSSL_ALGO_(MD5|SHA1)\b`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakHash(m[1])}
			},
		},
		rule{
			// openssl_encrypt($data, 'des-ede3-cbc', $key)
			re: regexp.MustCompile(`\bopenssl_(?:encrypt|decrypt)\s*\([^;]*?,\s*['"](?i:(des-ede3|des3|des|rc4))\b[\w-]*['"]`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakCipher(m[1])}
			},
		},
		rule{
			// mcrypt left PHP in 7.2, but code that still names it is exactly
			// what an inventory should surface.
			re: regexp.MustCompile(`\bMCRYPT_(3DES|TRIPLEDES|DES|ARCFOUR|RC4)\b`),
			build: func(m []string) []finding.Finding {
				name := m[1]
				if name == "3DES" {
					name = "TRIPLEDES"
				}
				return []finding.Finding{weakCipher(name)}
			},
		},
	)
}

// phpKeyOptions classifies the options array of openssl_pkey_new. Without a
// type PHP generates an RSA key. A type that is not a constant could be
// anything, so nothing is claimed about it.
func phpKeyOptions(options string) []finding.Finding {
	bits := 0
	if m := phpKeyBits.FindStringSubmatch(options); m != nil {
		bits = literalInt(m[1])
	}
	keyType := phpKeyType.FindStringSubmatch(options)
	if keyType == nil {
		if bits == 0 {
			return nil
		}
		return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", bits, "RSA key generation")}
	}
	switch keyType[1] {
	case "RSA":
		return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", bits, "RSA key generation")}
	case "DH":
		return []finding.Finding{modulusFinding(finding.RuleFFDH, "DH", bits, "finite-field Diffie-Hellman key")}
	case "DSA":
		return []finding.Finding{finding.New(finding.RuleDSA, "DSA", "DSA key generation")}
	case "EC":
		curve := ""
		if m := phpCurve.FindStringSubmatch(options); m != nil {
			curve = m[1]
		}
		return []finding.Finding{phpCurveFinding(curve)}
	case "X25519", "X448", "ED25519", "ED448":
		return []finding.Finding{phpCurveFinding(keyType[1])}
	default:
		return nil
	}
}

// phpCurveFinding classifies a key by its curve name. An empty or unknown
// name is reported as an elliptic-curve key without a curve.
func phpCurveFinding(name string) finding.Finding {
	switch strings.ToLower(name) {
	case "x25519", "curve25519":
		return finding.New(finding.RuleECDH, "ECDH X25519", "X25519 key generation")
	case "x448", "curve448":
		return finding.New(finding.RuleECDH, "ECDH X448", "X448 key generation")
	case "ed25519":
		return finding.New(finding.RuleEdDSA, "Ed25519", "Ed25519 key generation")
	case "ed448":
		return finding.New(finding.RuleEdDSA, "Ed448", "Ed448 key generation")
	}
	algo := "EC"
	if curve := phpCurves[strings.ToLower(name)]; curve != "" {
		algo += " " + curve
	}
	return finding.New(finding.RuleECKey, algo, "elliptic-curve key generation")
}
