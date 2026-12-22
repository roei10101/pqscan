package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// Ruby code reaches cryptography through the openssl standard library
// (OpenSSL::PKey, OpenSSL::Cipher, OpenSSL::Digest) and the digest one
// (Digest::MD5). Patterns are anchored on those constants. RSA.new and
// friends are overloaded: with a size they generate a key, with a string
// they load one, so the message does not claim either.

// rubyCurves maps the OpenSSL curve names used with PKey::EC to the names
// used in reports.
var rubyCurves = map[string]string{
	"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521", "secp256k1": "secp256k1",
}

var (
	rubyBits  = regexp.MustCompile(`rsa_keygen_bits['"]?\s*(?:=>|:)\s*(\d+)`)
	rubyCurve = regexp.MustCompile(`['"](\w+)['"]`)
)

func init() {
	register(Ruby, []string{".rb", ".rake", ".gemspec", ".ru"},
		rule{
			// OpenSSL::PKey::RSA.new(2048), RSA.generate 1024
			re: regexp.MustCompile(`\bPKey::RSA\.(?:new|generate)\b[ \t]*\(?[ \t]*(\d+)?`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", literalInt(m[1]), "RSA key")}
			},
		},
		rule{
			// OpenSSL::PKey.generate_key("RSA", rsa_keygen_bits: 3072), where
			// the options may continue on the following lines.
			re: regexp.MustCompile(`\bPKey\.generate_key\b[ \t]*\(?\s*['"]([\w-]+)['"]([^)]{0,200})`),
			build: func(m []string) []finding.Finding {
				return rubyGenericKey(m[1], m[2])
			},
		},
		rule{
			// OpenSSL::PKey::EC.new("prime256v1"), EC.generate("secp384r1")
			re: regexp.MustCompile(`\bPKey::EC\.(?:new|generate)\b([^\n]*)`),
			build: func(m []string) []finding.Finding {
				algo := "EC"
				if c := rubyCurve.FindStringSubmatch(m[1]); c != nil && rubyCurves[c[1]] != "" {
					algo += " " + rubyCurves[c[1]]
				}
				return []finding.Finding{finding.New(finding.RuleECKey, algo, "elliptic-curve key")}
			},
		},
		rule{
			re: regexp.MustCompile(`\bPKey::DH\.(?:new|generate)\b[ \t]*\(?[ \t]*(\d+)?`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleFFDH, "DH", literalInt(m[1]), "finite-field Diffie-Hellman parameters")}
			},
		},
		simple(`\bPKey::DSA\.(?:new|generate)\b`, finding.RuleDSA, "DSA", "DSA key"),
		// Method names specific enough to stand without the receiver's type.
		simple(`\.dh_compute_key\b`, finding.RuleECDH, "ECDH", "ECDH key agreement"),
		simple(`\.dsa_(?:sign|verify)_asn1\b`, finding.RuleECDSA, "ECDSA", "ECDSA signature"),
		simple(`\.(?:sign|verify)_pss\b`, finding.RuleRSASignature, "RSA-PSS", "RSA-PSS signature"),
		simple(`\bPKey::RSA::PKCS1_OAEP_PADDING\b`, finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP encryption"),
		simple(`\bPKey::RSA::PKCS1_PADDING\b`, finding.RuleRSAKeyTransport, "RSA", "RSA PKCS #1 v1.5 encryption"),
		rule{
			// Digest::MD5.hexdigest(x), OpenSSL::Digest::SHA1.new
			re: regexp.MustCompile(`\bDigest::(MD5|SHA1)\b`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakHash(m[1])}
			},
		},
		rule{
			// OpenSSL::Digest.new("SHA1"), OpenSSL::HMAC.hexdigest("md5", ...)
			re: regexp.MustCompile(`\bOpenSSL::(?:Digest\.(?:new|digest|hexdigest|base64digest)|Digest|HMAC\.(?:new|digest|hexdigest|base64digest))[ \t]*\(?[ \t]*['"](?i:(md5|sha-?1))['"]`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakHash(m[1])}
			},
		},
		rule{
			// OpenSSL::Cipher.new("des-ede3-cbc"), Cipher.new "RC4"
			re: regexp.MustCompile(`\bCipher(?:::Cipher)?\.new\b[ \t]*\(?[ \t]*['"](?i:(des-ede3|des3|des|rc4))\b[\w-]*['"]`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{weakCipher(m[1])}
			},
		},
	)
}

// rubyGenericKey classifies PKey.generate_key, which takes the algorithm as
// a string and its parameters as options. Algorithms that are not
// quantum-vulnerable, such as ML-KEM-768, yield nothing.
func rubyGenericKey(algorithm, options string) []finding.Finding {
	switch name := strings.ToUpper(algorithm); name {
	case "RSA":
		bits := 0
		if m := rubyBits.FindStringSubmatch(options); m != nil {
			bits = literalInt(m[1])
		}
		return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", bits, "RSA key")}
	case "X25519", "X448":
		return []finding.Finding{finding.New(finding.RuleECDH, "ECDH "+name, name+" key agreement")}
	case "ED25519", "ED448":
		algo := "Ed" + name[2:]
		return []finding.Finding{finding.New(finding.RuleEdDSA, algo, algo+" key")}
	default:
		return nil
	}
}
