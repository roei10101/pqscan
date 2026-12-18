package source

import (
	"regexp"

	"github.com/roei10101/pqscan/internal/finding"
)

// Covers the crates most Rust crypto goes through: the RustCrypto family
// (rsa, p256/p384/k256, ed25519-dalek, x25519-dalek, md-5, sha1), ring, and
// the openssl bindings. Patterns are anchored on type paths such as
// RsaPrivateKey::new or Rsa::generate, or on crate paths such as
// p256::ecdsa:: and x25519_dalek::. Crate paths also match in use
// declarations: in those crates the import is the only place the name is
// unambiguous, since SigningKey and EphemeralSecret are reused across crates.

func init() {
	register(Rust, []string{".rs"},
		rule{
			// rsa: RsaPrivateKey::new(&mut rng, bits); openssl: Rsa::generate(bits)
			re: regexp.MustCompile(`\b(?:RsaPrivateKey::new\([^,)]*,|Rsa::generate\()\s*([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", literalInt(m[1]), "RSA key generation")}
			},
		},
		simple(`\b(?:Oaep::new|Oaep::new_with_label)\b`, finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP encryption"),
		simple(`\bPkcs1v15Encrypt\b`, finding.RuleRSAKeyTransport, "RSA", "RSA PKCS #1 v1.5 encryption"),
		simple(`\bPss::new\b|\brsa::pss::`,
			finding.RuleRSASignature, "RSA-PSS", "RSA-PSS signature"),
		simple(`\bPkcs1v15Sign\b|\brsa::pkcs1v15::`,
			finding.RuleRSASignature, "RSA", "RSA signature"),
		simple(`\bRsaKeyPair::(?:from_pkcs8|from_der)\b|\bRSA_(?:PKCS1|PSS)_\w+`,
			finding.RuleRSASignature, "RSA", "RSA signature (ring)"),
		simple(`\b(?:p256|p384|p521|k256)::ecdsa::|\bECDSA_P(?:256|384)_SHA\w+`,
			finding.RuleECDSA, "ECDSA", "ECDSA key or signature"),
		rule{
			re: regexp.MustCompile(`\b(p256|p384|p521|k256)::ecdh::`),
			build: func(m []string) []finding.Finding {
				curve := map[string]string{"p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1"}[m[1]]
				return []finding.Finding{finding.New(finding.RuleECDH, "ECDH "+curve, "ECDH over "+curve)}
			},
		},
		rule{
			re: regexp.MustCompile(`\bagreement::(X25519|ECDH_P256|ECDH_P384)\b`),
			build: func(m []string) []finding.Finding {
				curve := map[string]string{"X25519": "X25519", "ECDH_P256": "P-256", "ECDH_P384": "P-384"}[m[1]]
				return []finding.Finding{finding.New(finding.RuleECDH, "ECDH "+curve, "ECDH over "+curve+" (ring)")}
			},
		},
		simple(`\bx25519_dalek::`,
			finding.RuleECDH, "ECDH X25519", "X25519 key agreement"),
		simple(`\bed25519_dalek::|\bEd25519KeyPair::`, finding.RuleEdDSA, "Ed25519", "Ed25519 key or signature"),
		simple(`\bEcKey::generate\(`, finding.RuleECKey, "EC", "elliptic-curve key generation"),
		simple(`\bDsa::generate\(`, finding.RuleDSA, "DSA", "DSA key generation"),
		simple(`\bDh::(?:generate_params|get_2048_256|get_2048_224|get_1024_160)\b`,
			finding.RuleFFDH, "DH", "finite-field Diffie-Hellman parameters"),
		simple(`\b(?:md5::compute|Md5::new|Md5::digest|MessageDigest::md5)\(`, finding.RuleWeakHash, "MD5", "MD5 hash"),
		simple(`\b(?:Sha1::new|Sha1::digest|MessageDigest::sha1)\(`, finding.RuleWeakHash, "SHA-1", "SHA-1 hash"),
		simple(`\bCipher::des_(?:cbc|ecb|cfb64|ofb)\(`, finding.RuleWeakCipher, "DES", "DES cipher"),
		simple(`\bCipher::des_ede3\w*\(|\bTdesEde3\b`, finding.RuleWeakCipher, "3DES", "Triple DES cipher"),
		simple(`\bCipher::rc4\(|\bRc4::new\b`, finding.RuleWeakCipher, "RC4", "RC4 cipher"),
	)
}
