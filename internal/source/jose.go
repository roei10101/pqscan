package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// JSON Web Tokens name their algorithm with a short identifier from the IANA
// JOSE registry, such as RS256 or ES256. The identifiers are the same in every
// language, and an application that signs tokens through a JWT library often
// contains no other trace of the cryptography behind it. So these rules apply
// to all languages.

// joseAlgorithm maps a JOSE "alg" value to a finding. It reports ok=false
// for algorithms that are not quantum-vulnerable, such as HS256 or ML-DSA-65.
func joseAlgorithm(name string) (f finding.Finding, ok bool) {
	// Libraries spell RSA-OAEP-256 and ECDH-ES+A128KW with underscores when
	// they are constants.
	upper := strings.ToUpper(strings.ReplaceAll(name, "_", "-"))
	switch {
	case strings.HasPrefix(upper, "RSA-OAEP"):
		return finding.New(finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP key encryption (JWE)"), true
	case upper == "RSA1-5":
		return finding.New(finding.RuleRSAKeyTransport, "RSA", "RSA PKCS #1 v1.5 key encryption (JWE)"), true
	case strings.HasPrefix(upper, "ECDH-"):
		return finding.New(finding.RuleECDH, "ECDH", "ECDH-ES key agreement (JWE)"), true
	case strings.HasPrefix(upper, "RS"):
		return finding.New(finding.RuleRSASignature, "RSA", upper+" token signature (JWS)"), true
	case strings.HasPrefix(upper, "PS"):
		return finding.New(finding.RuleRSASignature, "RSA-PSS", upper+" token signature (JWS)"), true
	case upper == "EDDSA":
		return finding.New(finding.RuleEdDSA, "EdDSA", "EdDSA token signature (JWS)"), true
	case strings.HasPrefix(upper, "ES"):
		return finding.New(finding.RuleECDSA, "ECDSA", upper+" token signature (JWS)"), true
	}
	return finding.Finding{}, false
}

// joseRule reports the JOSE algorithm that the pattern captures.
func joseRule(pattern string) rule {
	return rule{
		re: regexp.MustCompile(pattern),
		build: func(m []string) []finding.Finding {
			if f, ok := joseAlgorithm(m[1]); ok {
				return []finding.Finding{f}
			}
			return nil
		},
	}
}

// joseConstants are the constants that JWT libraries define for the
// algorithms. Code that uses them has no string to match.
var joseConstants = map[Language]string{
	// golang-jwt, go-jose and lestrrat-go/jwx
	Go: `\b(?:jwt\.SigningMethod|jose\.|jwa\.)` + joseNames + `(?:Ed25519|Ed448)?\b`,
	// python-jose
	Python: `\bALGORITHMS\.` + joseNames + `\b`,
	// Nimbus JOSE+JWT, JJWT and Spring Security
	JVM: `\b(?:JWSAlgorithm|JWEAlgorithm|SignatureAlgorithm|Jwts\.SIG|Jwts\.KEY)\.` + joseNames + `\b`,
	// jsonwebtoken
	Rust: `\bAlgorithm::` + joseNames + `\b`,
	// web-token/jwt-framework: use Jose\Component\Signature\Algorithm\RS256;
	PHP: `\\Algorithm\\` + joseNames + `\b`,
	// libjwt
	C: `\bJWT_ALG_` + joseNames + `\b`,
	// JWTKit and Swift-JWT: JWTSigner.rs256(key: key)
	Swift: `\.((?:rs|ps|es)(?:256|384|512))\(`,
}

// joseNames matches an algorithm as part of a constant's name.
const joseNames = `((?:RS|PS|ES)(?:256|384|512)|ES256K|E[dD]DSA|RSA_OAEP(?:_(?:256|384|512))?|RSA1_5|ECDH_ES(?:_A(?:128|192|256)KW)?)`

func init() {
	for lang, pattern := range joseConstants {
		register(lang, nil, joseRule(pattern))
	}
	register(JVM, nil,
		// Auth0 java-jwt: Algorithm.RSA256(publicKey, privateKey)
		simple(`\bAlgorithm\.RSA(?:256|384|512)\(`, finding.RuleRSASignature, "RSA", "RSA token signature (JWS)"),
		simple(`\bAlgorithm\.ECDSA(?:256|384|512)\(`, finding.RuleECDSA, "ECDSA", "ECDSA token signature (JWS)"),
	)
	register(CSharp, nil,
		// Microsoft.IdentityModel.Tokens
		simple(`\bSecurityAlgorithms\.RsaSha(?:256|384|512)`, finding.RuleRSASignature, "RSA", "RSA token signature (JWS)"),
		simple(`\bSecurityAlgorithms\.RsaSsaPssSha(?:256|384|512)`, finding.RuleRSASignature, "RSA-PSS", "RSA-PSS token signature (JWS)"),
		simple(`\bSecurityAlgorithms\.EcdsaSha(?:256|384|512)`, finding.RuleECDSA, "ECDSA", "ECDSA token signature (JWS)"),
		simple(`\bSecurityAlgorithms\.RsaOAEP`, finding.RuleRSAKeyTransport, "RSA-OAEP", "RSA-OAEP key encryption (JWE)"),
		simple(`\bSecurityAlgorithms\.RsaPKCS1\b`, finding.RuleRSAKeyTransport, "RSA", "RSA PKCS #1 v1.5 key encryption (JWE)"),
		simple(`\bSecurityAlgorithms\.EcdhEs`, finding.RuleECDH, "ECDH", "ECDH-ES key agreement (JWE)"),
	)
	register(PHP, nil,
		// lcobucci/jwt: use Lcobucci\JWT\Signer\Rsa\Sha256;
		simple(`\bSigner\\Rsa\\Sha(?:256|384|512)\b`, finding.RuleRSASignature, "RSA", "RSA token signature (JWS)"),
		simple(`\bSigner\\Ecdsa\\Sha(?:256|384|512)\b`, finding.RuleECDSA, "ECDSA", "ECDSA token signature (JWS)"),
		simple(`\bSigner\\Eddsa\b`, finding.RuleEdDSA, "EdDSA", "EdDSA token signature (JWS)"),
	)
	for _, lang := range []Language{Go, Python, JVM, JavaScript, C, Rust, CSharp, Ruby, PHP, Swift} {
		register(lang, nil,
			// Identifiers that mean nothing else, so quotes are enough.
			joseRule(`["']((?:RS|PS|ES)(?:256|384|512)|ES256K|RSA-OAEP-(?:256|384|512)|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)["']`),
			// EdDSA and RSA-OAEP are also names in JCA and Web Crypto, which
			// have rules of their own, so these need an "alg" in front.
			joseRule(`(?i:\balg(?:orithms?)?)["']?\]?\s*(?::|=>?|,)\s*[\[(]?\s*["'](EdDSA|RSA-OAEP)["']`),
		)
	}
}
