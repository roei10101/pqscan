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

func init() {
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
