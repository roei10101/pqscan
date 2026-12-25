package finding

import "sort"

// Rule describes one class of finding. Rules are stable: IDs never change
// meaning between releases, so they are safe to reference in suppressions
// and in code-scanning dashboards.
type Rule struct {
	ID       string
	Name     string
	Severity Severity
	// Summary is a one-line description of the rule.
	Summary string
	// Rationale explains why the finding matters.
	Rationale string
	// Recommendation is the default replacement guidance.
	Recommendation string
}

// Rule IDs.
const (
	RuleRSAKeyTransport    = "PQC001"
	RuleECDH               = "PQC002"
	RuleFFDH               = "PQC003"
	RuleRSASignature       = "PQC004"
	RuleECDSA              = "PQC005"
	RuleEdDSA              = "PQC006"
	RuleDSA                = "PQC007"
	RuleRSAKey             = "PQC008"
	RuleECKey              = "PQC009"
	RuleWeakKeySize        = "PQC010"
	RuleWeakHash           = "PQC011"
	RuleWeakCipher         = "PQC012"
	RuleTLSClassicalGroups = "PQC013"
	RuleSSHClassicalKex    = "PQC014"
)

const (
	recKEM = "Migrate key establishment to ML-KEM-768 (FIPS 203). In TLS 1.3 prefer the " +
		"hybrid group X25519MLKEM768, which keeps classical security if ML-KEM is ever broken."
	recSig = "Plan a move to ML-DSA-65 (FIPS 204) for signatures; use SLH-DSA (FIPS 205) " +
		"where a conservative hash-based scheme is worth the larger signatures, such as long-lived roots or firmware."
	hndl = "Traffic recorded today can be decrypted once a cryptographically relevant " +
		"quantum computer exists (harvest now, decrypt later)."
	forgery = "Shor's algorithm breaks this scheme, which allows signature forgery once a " +
		"cryptographically relevant quantum computer exists. NIST IR 8547 disallows it after 2035."
)

var catalog = map[string]Rule{
	RuleRSAKeyTransport: {
		ID: RuleRSAKeyTransport, Name: "rsa-key-transport", Severity: SeverityHigh,
		Summary:        "RSA encryption or RSA key transport",
		Rationale:      hndl,
		Recommendation: recKEM,
	},
	RuleECDH: {
		ID: RuleECDH, Name: "ecdh-key-agreement", Severity: SeverityHigh,
		Summary:        "Elliptic-curve Diffie-Hellman key agreement",
		Rationale:      hndl,
		Recommendation: recKEM,
	},
	RuleFFDH: {
		ID: RuleFFDH, Name: "ffdh-key-agreement", Severity: SeverityHigh,
		Summary:        "Finite-field Diffie-Hellman key agreement",
		Rationale:      hndl,
		Recommendation: recKEM,
	},
	RuleRSASignature: {
		ID: RuleRSASignature, Name: "rsa-signature", Severity: SeverityMedium,
		Summary:        "RSA signature (PKCS #1 v1.5 or PSS)",
		Rationale:      forgery,
		Recommendation: recSig,
	},
	RuleECDSA: {
		ID: RuleECDSA, Name: "ecdsa-signature", Severity: SeverityMedium,
		Summary:        "ECDSA signature",
		Rationale:      forgery,
		Recommendation: recSig,
	},
	RuleEdDSA: {
		ID: RuleEdDSA, Name: "eddsa-signature", Severity: SeverityMedium,
		Summary:        "EdDSA signature (Ed25519 or Ed448)",
		Rationale:      forgery,
		Recommendation: recSig,
	},
	RuleDSA: {
		ID: RuleDSA, Name: "dsa-signature", Severity: SeverityHigh,
		Summary: "DSA signature",
		Rationale: "FIPS 186-5 no longer approves DSA for generating signatures, and it is " +
			"also quantum-vulnerable.",
		Recommendation: recSig,
	},
	RuleRSAKey: {
		ID: RuleRSAKey, Name: "rsa-key", Severity: SeverityMedium,
		Summary: "RSA key material",
		Rationale: "RSA keys are quantum-vulnerable whether they are used for encryption or " +
			"signatures. NIST IR 8547 disallows RSA after 2035.",
		Recommendation: "Replace with ML-KEM-768 (FIPS 203) if the key encrypts or transports keys, " +
			"or ML-DSA-65 (FIPS 204) if it signs.",
	},
	RuleECKey: {
		ID: RuleECKey, Name: "ec-key", Severity: SeverityMedium,
		Summary: "Elliptic-curve key material",
		Rationale: "Elliptic-curve keys are quantum-vulnerable whether they are used for ECDH " +
			"or ECDSA. NIST IR 8547 disallows them after 2035.",
		Recommendation: "Replace with ML-KEM-768 (FIPS 203) if the key is used for key agreement, " +
			"or ML-DSA-65 (FIPS 204) if it signs.",
	},
	RuleWeakKeySize: {
		ID: RuleWeakKeySize, Name: "weak-key-size", Severity: SeverityCritical,
		Summary: "RSA or Diffie-Hellman modulus below 2048 bits",
		Rationale: "Moduli under 2048 bits give less than 112 bits of security and are " +
			"attackable with classical computers today.",
		Recommendation: "Move straight to the post-quantum replacement (ML-KEM or ML-DSA). " +
			"If that is not yet possible, use at least 3072-bit RSA as a stopgap.",
	},
	RuleWeakHash: {
		ID: RuleWeakHash, Name: "weak-hash", Severity: SeverityHigh,
		Summary: "MD5 or SHA-1",
		Rationale: "Practical collision attacks exist against MD5 and SHA-1, independent of " +
			"quantum computing.",
		Recommendation: "Use SHA-384 or SHA-512 (or SHA3-384). SHA-256 remains acceptable outside " +
			"CNSA 2.0 scope.",
	},
	RuleWeakCipher: {
		ID: RuleWeakCipher, Name: "weak-cipher", Severity: SeverityCritical,
		Summary:   "Broken or legacy symmetric cipher (DES, 3DES, RC4, NULL, export grade)",
		Rationale: "These ciphers are broken or deprecated by classical attacks alone.",
		Recommendation: "Use AES-256-GCM or ChaCha20-Poly1305. AES-256 keeps an adequate margin " +
			"against Grover's algorithm.",
	},
	RuleTLSClassicalGroups: {
		ID: RuleTLSClassicalGroups, Name: "tls-classical-groups", Severity: SeverityHigh,
		Summary: "TLS key-exchange groups without a post-quantum hybrid",
		Rationale: "Every configured group is classical (ECDHE or FFDHE), so recorded sessions " +
			"are exposed to harvest-now-decrypt-later attacks.",
		Recommendation: "Put X25519MLKEM768 first in the group list (supported by OpenSSL 3.5+ and " +
			"Go 1.24+) and keep X25519 as a fallback for older clients.",
	},
	RuleSSHClassicalKex: {
		ID: RuleSSHClassicalKex, Name: "ssh-classical-kex", Severity: SeverityHigh,
		Summary: "SSH key exchange without a post-quantum hybrid",
		Rationale: "Every offered method is classical (ECDH or finite-field DH), so recorded " +
			"sessions are exposed to harvest-now-decrypt-later attacks.",
		Recommendation: "Remove the KexAlgorithms override to get OpenSSH's defaults, which prefer a " +
			"hybrid since 9.0, or put mlkem768x25519-sha256 (OpenSSH 9.9+) and " +
			"sntrup761x25519-sha512@openssh.com (8.5+) first.",
	},
}

// Lookup returns the rule with the given ID.
func Lookup(id string) (Rule, bool) {
	r, ok := catalog[id]
	return r, ok
}

// Rules returns every rule ordered by ID.
func Rules() []Rule {
	out := make([]Rule, 0, len(catalog))
	for _, r := range catalog {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// New builds a finding from a rule, filling severity and recommendation from
// the catalog. It panics on an unknown rule ID, which is a programming error.
func New(ruleID, algorithm, message string) Finding {
	r, ok := catalog[ruleID]
	if !ok {
		panic("finding: unknown rule " + ruleID)
	}
	f := Finding{
		RuleID:         r.ID,
		Severity:       r.Severity,
		Algorithm:      algorithm,
		Message:        message,
		Recommendation: r.Recommendation,
	}
	switch ruleID {
	case RuleTLSClassicalGroups:
		f.Asset = AssetTLS
	case RuleSSHClassicalKex:
		f.Asset = AssetSSH
	}
	return f
}

// NewTLS is New for findings about TLS cipher suites, whose rules also
// cover algorithms used outside TLS.
func NewTLS(ruleID, suites, message string) Finding {
	f := New(ruleID, suites, message)
	f.Asset = AssetTLS
	return f
}

// NewSSH is New for findings about SSH algorithm names, whose rules also
// cover algorithms used outside SSH.
func NewSSH(ruleID, algorithms, message string) Finding {
	f := New(ruleID, algorithms, message)
	f.Asset = AssetSSH
	return f
}
