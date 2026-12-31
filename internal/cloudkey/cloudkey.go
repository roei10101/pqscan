// Package cloudkey classifies the keys that infrastructure code asks a cloud
// provider to create. The wording of the findings is the same whichever tool
// the infrastructure is written for.
package cloudkey

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// Use is what a key is for, as far as the configuration tells.
type Use int

// The uses of a key.
const (
	AnyUse Use = iota
	Signs
	Encrypts // RSA encryption or key wrapping
	Agrees   // Diffie-Hellman
)

var curves = map[string]string{
	"P224": "P-224", "P256": "P-256", "P384": "P-384", "P521": "P-521",
	"PRIME256V1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521",
	"P256K": "secp256k1", "P256K1": "secp256k1", "SECP256K1": "secp256k1",
}

// EC classifies an elliptic-curve key. curve is the provider's spelling.
func EC(curve, what string, u Use) finding.Finding {
	name, ok := curves[strings.ToUpper(strings.ReplaceAll(curve, "-", ""))]
	if !ok {
		name = curve
	}
	switch u {
	case Signs:
		return finding.New(finding.RuleECDSA, "ECDSA "+name, what+" signs with ECDSA over "+name)
	case Agrees:
		return finding.New(finding.RuleECDH, "ECDH "+name, what+" agrees on secrets with ECDH over "+name)
	default:
		return finding.New(finding.RuleECKey, "EC "+name, what+" uses an elliptic-curve "+name+" key")
	}
}

// Ed25519 classifies an Ed25519 key.
func Ed25519(what string) finding.Finding {
	return finding.New(finding.RuleEdDSA, "Ed25519", what+" uses an Ed25519 key")
}

// RSA classifies an RSA key. bits is 0 when the size is not a literal.
func RSA(bits int, what string, u Use) finding.Finding {
	algo := "RSA"
	if bits > 0 {
		algo += "-" + strconv.Itoa(bits)
	}
	switch {
	case bits > 0 && bits < 2048:
		return finding.New(finding.RuleWeakKeySize, algo, what+" uses a "+strconv.Itoa(bits)+"-bit RSA key, below the 2048-bit minimum")
	case u == Signs:
		return finding.New(finding.RuleRSASignature, algo, what+" signs with "+algo)
	case u == Encrypts:
		return finding.New(finding.RuleRSAKeyTransport, algo, what+" encrypts with "+algo)
	default:
		return finding.New(finding.RuleRSAKey, algo, what+" uses an "+algo+" key")
	}
}

// AWS names key types alike across services, as RSA_2048 or as ECC_NIST_P256
// (KMS) and EC_prime256v1 (certificates).
var (
	awsRSA = regexp.MustCompile(`^RSA_(\d+)$`)
	awsEC  = regexp.MustCompile(`^(?:ECC_NIST_|ECC_SECG_|EC_)(\w+)$`)
)

// AWS classifies a key by the name AWS has for its type. It returns false for
// symmetric and post-quantum keys and for names it does not know.
func AWS(spec, what string, u Use) (finding.Finding, bool) {
	if m := awsRSA.FindStringSubmatch(spec); m != nil {
		bits, _ := strconv.Atoi(m[1])
		return RSA(bits, what, u), true
	}
	if m := awsEC.FindStringSubmatch(spec); m != nil {
		if m[1] == "EDWARDS25519" {
			return Ed25519(what), true
		}
		return EC(m[1], what, u), true
	}
	return finding.Finding{}, false
}

// KMSUse translates the key usage of an AWS KMS key.
func KMSUse(usage string) Use {
	switch usage {
	case "ENCRYPT_DECRYPT":
		return Encrypts
	case "SIGN_VERIFY":
		return Signs
	case "KEY_AGREEMENT":
		return Agrees
	}
	return AnyUse
}
