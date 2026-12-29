// Package terraform finds quantum-vulnerable keys and TLS policies in
// Terraform configuration.
//
// What an argument means depends on its resource: key_usage decides whether
// an elliptic-curve key signs or agrees on secrets, and an algorithm called
// "RSA" may be a key or a tag. So the detector reads resource blocks instead
// of matching lines. Only literal values are judged; variables, locals and
// module inputs are not resolved.
package terraform

import (
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/textpos"
)

// Detector scans Terraform and OpenTofu files.
type Detector struct{}

// Name implements the scanner's detector interface.
func (Detector) Name() string { return "terraform" }

// Match reports whether the file is Terraform or OpenTofu configuration.
func (Detector) Match(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".tf" || ext == ".tofu"
}

// Scan returns the findings in one file.
func (Detector) Scan(display string, content []byte) []finding.Finding {
	var out []finding.Finding
	var idx *textpos.Index
	for _, r := range parse(string(content)) {
		check, ok := checks[r.kind]
		if !ok {
			continue
		}
		f, at, ok := check(r)
		if !ok {
			continue
		}
		if idx == nil {
			idx = textpos.New(content)
		}
		f.File = display
		f.Line, f.Column = idx.Pos(at.offset)
		f.Snippet = idx.Snippet(f.Line)
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// check judges one resource. It returns the finding and the argument it is
// about, or false when there is nothing to report.
type check func(*resource) (finding.Finding, attr, bool)

var checks = map[string]check{
	"tls_private_key":                  tlsPrivateKey,
	"aws_kms_key":                      kmsKey("customer_master_key_spec"),
	"aws_kms_external_key":             kmsKey("key_spec"),
	"aws_acm_certificate":              awsKey("key_algorithm", "ACM certificate", anyUse),
	"aws_acmpca_certificate_authority": awsKey("certificate_authority_configuration.key_algorithm", "AWS private CA", signs),
	"aws_lb_listener":                  listener,
	"aws_alb_listener":                 listener,
	"google_kms_crypto_key":            googleKey("version_template.algorithm"),
	"azurerm_key_vault_key":            azureKey("", "Key Vault key"),
	"azurerm_key_vault_certificate":    azureKey("certificate_policy.key_properties.", "Key Vault certificate"),
	"azurerm_key_vault_managed_hardware_security_module_key": azureKey("", "Managed HSM key"),
}

// use is what a key is for, as far as the configuration tells.
type use int

const (
	anyUse use = iota
	signs
	encrypts // RSA encryption or key wrapping
	agrees   // Diffie-Hellman
)

var curves = map[string]string{
	"P224": "P-224", "P256": "P-256", "P384": "P-384", "P521": "P-521",
	"PRIME256V1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521",
	"P256K": "secp256k1", "P256K1": "secp256k1", "SECP256K1": "secp256k1",
}

// ecKey classifies an elliptic-curve key. curve is the provider's spelling.
func ecKey(curve, what string, u use) finding.Finding {
	name, ok := curves[strings.ToUpper(strings.ReplaceAll(curve, "-", ""))]
	if !ok {
		name = curve
	}
	switch u {
	case signs:
		return finding.New(finding.RuleECDSA, "ECDSA "+name, what+" signs with ECDSA over "+name)
	case agrees:
		return finding.New(finding.RuleECDH, "ECDH "+name, what+" agrees on secrets with ECDH over "+name)
	default:
		return finding.New(finding.RuleECKey, "EC "+name, what+" uses an elliptic-curve "+name+" key")
	}
}

func ed25519Key(what string) finding.Finding {
	return finding.New(finding.RuleEdDSA, "Ed25519", what+" uses an Ed25519 key")
}

// rsaKey classifies an RSA key. bits is 0 when the size is not a literal.
func rsaKey(bits int, what string, u use) finding.Finding {
	algo := "RSA"
	if bits > 0 {
		algo += "-" + strconv.Itoa(bits)
	}
	switch {
	case bits > 0 && bits < 2048:
		return finding.New(finding.RuleWeakKeySize, algo, what+" uses a "+strconv.Itoa(bits)+"-bit RSA key, below the 2048-bit minimum")
	case u == signs:
		return finding.New(finding.RuleRSASignature, algo, what+" signs with "+algo)
	case u == encrypts:
		return finding.New(finding.RuleRSAKeyTransport, algo, what+" encrypts with "+algo)
	default:
		return finding.New(finding.RuleRSAKey, algo, what+" uses an "+algo+" key")
	}
}

// valueOr returns the literal value of an argument, or def when the argument
// is left out. An argument that is set to something else yields "".
func (r *resource) valueOr(name, def string) string {
	if a, ok := r.attrs[name]; ok {
		return a.value
	}
	return def
}

func tlsPrivateKey(r *resource) (finding.Finding, attr, bool) {
	at := r.attrs["algorithm"]
	const what = "tls_private_key"
	switch at.value {
	case "RSA":
		bits, _ := strconv.Atoi(r.valueOr("rsa_bits", "2048"))
		return rsaKey(bits, what, anyUse), at, true
	case "ECDSA":
		curve := r.valueOr("ecdsa_curve", "P224")
		if curve == "" {
			return finding.New(finding.RuleECKey, "EC", what+" uses an elliptic-curve key"), at, true
		}
		return ecKey(curve, what, anyUse), at, true
	case "ED25519":
		return ed25519Key(what), at, true
	}
	return finding.Finding{}, at, false
}

// kmsKey checks an AWS KMS key whose key spec is in the argument spec.
func kmsKey(spec string) check {
	return func(r *resource) (finding.Finding, attr, bool) {
		u := anyUse
		switch r.valueOr("key_usage", "ENCRYPT_DECRYPT") {
		case "ENCRYPT_DECRYPT":
			u = encrypts
		case "SIGN_VERIFY":
			u = signs
		case "KEY_AGREEMENT":
			u = agrees
		}
		return awsKey(spec, "AWS KMS key", u)(r)
	}
}

// AWS names key types alike across services, as RSA_2048 or as ECC_NIST_P256
// (KMS) and EC_prime256v1 (certificates).
var (
	awsRSA = regexp.MustCompile(`^RSA_(\d+)$`)
	awsEC  = regexp.MustCompile(`^(?:ECC_NIST_|ECC_SECG_|EC_)(\w+)$`)
)

func awsKey(name, what string, u use) check {
	return func(r *resource) (finding.Finding, attr, bool) {
		at := r.attrs[name]
		if m := awsRSA.FindStringSubmatch(at.value); m != nil {
			bits, _ := strconv.Atoi(m[1])
			return rsaKey(bits, what, u), at, true
		}
		if m := awsEC.FindStringSubmatch(at.value); m != nil {
			if m[1] == "EDWARDS25519" {
				return ed25519Key(what), at, true
			}
			return ecKey(m[1], what, u), at, true
		}
		return finding.Finding{}, at, false
	}
}

// defaultELBPolicy is what the API uses for a listener without ssl_policy.
// (The AWS console picks a post-quantum policy, Terraform does not.)
const defaultELBPolicy = "ELBSecurityPolicy-2016-08"

// listener checks the TLS policy of an AWS load balancer listener. Policies
// with ML-KEM groups all have PQ in their name.
func listener(r *resource) (finding.Finding, attr, bool) {
	at, set := r.attrs["ssl_policy"]
	policy, message := at.value, "load balancer policy offers only classical key exchange groups"
	if !set {
		at = r.attrs["protocol"]
		if at.value != "HTTPS" && at.value != "TLS" {
			return finding.Finding{}, at, false
		}
		policy, message = defaultELBPolicy, "listener without ssl_policy gets a default that offers only classical key exchange groups"
	}
	if !strings.HasPrefix(policy, "ELBSecurityPolicy-") || strings.Contains(policy, "-PQ-") {
		return finding.Finding{}, at, false
	}
	f := finding.New(finding.RuleTLSClassicalGroups, policy, message)
	f.Recommendation = "Use a policy with ML-KEM hybrid groups, such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."
	return f, at, true
}

// Cloud KMS algorithm names carry the key's use: RSA_SIGN_PSS_2048_SHA256,
// RSA_DECRYPT_OAEP_3072_SHA256, EC_SIGN_P256_SHA256, KEM_ECDH_P256.
var (
	googleRSA = regexp.MustCompile(`^RSA_(SIGN|DECRYPT)_[A-Z0-9_]*?(\d{4})(?:_|$)`)
	googleEC  = regexp.MustCompile(`^(EC_SIGN|KEM_ECDH)_([A-Z0-9]+)`)
)

func googleKey(name string) check {
	const what = "Cloud KMS key"
	return func(r *resource) (finding.Finding, attr, bool) {
		at := r.attrs[name]
		if m := googleRSA.FindStringSubmatch(at.value); m != nil {
			bits, _ := strconv.Atoi(m[2])
			u := signs
			if m[1] == "DECRYPT" {
				u = encrypts
			}
			return rsaKey(bits, what, u), at, true
		}
		if m := googleEC.FindStringSubmatch(at.value); m != nil {
			switch {
			case m[2] == "ED25519":
				return ed25519Key(what), at, true
			case m[1] == "KEM_ECDH":
				return ecKey(m[2], what, agrees), at, true
			}
			return ecKey(m[2], what, signs), at, true
		}
		return finding.Finding{}, at, false
	}
}

// azureKey checks a Key Vault key or certificate. prefix is the path of the
// block that holds key_type; it is empty for keys, whose curve defaults to
// P-256.
func azureKey(prefix, what string) check {
	return func(r *resource) (finding.Finding, attr, bool) {
		at := r.attrs[prefix+"key_type"]
		switch strings.TrimSuffix(at.value, "-HSM") {
		case "RSA":
			bits, _ := strconv.Atoi(r.valueOr(prefix+"key_size", ""))
			return rsaKey(bits, what, anyUse), at, true
		case "EC":
			def := "P-256"
			if prefix != "" {
				def = "" // certificates may give the size instead of the curve
			}
			curve := r.valueOr(prefix+"curve", def)
			if curve == "" {
				return finding.New(finding.RuleECKey, "EC", what+" uses an elliptic-curve key"), at, true
			}
			return ecKey(curve, what, anyUse), at, true
		}
		return finding.Finding{}, at, false
	}
}
