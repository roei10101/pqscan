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

	"github.com/roei10101/pqscan/internal/cloudkey"
	"github.com/roei10101/pqscan/internal/config"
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
	"aws_acm_certificate":              awsKey("key_algorithm", "ACM certificate", cloudkey.AnyUse),
	"aws_acmpca_certificate_authority": awsKey("certificate_authority_configuration.key_algorithm", "AWS private CA", cloudkey.Signs),
	"aws_lb_listener":                  listener,
	"aws_alb_listener":                 listener,
	"google_kms_crypto_key":            googleKey("version_template.algorithm"),
	"azurerm_key_vault_key":            azureKey("", "Key Vault key"),
	"azurerm_key_vault_certificate":    azureKey("certificate_policy.key_properties.", "Key Vault certificate"),
	"azurerm_key_vault_managed_hardware_security_module_key": azureKey("", "Managed HSM key"),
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
		return cloudkey.RSA(bits, what, cloudkey.AnyUse), at, true
	case "ECDSA":
		curve := r.valueOr("ecdsa_curve", "P224")
		if curve == "" {
			return finding.New(finding.RuleECKey, "EC", what+" uses an elliptic-curve key"), at, true
		}
		return cloudkey.EC(curve, what, cloudkey.AnyUse), at, true
	case "ED25519":
		return cloudkey.Ed25519(what), at, true
	}
	return finding.Finding{}, at, false
}

// kmsKey checks an AWS KMS key whose key spec is in the argument spec.
func kmsKey(spec string) check {
	return func(r *resource) (finding.Finding, attr, bool) {
		u := cloudkey.KMSUse(r.valueOr("key_usage", "ENCRYPT_DECRYPT"))
		return awsKey(spec, "AWS KMS key", u)(r)
	}
}

// awsKey checks an argument that names a key type the way AWS does.
func awsKey(name, what string, u cloudkey.Use) check {
	return func(r *resource) (finding.Finding, attr, bool) {
		at := r.attrs[name]
		f, ok := cloudkey.AWS(at.value, what, u)
		return f, at, ok
	}
}

// listener checks the TLS policy of an AWS load balancer listener.
func listener(r *resource) (finding.Finding, attr, bool) {
	at, set := r.attrs["ssl_policy"]
	policy, message := at.value, "load balancer policy offers only classical key exchange groups"
	if !set {
		at = r.attrs["protocol"]
		if at.value != "HTTPS" && at.value != "TLS" {
			return finding.Finding{}, at, false
		}
		policy, message = config.DefaultELBPolicy, "listener without ssl_policy gets a default that offers only classical key exchange groups"
	}
	f, ok := config.CheckELBPolicy(policy, message)
	return f, at, ok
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
			u := cloudkey.Signs
			if m[1] == "DECRYPT" {
				u = cloudkey.Encrypts
			}
			return cloudkey.RSA(bits, what, u), at, true
		}
		if m := googleEC.FindStringSubmatch(at.value); m != nil {
			switch {
			case m[2] == "ED25519":
				return cloudkey.Ed25519(what), at, true
			case m[1] == "KEM_ECDH":
				return cloudkey.EC(m[2], what, cloudkey.Agrees), at, true
			}
			return cloudkey.EC(m[2], what, cloudkey.Signs), at, true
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
			return cloudkey.RSA(bits, what, cloudkey.AnyUse), at, true
		case "EC":
			def := "P-256"
			if prefix != "" {
				def = "" // certificates may give the size instead of the curve
			}
			curve := r.valueOr(prefix+"curve", def)
			if curve == "" {
				return finding.New(finding.RuleECKey, "EC", what+" uses an elliptic-curve key"), at, true
			}
			return cloudkey.EC(curve, what, cloudkey.AnyUse), at, true
		}
		return finding.Finding{}, at, false
	}
}
