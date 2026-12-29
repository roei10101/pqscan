package terraform

import (
	"fmt"
	"strings"
	"testing"

	"github.com/roei10101/pqscan/internal/finding"
)

func TestDetector(t *testing.T) {
	tests := []struct {
		name string
		kind string
		body string
		want string // "rule algorithm", empty for no finding
	}{
		{"tls RSA default size", "tls_private_key", `algorithm = "RSA"`, "PQC008 RSA-2048"},
		{"tls RSA size", "tls_private_key", "algorithm = \"RSA\"\nrsa_bits = 4096", "PQC008 RSA-4096"},
		{"tls RSA weak", "tls_private_key", "algorithm = \"RSA\"\nrsa_bits = 1024", "PQC010 RSA-1024"},
		{"tls RSA variable size", "tls_private_key", "algorithm = \"RSA\"\nrsa_bits = var.bits", "PQC008 RSA"},
		{"tls ECDSA default curve", "tls_private_key", `algorithm = "ECDSA"`, "PQC009 EC P-224"},
		{"tls ECDSA variable curve", "tls_private_key", "algorithm = \"ECDSA\"\necdsa_curve = var.c", "PQC009 EC"},
		{"tls Ed25519", "tls_private_key", `algorithm = "ED25519"`, "PQC006 Ed25519"},
		{"tls variable", "tls_private_key", `algorithm = var.algorithm`, ""},

		{"kms symmetric", "aws_kms_key", `description = "RSA_2048"`, ""},
		{"kms RSA default usage", "aws_kms_key", `customer_master_key_spec = "RSA_4096"`, "PQC001 RSA-4096"},
		{"kms RSA signing", "aws_kms_key", "key_usage = \"SIGN_VERIFY\"\ncustomer_master_key_spec = \"RSA_3072\"", "PQC004 RSA-3072"},
		{"kms RSA variable usage", "aws_kms_key", "key_usage = var.u\ncustomer_master_key_spec = \"RSA_3072\"", "PQC008 RSA-3072"},
		{"kms ECDSA", "aws_kms_key", "key_usage = \"SIGN_VERIFY\"\ncustomer_master_key_spec = \"ECC_NIST_P384\"", "PQC005 ECDSA P-384"},
		{"kms ECDH", "aws_kms_key", "key_usage = \"KEY_AGREEMENT\"\ncustomer_master_key_spec = \"ECC_NIST_P256\"", "PQC002 ECDH P-256"},
		{"kms secp256k1", "aws_kms_key", "key_usage = \"SIGN_VERIFY\"\ncustomer_master_key_spec = \"ECC_SECG_P256K1\"", "PQC005 ECDSA secp256k1"},
		{"kms Ed25519", "aws_kms_key", "key_usage = \"SIGN_VERIFY\"\ncustomer_master_key_spec = \"ECC_NIST_EDWARDS25519\"", "PQC006 Ed25519"},
		{"kms ML-DSA", "aws_kms_key", "key_usage = \"SIGN_VERIFY\"\ncustomer_master_key_spec = \"ML_DSA_65\"", ""},
		{"kms HMAC", "aws_kms_key", `customer_master_key_spec = "HMAC_384"`, ""},
		{"kms external", "aws_kms_external_key", "key_usage = \"SIGN_VERIFY\"\nkey_spec = \"RSA_2048\"", "PQC004 RSA-2048"},

		{"acm EC", "aws_acm_certificate", `key_algorithm = "EC_prime256v1"`, "PQC009 EC P-256"},
		{"private CA", "aws_acmpca_certificate_authority", "certificate_authority_configuration {\nkey_algorithm = \"RSA_4096\"\n}", "PQC004 RSA-4096"},
		{"private CA ML-DSA", "aws_acmpca_certificate_authority", "certificate_authority_configuration {\nkey_algorithm = \"ML_DSA_65\"\n}", ""},

		{"listener classical", "aws_lb_listener", `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"`, "PQC013 ELBSecurityPolicy-TLS13-1-2-2021-06"},
		{"listener hybrid", "aws_lb_listener", `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"`, ""},
		{"listener default", "aws_alb_listener", `protocol = "HTTPS"`, "PQC013 ELBSecurityPolicy-2016-08"},
		{"listener variable policy", "aws_lb_listener", "protocol = \"TLS\"\nssl_policy = var.policy", ""},
		{"listener without TLS", "aws_lb_listener", `protocol = "HTTP"`, ""},

		{"google RSA-PSS", "google_kms_crypto_key", "version_template {\nalgorithm = \"RSA_SIGN_PSS_2048_SHA256\"\n}", "PQC004 RSA-2048"},
		{"google raw PKCS1", "google_kms_crypto_key", "version_template {\nalgorithm = \"RSA_SIGN_RAW_PKCS1_3072\"\n}", "PQC004 RSA-3072"},
		{"google OAEP", "google_kms_crypto_key", "version_template {\nalgorithm = \"RSA_DECRYPT_OAEP_4096_SHA512\"\n}", "PQC001 RSA-4096"},
		{"google ECDSA", "google_kms_crypto_key", "version_template {\nalgorithm = \"EC_SIGN_P384_SHA384\"\n}", "PQC005 ECDSA P-384"},
		{"google secp256k1", "google_kms_crypto_key", "version_template {\nalgorithm = \"EC_SIGN_SECP256K1_SHA256\"\n}", "PQC005 ECDSA secp256k1"},
		{"google Ed25519", "google_kms_crypto_key", "version_template {\nalgorithm = \"EC_SIGN_ED25519\"\n}", "PQC006 Ed25519"},
		{"google ECDH", "google_kms_crypto_key", "version_template {\nalgorithm = \"KEM_ECDH_P256\"\n}", "PQC002 ECDH P-256"},
		{"google hybrid KEM", "google_kms_crypto_key", "version_template {\nalgorithm = \"KEM_XWING\"\n}", ""},
		{"google ML-DSA", "google_kms_crypto_key", "version_template {\nalgorithm = \"PQ_SIGN_ML_DSA_65\"\n}", ""},
		{"google symmetric", "google_kms_crypto_key", "version_template {\nalgorithm = \"GOOGLE_SYMMETRIC_ENCRYPTION\"\n}", ""},

		{"azure RSA", "azurerm_key_vault_key", "key_type = \"RSA-HSM\"\nkey_size = 3072", "PQC008 RSA-3072"},
		{"azure EC default curve", "azurerm_key_vault_key", `key_type = "EC"`, "PQC009 EC P-256"},
		{"azure secp256k1", "azurerm_key_vault_key", "key_type = \"EC\"\ncurve = \"P-256K\"", "PQC009 EC secp256k1"},
		{"azure symmetric", "azurerm_key_vault_managed_hardware_security_module_key", `key_type = "oct-HSM"`, ""},
		{"azure certificate", "azurerm_key_vault_certificate", "certificate_policy {\nkey_properties {\nkey_type = \"RSA\"\nkey_size = 2048\n}\n}", "PQC008 RSA-2048"},
		{"azure certificate EC by size", "azurerm_key_vault_certificate", "certificate_policy {\nkey_properties {\nkey_type = \"EC\"\nkey_size = 384\n}\n}", "PQC009 EC"},

		{"other resource", "aws_instance", `algorithm = "RSA"`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := fmt.Sprintf("resource %q \"x\" {\n%s\n}\n", tt.kind, tt.body)
			var got []string
			for _, f := range (Detector{}).Scan("main.tf", []byte(src)) {
				got = append(got, f.RuleID+" "+f.Algorithm)
			}
			if s := strings.Join(got, ", "); s != tt.want {
				t.Errorf("got %q, want %q", s, tt.want)
			}
		})
	}
}

func TestFindingPointsAtTheArgument(t *testing.T) {
	src := "resource \"aws_kms_key\" \"jwt\" {\n  key_usage = \"SIGN_VERIFY\"\n  customer_master_key_spec = \"ECC_NIST_P256\"\n}\n"
	fs := Detector{}.Scan("infra/kms.tf", []byte(src))
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	f := fs[0]
	if f.Location() != "infra/kms.tf:3:3" || f.Snippet != `customer_master_key_spec = "ECC_NIST_P256"` {
		t.Errorf("found at %s: %q", f.Location(), f.Snippet)
	}
}

func TestListenerFindingIsATLSSetting(t *testing.T) {
	fs := Detector{}.Scan("lb.tf", []byte("resource \"aws_lb_listener\" \"x\" {\n  protocol = \"TLS\"\n}\n"))
	if len(fs) != 1 || fs[0].Asset != finding.AssetTLS || !strings.Contains(fs[0].Recommendation, "-PQ-") {
		t.Errorf("got %+v, want one TLS finding that names a hybrid policy", fs)
	}
}

func TestMatch(t *testing.T) {
	for path, want := range map[string]bool{"a/main.tf": true, "main.tofu": true, "main.tfvars": false, "main.tf.json": false, "tf": false} {
		if got := (Detector{}).Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}
