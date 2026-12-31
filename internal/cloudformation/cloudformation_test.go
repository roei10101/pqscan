package cloudformation

import (
	"fmt"
	"strings"
	"testing"

	"github.com/roei10101/pqscan/internal/finding"
)

func scan(src string) []finding.Finding {
	return Detector{}.Scan("template.yaml", []byte(src))
}

func summary(fs []finding.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s %s @%d:%d", f.RuleID, f.Algorithm, f.Line, f.Column))
	}
	return strings.Join(out, ", ")
}

func TestResources(t *testing.T) {
	tests := []struct {
		name  string
		kind  string
		props string // indented by six spaces, starting on line 5
		want  string
	}{
		{"KMS encryption", "AWS::KMS::Key", "KeySpec: RSA_4096", "PQC001 RSA-4096 @5:16"},
		{"KMS signing", "AWS::KMS::Key", "KeySpec: ECC_NIST_P384\n      KeyUsage: SIGN_VERIFY", "PQC005 ECDSA P-384 @5:16"},
		{"KMS key agreement", "AWS::KMS::Key", "KeyUsage: KEY_AGREEMENT\n      KeySpec: ECC_NIST_P256", "PQC002 ECDH P-256 @6:16"},
		{"KMS usage by reference", "AWS::KMS::Key", "KeySpec: RSA_2048\n      KeyUsage: !Ref Usage", "PQC008 RSA-2048 @5:16"},
		{"KMS symmetric", "AWS::KMS::Key", "EnableKeyRotation: true", ""},
		{"KMS ML-DSA", "AWS::KMS::Key", "KeySpec: ML_DSA_65\n      KeyUsage: SIGN_VERIFY", ""},

		{"ACM", "AWS::CertificateManager::Certificate", "KeyAlgorithm: EC_prime256v1", "PQC009 EC P-256 @5:21"},
		{"private CA", "AWS::ACMPCA::CertificateAuthority", "KeyAlgorithm: RSA_2048\n      SigningAlgorithm: SHA256WITHRSA", "PQC004 RSA-2048 @5:21"},

		{"key pair default", "AWS::EC2::KeyPair", "KeyName: ops", "PQC008 RSA @3:11"},
		{"key pair RSA", "AWS::EC2::KeyPair", "KeyType: rsa", "PQC008 RSA @5:16"},
		{"key pair Ed25519", "AWS::EC2::KeyPair", "KeyType: ed25519", "PQC006 Ed25519 @5:16"},
		{"key pair imported", "AWS::EC2::KeyPair", "PublicKeyMaterial: !Ref Key", ""},
		{"key pair by reference", "AWS::EC2::KeyPair", "KeyType: !Ref KeyType", ""},

		{"listener policy", "AWS::ElasticLoadBalancingV2::Listener", "SslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06\n      Protocol: HTTPS", "PQC013 ELBSecurityPolicy-TLS13-1-2-2021-06 @5:18"},
		{"listener hybrid policy", "AWS::ElasticLoadBalancingV2::Listener", "SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\n      Protocol: HTTPS", ""},
		{"listener default", "AWS::ElasticLoadBalancingV2::Listener", "Protocol: TLS", "PQC013 ELBSecurityPolicy-2016-08 @5:17"},
		{"listener without TLS", "AWS::ElasticLoadBalancingV2::Listener", "Protocol: HTTP", ""},
		{"listener short condition", "AWS::ElasticLoadBalancingV2::Listener", "Protocol: HTTPS\n      SslPolicy: !If\n        - Hybrid\n        - !Ref New\n        - ELBSecurityPolicy-2016-08", ""},
		{"listener long condition", "AWS::ElasticLoadBalancingV2::Listener", "Protocol: HTTPS\n      SslPolicy:\n        Fn::If: [Hybrid, a, ELBSecurityPolicy-2016-08]", ""},
		{"listener with a macro", "AWS::ElasticLoadBalancingV2::Listener", "Protocol: HTTPS\n      Fn::Transform:\n        Name: AWS::Include", ""},
		{"listener with a merge key", "AWS::ElasticLoadBalancingV2::Listener", "<<: *tls\n      Protocol: HTTPS", ""},

		{"other resource", "AWS::S3::Bucket", "KeySpec: RSA_2048", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := "Resources:\n  Thing:\n    Type: " + tt.kind + "\n    Properties:\n      " + tt.props + "\n"
			if got := summary(scan(src)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTemplates(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string
	}{
		{"no properties", "Resources:\n  K:\n    Type: AWS::EC2::KeyPair\n", "PQC008 RSA @3:11"},
		{"properties in braces", "Resources:\n  K:\n    Type: AWS::EC2::KeyPair\n    Properties: {KeyType: ed25519}\n", ""},
		{"type after properties", "Resources:\n  K:\n    Properties:\n      KeySpec: RSA_2048\n    Type: AWS::KMS::Key\n", "PQC001 RSA-2048 @4:16"},
		{"resources stay apart", "Resources:\n  A:\n    Type: AWS::KMS::Key\n    Properties:\n      KeyUsage: SIGN_VERIFY\n  B:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n", "PQC001 RSA-2048 @9:16"},
		{"outside Resources", "# Resources\nMappings:\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n", ""},
		{"JSON", `{
  "Resources": {
    "L": {
      "Properties": {
        "Certificates": [{"CertificateArn": {"Ref": "Cert"}}],
        "Port": 443,
        "Protocol": "HTTPS"
      },
      "Type": "AWS::ElasticLoadBalancingV2::Listener"
    },
    "K": {"Type": "AWS::KMS::Key", "Properties": {"KeySpec": "ECC_SECG_P256K1", "KeyUsage": "SIGN_VERIFY"}}
  }
}`, "PQC013 ELBSecurityPolicy-2016-08 @7:21, PQC005 ECDSA secp256k1 @11:62"},
		{"JSON condition", `{"Resources": {"L": {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {"Protocol": "TLS", "SslPolicy": {"Fn::If": ["A", "b", "c"]}}}}}`, ""},
		{"JSON cut off", `{"Resources": {"K": {"Type": "AWS::KMS::Key", "Properties": {"KeySpec": "RSA_2048",`, "PQC001 RSA-2048 @1:73"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := summary(scan(tt.src)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMatch(t *testing.T) {
	for path, want := range map[string]bool{
		"infra/app.yaml": true, "app.YML": true, "cdk.out/App.template.json": true, "vpc.template": true,
		"main.tf": false, "json": false,
	} {
		if got := (Detector{}).Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}

// Any file called .json reaches the reader, so it must not panic or place a
// value outside the file.
func FuzzParseJSON(f *testing.F) {
	for _, s := range []string{`{"a": [1, {"b": null}], "c": "é"}`, `[[]]`, `{"a"`, `{"a": }`, `}`, `1 2`, `{"a": tru`, "{}{\"a\":\n1}"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		lines := strings.Split(src, "\n")
		for _, e := range parseJSON([]byte(src)) {
			if e.Line < 1 || e.Line > len(lines) || e.Column < 1 || e.Column > len(lines[e.Line-1])+1 {
				t.Fatalf("%+v is outside the source %q", e, src)
			}
		}
	})
}
