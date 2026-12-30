package kubernetes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"github.com/roei10101/pqscan/internal/finding"
)

func scan(src string) []finding.Finding {
	return Detector{}.Scan("deploy/app.yaml", []byte(src))
}

func summary(fs []finding.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s %s @%d:%d", f.RuleID, f.Algorithm, f.Line, f.Column))
	}
	return strings.Join(out, ", ")
}

func TestCertificate(t *testing.T) {
	tests := []struct {
		name string
		spec string
		want string
	}{
		{"default", "  dnsNames: [a.example]", "PQC008 RSA @2:7"},
		{"size only", "  privateKey:\n    size: 4096", "PQC008 RSA-4096 @5:11"},
		{"RSA", "  privateKey:\n    algorithm: RSA", "PQC008 RSA @5:16"},
		{"RSA size", "  privateKey:\n    algorithm: RSA\n    size: 3072", "PQC008 RSA-3072 @5:16"},
		{"RSA weak", "  privateKey:\n    algorithm: RSA\n    size: 1024", "PQC010 RSA-1024 @5:16"},
		{"ECDSA", "  privateKey:\n    algorithm: ECDSA\n    size: 256", "PQC009 EC P-256 @5:16"},
		{"ECDSA default size", "  privateKey:\n    algorithm: ECDSA", "PQC009 EC @5:16"},
		{"Ed25519", "  privateKey:\n    algorithm: Ed25519", "PQC006 Ed25519 @5:16"},
		{"ML-DSA", "  privateKey:\n    algorithm: MLDSA\n    size: 65", ""},
		{"templated", "  privateKey:\n    algorithm: {{ .Values.algorithm }}", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n" + tt.spec + "\n"
			if got := summary(scan(src)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestObjects(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string
	}{
		{"Knative certificate", "apiVersion: networking.internal.knative.dev/v1alpha1\nkind: Certificate\nspec:\n  secretName: x", ""},
		{"not a manifest", "# apiVersion\nkind: Certificate\nspec:\n  secretName: x", ""},

		{"Traefik classical", "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  curvePreferences:\n    - X25519\n    - CurveP256", "PQC013 X25519:CurveP256 @5:7"},
		{"Traefik hybrid", "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  curvePreferences:\n    - X25519\n    - X25519MLKEM768", ""},
		{"Traefik templated group", "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  curvePreferences:\n    - {{ .Values.first }}\n    - X25519", ""},
		{"Traefik suites", "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  cipherSuites:\n    - TLS_AES_128_GCM_SHA256\n    - TLS_RSA_WITH_AES_128_CBC_SHA\n    - TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
			"PQC001 TLS_RSA_WITH_AES_128_CBC_SHA @6:7, PQC012 TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA @7:7"},
		{"Envoy Gateway", "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: ClientTrafficPolicy\nspec:\n  tls:\n    ecdhCurves: [X25519, P-256]", "PQC013 X25519:P-256 @5:18"},
		{"Istio servers are judged apart", "apiVersion: networking.istio.io/v1\nkind: Gateway\nspec:\n  servers:\n  - tls:\n      ecdhCurves: [X25519MLKEM768]\n    port: 1\n  - tls:\n      ecdhCurves: [P-256]", "PQC013 P-256 @9:20"},
		{"Istio mesh", "apiVersion: install.istio.io/v1alpha1\nkind: IstioOperator\nspec:\n  meshConfig:\n    tlsDefaults:\n      ecdhCurves:\n      - P-256", "PQC013 P-256 @7:9"},
		{"list outside spec", "apiVersion: networking.istio.io/v1\nkind: Gateway\nstatus:\n  ecdhCurves: [P-256]", ""},

		{"ALB policy", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS13-1-2-2021-06", "PQC013 ELBSecurityPolicy-TLS13-1-2-2021-06 @5:43"},
		{"NLB hybrid policy", "apiVersion: v1\nkind: Service\nmetadata:\n  annotations:\n    service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", ""},
		{"AWS Gateway API policy", "apiVersion: gateway.k8s.aws/v1beta1\nkind: LoadBalancerConfiguration\nspec:\n  listenerConfigurations:\n    - protocolPort: HTTPS:443\n      sslPolicy: ELBSecurityPolicy-2016-08", "PQC013 ELBSecurityPolicy-2016-08 @6:18"},
		{"ingress-nginx annotation", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-ciphers: \"ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA\"", "PQC012 RC4-SHA @5:46"},
		{"ingress-nginx settings", "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-ecdh-curve: X25519:prime256v1\n  ssl-ciphers: AES128-SHA", "PQC013 X25519:prime256v1 @4:19, PQC001 AES128-SHA @5:16"},
		{"ingress-nginx default", "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-ecdh-curve: \"auto\"", ""},

		{"embedded nginx.conf", "apiVersion: v1\nkind: ConfigMap\ndata:\n  nginx.conf: |\n    server {\n      ssl_ecdh_curve X25519;\n    }", "PQC013 X25519 @6:22"},
		{"embedded sshd_config", "apiVersion: v1\nkind: ConfigMap\ndata:\n  sshd_config: |\n    Port 22\n    KexAlgorithms curve25519-sha256", "PQC014 curve25519-sha256 @6:19"},
		{"embedded script", "apiVersion: v1\nkind: ConfigMap\ndata:\n  notes.txt: |\n    ssl_ecdh_curve X25519;", ""},
		{"second document", "apiVersion: v1\nkind: Namespace\n---\napiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  secretName: x", "PQC008 RSA @5:7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := summary(scan(tt.src)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func newKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestKeysInSecrets(t *testing.T) {
	key := newKeyPEM(t)
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	indented := strings.ReplaceAll(strings.TrimSpace(key), "\n", "\n    ")

	for name, src := range map[string]string{
		"base64":      "apiVersion: v1\nkind: Secret\ndata:\n  tls.key: " + encoded + "\n",
		"stringData":  "apiVersion: v1\nkind: Secret\nstringData:\n  id: |\n    " + indented + "\n",
		"in a config": "apiVersion: v1\nkind: ConfigMap\ndata:\n  id: |\n    " + indented + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			fs := scan(src)
			if len(fs) != 1 || fs[0].Algorithm != "EC P-256" {
				t.Fatalf("got %+v, want one EC P-256 key", fs)
			}
			if strings.Contains(fs[0].Snippet, encoded[:20]) {
				t.Errorf("the snippet shows the private key: %q", fs[0].Snippet)
			}
		})
	}
}

func TestValuesThatAreNotKeys(t *testing.T) {
	src := "apiVersion: v1\nkind: Secret\ndata:\n  password: aHVudGVyMg==\n  tls.crt: \"\"\n  tls.key: not base64!\n"
	if fs := scan(src); len(fs) != 0 {
		t.Errorf("got %s, want nothing", summary(fs))
	}
}

func TestMatch(t *testing.T) {
	for path, want := range map[string]bool{"a/app.yaml": true, "app.YML": true, "app.json": false, "yaml": false} {
		if got := (Detector{}).Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}
