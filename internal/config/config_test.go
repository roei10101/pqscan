package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/roei10101/pqscan/internal/finding"
)

func summary(fs []finding.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "%d:%s:%s\n", f.Line, f.RuleID, f.Algorithm)
	}
	return b.String()
}

func check(t *testing.T, file, src, want string) {
	t.Helper()
	if got := summary(Detector{}.Scan(file, []byte(src))); got != want {
		t.Errorf("%s:\n got:\n%s\nwant:\n%s", file, got, want)
	}
}

func TestMatch(t *testing.T) {
	d := Detector{}
	for path, want := range map[string]bool{
		"etc/nginx/nginx.conf":                      true,
		"deploy/default.conf.template":              true,
		"conf/httpd-ssl.conf":                       true,
		"haproxy.cfg":                               true,
		"openssl.cnf":                               true,
		"jre/conf/security/java.security":           true,
		"src/main/resources/application.properties": true,
		"main.go":    false,
		"README.md":  false,
		"config.yml": false,
	} {
		if got := d.Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestNginx(t *testing.T) {
	check(t, "nginx.conf", `server {
    listen 443 ssl;
    ssl_ecdh_curve X25519:prime256v1:secp384r1;
    ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:AES128-GCM-SHA256:DES-CBC3-SHA:!aNULL:!MD5';
    # ssl_ecdh_curve secp384r1;
}
`, "3:PQC013:X25519:prime256v1:secp384r1\n4:PQC001:AES128-GCM-SHA256\n4:PQC012:DES-CBC3-SHA\n")

	check(t, "pq.conf", `ssl_ecdh_curve X25519MLKEM768:X25519;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305;
`, "")
	check(t, "auto.conf", "ssl_ecdh_curve auto;\n", "")
}

func TestApache(t *testing.T) {
	check(t, "ssl.conf", `<VirtualHost *:443>
  SSLCipherSuite HIGH:!aNULL:RC4-SHA:kRSA
  SSLOpenSSLConfCmd Curves secp384r1
</VirtualHost>
`, "2:PQC001:kRSA\n2:PQC012:RC4-SHA\n3:PQC013:secp384r1\n")
}

func TestHAProxy(t *testing.T) {
	check(t, "haproxy.cfg", `global
    ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA
    ssl-default-bind-curves X25519:P-256
frontend https
    bind :443 ssl crt /etc/ssl/site.pem curves X25519MLKEM768:X25519
`, "2:PQC001:AES256-SHA\n3:PQC013:X25519:P-256\n")
}

func TestOpenSSLAndJava(t *testing.T) {
	check(t, "openssl.cnf", `[system_default_sect]
MinProtocol = TLSv1.2
CipherString = DEFAULT:@SECLEVEL=2
Groups = x25519:secp256r1
`, "4:PQC013:x25519:secp256r1\n")

	check(t, "java.security", `jdk.tls.namedGroups="x25519, secp256r1, ffdhe2048"
`, "1:PQC013:x25519:secp256r1:ffdhe2048\n")
}

func TestCipherListTruncates(t *testing.T) {
	fs := CheckCiphers("x", "AES128-SHA:AES256-SHA:CAMELLIA128-SHA:SEED-SHA:TLS_RSA_WITH_AES_128_CBC_SHA")
	if len(fs) != 1 || fs[0].Algorithm != "AES128-SHA, AES256-SHA, CAMELLIA128-SHA, …" {
		t.Errorf("got %+v", fs)
	}
}
