package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/walk"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func summary(fs []finding.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "%s:%d:%s\n", f.File, f.Line, f.RuleID)
	}
	return b.String()
}

func TestRunAcrossDetectors(t *testing.T) {
	root := writeTree(t, map[string]string{
		"svc/main.go":       "package main\n\nvar k, _ = rsa.GenerateKey(rand.Reader, 4096)\n",
		"deploy/nginx.conf": "ssl_ecdh_curve secp384r1;\n",
		"app/hash.py":       "import hashlib\nh = hashlib.sha1(b'x')\n",
		"infra/kms.tf":      "resource \"tls_private_key\" \"ca\" {\n  algorithm = \"RSA\"\n}\n",
		"README.md":         "rsa.GenerateKey is mentioned in docs but not scanned\n",
		"bin/tool.go":       "package main\x00rsa.GenerateKey(rand.Reader, 1024)",
	})
	res, err := Run([]string{root}, Options{Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	want := "app/hash.py:2:PQC011\ndeploy/nginx.conf:1:PQC013\ninfra/kms.tf:2:PQC008\nsvc/main.go:3:PQC008\n"
	if got := summary(res.Findings); got != want {
		t.Errorf("findings:\n%s\nwant:\n%s", got, want)
	}
	if res.FilesScanned != 4 {
		t.Errorf("FilesScanned = %d, want 4 (README unmatched, binary skipped)", res.FilesScanned)
	}
}

func TestMinSeverity(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.go": "package a\n\nvar _ = ed25519.Sign\nvar _ = rsa.EncryptOAEP\n",
	})
	res, err := Run([]string{root}, Options{MinSeverity: finding.SeverityHigh})
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(res.Findings); got != "a.go:4:PQC001\n" {
		t.Errorf("got %q", got)
	}
}

func TestInlineSuppression(t *testing.T) {
	src := `package a

var a = md5.New() // pqscan:ignore
// pqscan:ignore PQC011 -- interoperability with a legacy partner API
var b = sha1.New()
var c = sha1.New() // pqscan:ignore PQC002
var d = rc4.NewCipher // pqscan:ignore PQC011, PQC012
var e = md5.New()
`
	root := writeTree(t, map[string]string{"a.go": src})
	res, err := Run([]string{root}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := summary(res.Findings), "a.go:6:PQC011\na.go:8:PQC011\n"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestExcludeAndErrors(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.go":          "package a\nvar _ = md5.New()\n",
		"testdata/b.go": "package b\nvar _ = md5.New()\n",
	})
	res, err := Run([]string{root}, Options{Walk: walk.Options{Exclude: []string{"testdata"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(res.Findings); got != "a.go:2:PQC011\n" {
		t.Errorf("got %q", got)
	}
	if _, err := Run([]string{filepath.Join(root, "missing")}, Options{}); err == nil {
		t.Error("missing root: want error")
	}
}

func TestUnreadableFileIsAWarning(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read any file")
	}
	root := writeTree(t, map[string]string{"locked.go": "package x"})
	if err := os.Chmod(filepath.Join(root, "locked.go"), 0); err != nil {
		t.Fatal(err)
	}
	res, err := Run([]string{root}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.HasPrefix(res.Warnings[0], "locked.go:") {
		t.Errorf("warnings = %q", res.Warnings)
	}
}

// binaryAware stands in for a detector that reads binary formats.
type binaryAware struct{ binary bool }

func (binaryAware) Name() string           { return "fake" }
func (binaryAware) Match(path string) bool { return strings.HasSuffix(path, ".bin") }
func (d binaryAware) ScansBinary() bool    { return d.binary }
func (binaryAware) Scan(display string, _ []byte) []finding.Finding {
	f := finding.New(finding.RuleRSAKey, "RSA", "binary blob")
	f.File, f.Line, f.Column = display, 1, 1
	return []finding.Finding{f}
}

func TestBinaryFilesOnlyReachDetectorsThatOptIn(t *testing.T) {
	root := writeTree(t, map[string]string{"blob.bin": "\x30\x82\x00\x00pqscan:ignore"})
	for _, c := range []struct {
		binary bool
		want   string
	}{
		{false, ""},
		// The ignore marker inside binary data is not a comment.
		{true, "blob.bin:1:PQC008\n"},
	} {
		res, err := Run([]string{root}, Options{Detectors: []Detector{binaryAware{binary: c.binary}}})
		if err != nil {
			t.Fatal(err)
		}
		if got := summary(res.Findings); got != c.want {
			t.Errorf("ScansBinary=%v: findings %q, want %q", c.binary, got, c.want)
		}
	}
}

func TestDERCertificateEndToEnd(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "svc"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(der, []byte{0}) {
		t.Fatal("test certificate has no NUL byte, so it would not exercise the binary path")
	}
	root := writeTree(t, map[string]string{"certs/svc.der": string(der)})
	res, err := Run([]string{root}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(res.Findings); got != "certs/svc.der:1:PQC009\n" {
		t.Errorf("findings %q", got)
	}
}
