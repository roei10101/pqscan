package keys

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/roei10101/pqscan/internal/finding"
)

// Key material is generated at test time so the repository never contains
// private keys, not even throwaway ones.

var (
	rsaOnce     sync.Once
	rsa2048     *rsa.PrivateKey
	rsa1024     *rsa.PrivateKey
	rsaGenError error
)

func rsaKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	rsaOnce.Do(func() {
		rsa2048, rsaGenError = rsa.GenerateKey(rand.Reader, 2048)
		if rsaGenError == nil {
			rsa1024, rsaGenError = rsa.GenerateKey(rand.Reader, 1024)
		}
	})
	if rsaGenError != nil {
		t.Fatal(rsaGenError)
	}
	return rsa2048, rsa1024
}

func pemBlock(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func selfSigned(t *testing.T, key crypto.Signer, cn string, notAfter time.Time, sigAlg x509.SignatureAlgorithm) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: cn},
		NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:           notAfter,
		SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pemBlock("CERTIFICATE", der)
}

func summary(fs []finding.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "%d:%s:%s\n", f.Line, f.RuleID, f.Algorithm)
	}
	return b.String()
}

func check(t *testing.T, file, content, want string) []finding.Finding {
	t.Helper()
	fs := Detector{}.Scan(file, []byte(content))
	if got := summary(fs); got != want {
		t.Errorf("%s:\n got:\n%s\nwant:\n%s", file, got, want)
	}
	return fs
}

func TestMatch(t *testing.T) {
	d := Detector{}
	for path, want := range map[string]bool{
		"certs/server.crt": true, "tls.key": true, "ca.PEM": true, "id_ed25519.pub": true,
		".ssh/authorized_keys": true, "main.go": false, "notes.txt": false,
	} {
		if got := d.Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestCertificateBundle(t *testing.T) {
	strong, _ := rsaKeys(t)
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := selfSigned(t, ec, "api.example.com", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), x509.ECDSAWithSHA384)
	root := selfSigned(t, strong, "Example Root CA", time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA256WithRSA)
	bundle := leaf + root
	rootLine := strings.Count(leaf, "\n") + 1

	fs := check(t, "chain.pem", bundle, fmt.Sprintf("1:PQC009:EC P-384\n%d:PQC008:RSA-2048\n", rootLine))
	if !strings.Contains(fs[0].Message, `"api.example.com" (expires 2027-01-01)`) {
		t.Errorf("leaf message: %q", fs[0].Message)
	}
	if !strings.Contains(fs[1].Message, "2035 cut-off") {
		t.Errorf("root message should mention the 2035 cut-off: %q", fs[1].Message)
	}
}

func TestSHA1SignedCertificate(t *testing.T) {
	_, weak := rsaKeys(t)
	cert := selfSigned(t, weak, "legacy", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA1WithRSA)
	check(t, "legacy.crt", cert, "1:PQC010:RSA-1024\n1:PQC011:SHA-1\n")
}

func TestPrivateAndPublicKeys(t *testing.T) {
	strong, weak := rsaKeys(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xDER, err := x509.MarshalPKIXPublicKey(x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	parts := []string{
		pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(weak)),
		pemBlock("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&strong.PublicKey)),
		pemBlock("EC PRIVATE KEY", ecDER),
		pemBlock("PRIVATE KEY", edDER),
		pemBlock("PUBLIC KEY", xDER),
		pemBlock("DSA PRIVATE KEY", []byte{0x30, 0x00}),
	}
	var want strings.Builder
	line := 1
	algos := []string{"PQC010:RSA-1024", "PQC008:RSA-2048", "PQC009:EC P-256", "PQC006:Ed25519", "PQC002:ECDH X25519", "PQC007:DSA"}
	for i, p := range parts {
		fmt.Fprintf(&want, "%d:%s\n", line, algos[i])
		line += strings.Count(p, "\n")
	}
	check(t, "keys.pem", strings.Join(parts, ""), want.String())
}

func TestMalformedAndUnknownBlocks(t *testing.T) {
	content := "-----BEGIN CERTIFICATE-----\nnot base64 at all!\n" +
		pemBlock("CERTIFICATE", []byte("garbage")) +
		pemBlock("ENCRYPTED PRIVATE KEY", []byte("opaque")) +
		"-----BEGIN "
	check(t, "broken.pem", content, "")
}

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func sshRSABlob(k *rsa.PublicKey) []byte {
	blob := sshString([]byte("ssh-rsa"))
	blob = append(blob, sshString(big.NewInt(int64(k.E)).Bytes())...)
	return append(blob, sshString(append([]byte{0}, k.N.Bytes()...))...)
}

func TestSSHPublicKeys(t *testing.T) {
	_, weak := rsaKeys(t)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edBlob := append(sshString([]byte("ssh-ed25519")), sshString(edPub)...)
	ecBlob := append(sshString([]byte("ecdsa-sha2-nistp256")), sshString([]byte("nistp256"))...)
	b64 := base64.StdEncoding.EncodeToString

	content := strings.Join([]string{
		"ssh-rsa " + b64(sshRSABlob(&weak.PublicKey)) + " deploy@ci",
		`no-pty,command="/bin/backup" ssh-ed25519 ` + b64(edBlob) + " backup",
		"ecdsa-sha2-nistp256 " + b64(ecBlob),
		"ssh-rsa " + b64(edBlob) + " mismatched type is ignored",
		"# ssh-rsa is mentioned in a comment",
	}, "\n")
	check(t, "authorized_keys", content,
		"1:PQC010:RSA-1024\n2:PQC006:ssh-ed25519\n3:PQC009:ecdsa-sha2-nistp256\n")
}

func TestOpenSSHPrivateKey(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := append(sshString([]byte("ssh-ed25519")), sshString(edPub)...)
	body := []byte("openssh-key-v1\x00")
	body = append(body, sshString([]byte("aes256-ctr"))...) // passphrase-protected
	body = append(body, sshString([]byte("bcrypt"))...)
	body = append(body, sshString([]byte("salt-and-rounds"))...)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, sshString(pub)...)
	body = append(body, sshString([]byte("encrypted private section"))...)

	check(t, "id_ed25519.key", pemBlock("OPENSSH PRIVATE KEY", body), "1:PQC006:ssh-ed25519\n")
	check(t, "truncated.key", pemBlock("OPENSSH PRIVATE KEY", body[:20]), "")
	check(t, "wrong-magic.key", pemBlock("OPENSSH PRIVATE KEY", []byte("nope")), "")
}

func derOf(t *testing.T, pemText string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		t.Fatal("no PEM block")
	}
	return string(block.Bytes)
}

func TestDERCertificates(t *testing.T) {
	strong, weak := rsaKeys(t)
	leaf := derOf(t, selfSigned(t, weak, "legacy", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA1WithRSA))
	root := derOf(t, selfSigned(t, strong, "Example Root CA", time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA256WithRSA))

	check(t, "legacy.der", leaf, "1:PQC010:RSA-1024\n1:PQC011:SHA-1\n")
	// Java tooling writes chains as certificates back to back.
	check(t, "chain.cer", leaf+root, "1:PQC010:RSA-1024\n1:PQC011:SHA-1\n1:PQC008:RSA-2048\n")
}

func TestDERKeys(t *testing.T) {
	strong, _ := rsaKeys(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&strong.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	check(t, "client.key", string(pkcs8), "1:PQC009:EC P-256\n")
	check(t, "server.der", string(spki), "1:PQC008:RSA-2048\n")
	check(t, "legacy.der", string(x509.MarshalPKCS1PrivateKey(strong)), "1:PQC008:RSA-2048\n")
}

func TestDERLookalikesFallBackToPEM(t *testing.T) {
	strong, _ := rsaKeys(t)
	cert := selfSigned(t, strong, "svc", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA256WithRSA)
	// Starts with "0" (0x30) followed by a plausible length byte.
	text := "0a comment line that happens to start with a zero\n" + cert
	check(t, "bundle.pem", text, "2:PQC008:RSA-2048\n")
	check(t, "junk.der", "\x30\x03\x01\x02\x03", "")
	check(t, "empty.der", "", "")
}

func TestDetectorScansBinary(t *testing.T) {
	if !(Detector{}).ScansBinary() {
		t.Error("keys detector must opt in to binary files for DER")
	}
	if !(Detector{}).Match("certs/ca.der") {
		t.Error("*.der files are not matched")
	}
}
