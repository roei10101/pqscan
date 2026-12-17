package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

// keystoreBuilder writes the JKS/JCEKS layout parsed by parseJavaKeystore.
// The key bytes and trailing digest are filler: the scanner never reads
// them, and the tests must not depend on the keystore password.
type keystoreBuilder struct {
	version uint32
	count   uint32
	body    bytes.Buffer
}

func (b *keystoreBuilder) u32(w *bytes.Buffer, v uint32) {
	_ = binary.Write(w, binary.BigEndian, v)
}

func (b *keystoreBuilder) utf(w *bytes.Buffer, s string) {
	_ = binary.Write(w, binary.BigEndian, uint16(len(s)))
	w.WriteString(s)
}

func (b *keystoreBuilder) header(tag uint32, alias string) {
	b.count++
	b.u32(&b.body, tag)
	b.utf(&b.body, alias)
	_ = binary.Write(&b.body, binary.BigEndian, uint64(1767225600000))
}

func (b *keystoreBuilder) cert(der []byte) {
	if b.version == 2 {
		b.utf(&b.body, "X.509")
	}
	b.u32(&b.body, uint32(len(der)))
	b.body.Write(der)
}

func (b *keystoreBuilder) privateKey(alias string, chain ...[]byte) {
	b.header(jksPrivateKeyEntry, alias)
	b.u32(&b.body, 16)
	b.body.Write(make([]byte, 16))
	b.u32(&b.body, uint32(len(chain)))
	for _, der := range chain {
		b.cert(der)
	}
}

func (b *keystoreBuilder) trusted(alias string, der []byte) {
	b.header(jksTrustedCertEntry, alias)
	b.cert(der)
}

func (b *keystoreBuilder) bytes(magic uint32) []byte {
	var out bytes.Buffer
	b.u32(&out, magic)
	b.u32(&out, b.version)
	b.u32(&out, b.count)
	out.Write(b.body.Bytes())
	out.Write(make([]byte, 20)) // SHA-1 integrity digest
	return out.Bytes()
}

func certDER(t *testing.T, pemCert string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(pemCert))
	if block == nil {
		t.Fatal("bad PEM")
	}
	return block.Bytes
}

func keystoreCerts(t *testing.T) (leaf, weakRoot []byte) {
	t.Helper()
	_, weak := rsaKeys(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf = certDER(t, selfSigned(t, ec, "app.example.com", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), x509.ECDSAWithSHA256))
	weakRoot = certDER(t, selfSigned(t, weak, "Legacy Root", time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA1WithRSA))
	return leaf, weakRoot
}

func TestJavaKeystore(t *testing.T) {
	leaf, root := keystoreCerts(t)
	for _, tc := range []struct {
		name    string
		magic   uint32
		version uint32
	}{
		{"jks v2", jksMagic, 2},
		{"jks v1", jksMagic, 1},
		{"jceks", jceksMagic, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &keystoreBuilder{version: tc.version}
			b.privateKey("server", leaf, root)
			b.trusted("legacy-ca", root)
			want := "1:PQC009:EC P-256\n1:PQC010:RSA-1024\n1:PQC011:SHA-1\n1:PQC010:RSA-1024\n1:PQC011:SHA-1\n"
			fs := check(t, "server.jks", string(b.bytes(tc.magic)), want)
			if !strings.HasPrefix(fs[0].Message, `keystore entry "server": certificate "app.example.com"`) {
				t.Errorf("message: %q", fs[0].Message)
			}
			if !strings.HasPrefix(fs[3].Message, `keystore entry "legacy-ca": `) {
				t.Errorf("message: %q", fs[3].Message)
			}
		})
	}
}

func TestJavaKeystoreStopsAtSecretKey(t *testing.T) {
	leaf, _ := keystoreCerts(t)
	b := &keystoreBuilder{version: 2}
	b.trusted("ca", leaf)
	b.header(3, "aes")
	b.body.Write([]byte{0xac, 0xed, 0x00, 0x05}) // Java serialization header
	certs, err := parseJavaKeystore(b.bytes(jceksMagic))
	if err == nil || len(certs) != 1 {
		t.Fatalf("got %d certs, err %v; want the one before the secret key and an error", len(certs), err)
	}
}

func TestJavaKeystoreTruncated(t *testing.T) {
	leaf, root := keystoreCerts(t)
	b := &keystoreBuilder{version: 2}
	b.privateKey("server", leaf, root)
	full := b.bytes(jksMagic)
	// Every prefix must parse without panicking.
	for n := range len(full) {
		_ = Detector{}.Scan("k.jks", full[:n])
	}
	if _, err := parseJavaKeystore(full[:len(full)/2]); err == nil {
		t.Error("half a keystore parsed without error")
	}
}

func TestJavaKeystoreRejectsHugeCounts(t *testing.T) {
	data := []byte{0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2, 0xff, 0xff, 0xff, 0xff}
	if _, err := parseJavaKeystore(data); err == nil {
		t.Error("want an error for an absurd entry count")
	}
}

func TestMatchKeystores(t *testing.T) {
	for _, p := range []string{"server.jks", "cacerts.keystore", "trust.truststore", "keys.JCEKS"} {
		if !(Detector{}).Match(p) {
			t.Errorf("Match(%q) = false", p)
		}
	}
}
