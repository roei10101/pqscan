package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"testing"
	"time"
)

// buildPFX assembles a PKCS #12 file from data and opaque encrypted
// ContentInfos. Encrypted parts are never decrypted by the scanner, so
// their payload is a placeholder.
func buildPFX(t *testing.T, plain [][]safeBag, encrypted int) []byte {
	t.Helper()
	wrap := func(v any) contentInfo {
		inner, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		octets, err := asn1.Marshal(inner)
		if err != nil {
			t.Fatal(err)
		}
		return contentInfo{ContentType: oidData, Content: explicit0(octets)}
	}
	var infos []contentInfo
	for _, bags := range plain {
		infos = append(infos, wrap(bags))
	}
	for range encrypted {
		placeholder, _ := asn1.Marshal([]byte("ciphertext"))
		infos = append(infos, contentInfo{
			ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6},
			Content:     explicit0(placeholder),
		})
	}
	authSafe, err := asn1.Marshal(infos)
	if err != nil {
		t.Fatal(err)
	}
	octets, err := asn1.Marshal(authSafe)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(pfxPDU{
		Version: 3,
		AuthSafe: contentInfo{
			ContentType: oidData,
			Content:     explicit0(octets),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// explicit0 wraps DER in the [0] EXPLICIT tag PKCS #12 uses everywhere.
func explicit0(der []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}
}

func certSafeBag(t *testing.T, der []byte) safeBag {
	t.Helper()
	cb, err := asn1.Marshal(certBag{ID: oidX509CertBag, Data: der})
	if err != nil {
		t.Fatal(err)
	}
	return safeBag{ID: oidCertBag, Value: explicit0(cb)}
}

func keySafeBag(pkcs8 []byte) safeBag {
	return safeBag{ID: oidKeyBag, Value: explicit0(pkcs8)}
}

func TestPKCS12PlainBags(t *testing.T) {
	_, weak := rsaKeys(t)
	cert := certDER(t, selfSigned(t, weak, "legacy.example.com", time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA1WithRSA))
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	pfx := buildPFX(t, [][]safeBag{{certSafeBag(t, cert)}, {keySafeBag(pkcs8)}}, 0)
	fs := check(t, "legacy.p12", string(pfx), "1:PQC010:RSA-1024\n1:PQC011:SHA-1\n1:PQC009:EC P-256\n")
	if !strings.HasPrefix(fs[2].Message, "PKCS #12 private key:") {
		t.Errorf("key message: %q", fs[2].Message)
	}
}

func TestPKCS12SkipsEncryptedParts(t *testing.T) {
	strong, _ := rsaKeys(t)
	cert := certDER(t, selfSigned(t, strong, "app.example.com", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA256WithRSA))

	c, err := parsePKCS12(buildPFX(t, [][]safeBag{{certSafeBag(t, cert)}}, 1))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.certs) != 1 || c.encrypted != 1 {
		t.Errorf("got %d certs and %d encrypted parts, want 1 and 1", len(c.certs), c.encrypted)
	}

	// A file whose bags are all encrypted yields nothing, not an error.
	check(t, "locked.pfx", string(buildPFX(t, nil, 2)), "")
}

func TestPKCS12RejectsOtherDER(t *testing.T) {
	strong, _ := rsaKeys(t)
	cert := certDER(t, selfSigned(t, strong, "x", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), x509.SHA256WithRSA))
	if _, err := parsePKCS12(cert); err == nil {
		t.Error("a certificate parsed as PKCS #12")
	}
	if _, err := parsePKCS12([]byte{0x30, 0x03, 0x02, 0x01, 0x03}); err == nil {
		t.Error("a bare version parsed as PKCS #12")
	}
}
