package keys

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"fmt"

	"github.com/roei10101/pqscan/internal/finding"
)

// PKCS #12 (RFC 7292) files nest ContentInfo structures. A plain "data"
// ContentInfo holds SafeBags in the clear; an "encryptedData" one needs
// the password. OpenSSL 3 and keytool encrypt the certificate bags by
// default, but files exported with -certpbe NONE, and keystores written
// without a password, keep them readable. Only the readable bags are
// classified: certificates and unencrypted PKCS #8 key bags.
var (
	oidData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidKeyBag      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidCertBag     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509CertBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
)

type pfxPDU struct {
	Version  int
	AuthSafe contentInfo
	MacData  asn1.RawValue `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type safeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue `asn1:"tag:0,explicit"`
	Attributes asn1.RawValue `asn1:"optional"`
}

type certBag struct {
	ID   asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

// pkcs12Contents is what could be read from a PKCS #12 file without its
// password.
type pkcs12Contents struct {
	certs []*x509.Certificate
	keys  []crypto.PublicKey
	// encrypted counts the ContentInfos that need the password.
	encrypted int
}

// parsePKCS12 reads the unencrypted bags of a DER-encoded PFX. It fails
// on anything that is not a version 3 PFX with a data ContentInfo, so it
// is safe to try on arbitrary DER.
func parsePKCS12(der []byte) (*pkcs12Contents, error) {
	var pfx pfxPDU
	if rest, err := asn1.Unmarshal(der, &pfx); err != nil {
		return nil, err
	} else if len(rest) > 0 {
		return nil, fmt.Errorf("trailing data after PFX")
	}
	if pfx.Version != 3 || !pfx.AuthSafe.ContentType.Equal(oidData) {
		return nil, fmt.Errorf("not a PKCS #12 file")
	}
	authSafe, err := dataContent(pfx.AuthSafe)
	if err != nil {
		return nil, err
	}
	var infos []contentInfo
	if _, err := asn1.Unmarshal(authSafe, &infos); err != nil {
		return nil, err
	}

	out := &pkcs12Contents{}
	for _, ci := range infos {
		if !ci.ContentType.Equal(oidData) {
			out.encrypted++
			continue
		}
		safe, err := dataContent(ci)
		if err != nil {
			continue
		}
		var bags []safeBag
		if _, err := asn1.Unmarshal(safe, &bags); err != nil {
			continue
		}
		for _, bag := range bags {
			out.addBag(bag)
		}
	}
	return out, nil
}

func (c *pkcs12Contents) addBag(bag safeBag) {
	switch {
	case bag.ID.Equal(oidCertBag):
		var cb certBag
		if _, err := asn1.Unmarshal(bag.Value.Bytes, &cb); err != nil || !cb.ID.Equal(oidX509CertBag) {
			return
		}
		if cert, err := x509.ParseCertificate(cb.Data); err == nil {
			c.certs = append(c.certs, cert)
		}
	case bag.ID.Equal(oidKeyBag):
		key, err := x509.ParsePKCS8PrivateKey(bag.Value.Bytes)
		if err != nil {
			return
		}
		if signer, ok := key.(interface{ Public() crypto.PublicKey }); ok {
			c.keys = append(c.keys, signer.Public())
		}
	}
}

// dataContent unwraps the OCTET STRING of a "data" ContentInfo.
func dataContent(ci contentInfo) ([]byte, error) {
	var octets []byte
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &octets); err != nil {
		return nil, err
	}
	return octets, nil
}

// inspectPKCS12 classifies the readable certificates and keys of a PFX.
// ok is false when der is not a PKCS #12 file.
func inspectPKCS12(der []byte) (out []finding.Finding, ok bool) {
	c, err := parsePKCS12(der)
	if err != nil {
		return nil, false
	}
	for _, cert := range c.certs {
		out = append(out, InspectCertificate(cert)...)
	}
	for _, pub := range c.keys {
		out = append(out, publicKeyFinding(pub, "PKCS #12 private key")...)
	}
	return out, true
}
