// Package keys inspects key material and certificates: PEM-encoded X.509
// certificates, public and private keys, OpenSSH private keys and OpenSSH
// public key lines (authorized_keys, *.pub).
package keys

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/textpos"
)

var keyExts = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".key": true, ".pub": true}

// Detector scans key and certificate files.
type Detector struct{}

// Name implements the scanner's detector interface.
func (Detector) Name() string { return "keys" }

// Match reports whether the file is likely to hold key material.
func (Detector) Match(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return keyExts[filepath.Ext(base)] || base == "authorized_keys" || base == "authorized_keys2"
}

// minRSABits is the smallest RSA modulus with 112 bits of classical security.
const minRSABits = 2048

// disallowedAfter is the date after which NIST IR 8547 disallows
// quantum-vulnerable public-key algorithms.
var disallowedAfter = time.Date(2035, time.December, 31, 23, 59, 59, 0, time.UTC)

// Scan returns the findings in one key or certificate file.
func (Detector) Scan(display string, content []byte) []finding.Finding {
	idx := textpos.New(content)
	var out []finding.Finding
	emit := func(offset int, f finding.Finding) {
		f.File = display
		f.Line, f.Column = idx.Pos(offset)
		out = append(out, f)
	}

	for off := 0; off < len(content); {
		start := bytes.Index(content[off:], []byte("-----BEGIN "))
		if start < 0 {
			break
		}
		block, rest := pem.Decode(content[off:])
		if block == nil {
			// Malformed block: skip past this marker and keep looking.
			off += start + len("-----BEGIN ")
			continue
		}
		for _, f := range inspectPEM(block) {
			emit(off+start, f)
		}
		off = len(content) - len(rest)
	}

	for _, m := range sshPubKeyLine.FindAllSubmatchIndex(content, -1) {
		keyType := string(content[m[2]:m[3]])
		blob := string(content[m[4]:m[5]])
		if f, ok := inspectSSHPublicKey(keyType, blob); ok {
			emit(m[2], f)
		}
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

func inspectPEM(block *pem.Block) []finding.Finding {
	switch block.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil
		}
		return inspectCertificate(cert)
	case "PUBLIC KEY":
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil
		}
		return publicKeyFinding(pub, "public key")
	case "RSA PUBLIC KEY":
		pub, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil
		}
		return publicKeyFinding(pub, "public key")
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil
		}
		signer, ok := key.(interface{ Public() crypto.PublicKey })
		if !ok {
			return nil
		}
		return publicKeyFinding(signer.Public(), "private key")
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			// Keys too small for crypto/rsa to load are still RSA keys.
			return []finding.Finding{finding.New(finding.RuleRSAKey, "RSA", "RSA private key")}
		}
		return publicKeyFinding(&key.PublicKey, "private key")
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil
		}
		return publicKeyFinding(&key.PublicKey, "private key")
	case "DSA PRIVATE KEY":
		return []finding.Finding{finding.New(finding.RuleDSA, "DSA", "DSA private key")}
	case "OPENSSH PRIVATE KEY":
		f, ok := inspectOpenSSHPrivateKey(block.Bytes)
		if !ok {
			return nil
		}
		return []finding.Finding{f}
	}
	return nil
}

func inspectCertificate(cert *x509.Certificate) []finding.Finding {
	subject := cert.Subject.CommonName
	if subject == "" {
		subject = cert.Subject.String()
	}
	expiry := "expires " + cert.NotAfter.UTC().Format("2006-01-02")
	if cert.NotAfter.After(disallowedAfter) {
		expiry += ", past the NIST IR 8547 2035 cut-off"
	}
	what := fmt.Sprintf("certificate %q (%s)", subject, expiry)

	var out []finding.Finding
	if cert.PublicKeyAlgorithm == x509.DSA {
		out = append(out, finding.New(finding.RuleDSA, "DSA", what+" has a DSA public key"))
	} else {
		out = append(out, publicKeyFinding(cert.PublicKey, what)...)
	}

	switch cert.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA:
		out = append(out, finding.New(finding.RuleWeakHash, "MD5", what+" is signed with "+cert.SignatureAlgorithm.String()))
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		out = append(out, finding.New(finding.RuleWeakHash, "SHA-1", what+" is signed with "+cert.SignatureAlgorithm.String()))
	}
	return out
}

// publicKeyFinding classifies a parsed public key. what describes where the
// key came from, e.g. "private key" or a certificate summary.
func publicKeyFinding(pub any, what string) []finding.Finding {
	var f finding.Finding
	switch k := pub.(type) {
	case *rsa.PublicKey:
		f = rsaFinding(k.N.BitLen(), what)
	case *ecdsa.PublicKey:
		curve := k.Curve.Params().Name
		f = finding.New(finding.RuleECKey, "EC "+curve, fmt.Sprintf("%s: elliptic-curve %s key", what, curve))
	case ed25519.PublicKey:
		f = finding.New(finding.RuleEdDSA, "Ed25519", what+": Ed25519 key")
	case *ecdh.PublicKey:
		name := fmt.Sprint(k.Curve())
		f = finding.New(finding.RuleECDH, "ECDH "+name, fmt.Sprintf("%s: %s key-agreement key", what, name))
	default:
		return nil
	}
	return []finding.Finding{f}
}

func rsaFinding(bits int, what string) finding.Finding {
	algo := fmt.Sprintf("RSA-%d", bits)
	if bits < minRSABits {
		return finding.New(finding.RuleWeakKeySize, algo, fmt.Sprintf("%s: %d-bit RSA key is below the 2048-bit minimum", what, bits))
	}
	return finding.New(finding.RuleRSAKey, algo, fmt.Sprintf("%s: %d-bit RSA key", what, bits))
}
