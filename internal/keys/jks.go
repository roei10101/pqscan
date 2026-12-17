package keys

import (
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/roei10101/pqscan/internal/finding"
)

// Java keystores (JKS and JCEKS) store certificates in the clear: only
// private and secret keys are encrypted. A private key entry carries its
// certificate chain, and the leaf certificate holds the key's public half,
// so every entry can be classified without the keystore password.
//
// Layout (all integers big-endian):
//
//	magic u32, version u32, count u32
//	entry: tag u32, alias UTF, timestamp u64, then
//	  tag 1 (private key):  key len u32 + bytes, chain len u32, certs
//	  tag 2 (trusted cert): cert
//	  tag 3 (secret key, JCEKS only): a serialized Java object
//	cert: [type UTF, version 2 only], len u32 + DER bytes
//
// UTF strings are a u16 length followed by modified UTF-8 bytes.
const (
	jksMagic   = 0xFEEDFEED
	jceksMagic = 0xCECECECE

	jksPrivateKeyEntry  = 1
	jksTrustedCertEntry = 2
)

// maxKeystoreEntries bounds the entry count read from the header so a
// corrupt or hostile file cannot make the parser loop for long.
const maxKeystoreEntries = 1 << 16

var errTruncated = errors.New("keystore is truncated")

// isJavaKeystore reports whether content starts with a JKS or JCEKS magic.
func isJavaKeystore(content []byte) bool {
	if len(content) < 4 {
		return false
	}
	m := binary.BigEndian.Uint32(content)
	return m == jksMagic || m == jceksMagic
}

// keystoreCert is one certificate read from a keystore, with the alias
// of the entry it belongs to.
type keystoreCert struct {
	alias string
	cert  *x509.Certificate
}

// parseJavaKeystore returns the certificates of every private key and
// trusted certificate entry. It stops at the first JCEKS secret key entry,
// since those hold serialized Java objects and no certificates, and
// returns what it read so far together with any error.
func parseJavaKeystore(content []byte) ([]keystoreCert, error) {
	r := &byteReader{b: content}
	magic, _ := r.u32()
	if magic != jksMagic && magic != jceksMagic {
		return nil, errors.New("not a Java keystore")
	}
	version, err := r.u32()
	if err != nil {
		return nil, err
	}
	if version != 1 && version != 2 {
		return nil, fmt.Errorf("unsupported keystore version %d", version)
	}
	count, err := r.u32()
	if err != nil {
		return nil, err
	}
	if count > maxKeystoreEntries {
		return nil, fmt.Errorf("keystore claims %d entries", count)
	}

	var out []keystoreCert
	readCert := func(alias string) error {
		if version == 2 {
			if _, err := r.utf(); err != nil { // certificate type, e.g. "X.509"
				return err
			}
		}
		der, err := r.bytes32()
		if err != nil {
			return err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			// Skip certificates crypto/x509 rejects and keep going.
			return nil
		}
		out = append(out, keystoreCert{alias: alias, cert: cert})
		return nil
	}

	for range count {
		tag, err := r.u32()
		if err != nil {
			return out, err
		}
		alias, err := r.utf()
		if err != nil {
			return out, err
		}
		if _, err := r.u64(); err != nil { // creation time
			return out, err
		}
		switch tag {
		case jksPrivateKeyEntry:
			if _, err := r.bytes32(); err != nil { // encrypted key
				return out, err
			}
			n, err := r.u32()
			if err != nil {
				return out, err
			}
			for range n {
				if err := readCert(alias); err != nil {
					return out, err
				}
			}
		case jksTrustedCertEntry:
			if err := readCert(alias); err != nil {
				return out, err
			}
		default:
			return out, fmt.Errorf("unsupported keystore entry type %d", tag)
		}
	}
	return out, nil
}

// inspectJavaKeystore classifies the certificates in a JKS or JCEKS file.
func inspectJavaKeystore(content []byte) []finding.Finding {
	certs, _ := parseJavaKeystore(content)
	var out []finding.Finding
	for _, kc := range certs {
		for _, f := range InspectCertificate(kc.cert) {
			f.Message = fmt.Sprintf("keystore entry %q: %s", kc.alias, f.Message)
			out = append(out, f)
		}
	}
	return out
}

// byteReader reads big-endian fields and fails cleanly on short input.
type byteReader struct {
	b   []byte
	off int
}

func (r *byteReader) next(n int) ([]byte, error) {
	if n < 0 || n > len(r.b)-r.off {
		return nil, errTruncated
	}
	p := r.b[r.off : r.off+n]
	r.off += n
	return p, nil
}

func (r *byteReader) u32() (uint32, error) {
	p, err := r.next(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(p), nil
}

func (r *byteReader) u64() (uint64, error) {
	p, err := r.next(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(p), nil
}

func (r *byteReader) utf() (string, error) {
	p, err := r.next(2)
	if err != nil {
		return "", err
	}
	s, err := r.next(int(binary.BigEndian.Uint16(p)))
	return string(s), err
}

func (r *byteReader) bytes32() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(len(r.b)-r.off) {
		return nil, errTruncated
	}
	return r.next(int(n))
}
