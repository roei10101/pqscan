package keys

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// sshPubKeyLine matches the "type base64" part of an OpenSSH public key line,
// with or without leading options as in authorized_keys.
var sshPubKeyLine = regexp.MustCompile(`(?m)(?:^|\s)(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[A-Za-z0-9+/]+={0,2})`)

// sshReader reads the length-prefixed fields of the SSH wire format
// (RFC 4251, section 5).
type sshReader struct {
	b   []byte
	err error
}

var errShort = errors.New("truncated SSH structure")

func (r *sshReader) uint32() uint32 {
	if r.err != nil || len(r.b) < 4 {
		r.err = errShort
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *sshReader) bytes() []byte {
	n := r.uint32()
	if r.err != nil || uint64(n) > uint64(len(r.b)) {
		r.err = errShort
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// sshKeyFinding classifies an SSH public key blob.
func sshKeyFinding(blob []byte, what string) (finding.Finding, bool) {
	r := &sshReader{b: blob}
	keyType := string(r.bytes())
	if r.err != nil {
		return finding.Finding{}, false
	}
	switch {
	case keyType == "ssh-rsa":
		_ = r.bytes() // public exponent
		n := r.bytes()
		if r.err != nil {
			return finding.Finding{}, false
		}
		return rsaFinding(new(big.Int).SetBytes(n).BitLen(), what), true
	case keyType == "ssh-dss":
		return finding.New(finding.RuleDSA, "DSA", what+": ssh-dss key"), true
	case strings.Contains(keyType, "ed25519"), keyType == "ssh-ed448":
		return finding.New(finding.RuleEdDSA, keyType, what+": "+keyType+" key"), true
	case strings.Contains(keyType, "ecdsa-sha2-"):
		return finding.New(finding.RuleECKey, keyType, what+": "+keyType+" key"), true
	}
	return finding.Finding{}, false
}

func inspectSSHPublicKey(keyType, b64 string) (finding.Finding, bool) {
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return finding.Finding{}, false
	}
	// The blob repeats the key type; a mismatch means this is not a key line.
	r := &sshReader{b: blob}
	if string(r.bytes()) != keyType {
		return finding.Finding{}, false
	}
	return sshKeyFinding(blob, "SSH public key")
}

// opensshMagic starts every "OPENSSH PRIVATE KEY" body (PROTOCOL.key in the
// OpenSSH source tree).
var opensshMagic = []byte("openssh-key-v1\x00")

// inspectOpenSSHPrivateKey reads the unencrypted public half of an OpenSSH
// private key, so even passphrase-protected keys can be classified.
func inspectOpenSSHPrivateKey(body []byte) (finding.Finding, bool) {
	if !bytes.HasPrefix(body, opensshMagic) {
		return finding.Finding{}, false
	}
	r := &sshReader{b: body[len(opensshMagic):]}
	_ = r.bytes() // cipher name
	_ = r.bytes() // KDF name
	_ = r.bytes() // KDF options
	if n := r.uint32(); r.err != nil || n < 1 {
		return finding.Finding{}, false
	}
	pub := r.bytes()
	if r.err != nil {
		return finding.Finding{}, false
	}
	return sshKeyFinding(pub, "OpenSSH private key")
}
