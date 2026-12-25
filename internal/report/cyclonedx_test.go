package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/scan"
)

func decodeBOM(t *testing.T, res scan.Result, meta Meta) cdxBOM {
	t.Helper()
	var buf bytes.Buffer
	if err := CycloneDX(&buf, res, meta); err != nil {
		t.Fatal(err)
	}
	var bom cdxBOM
	if err := json.Unmarshal(buf.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	return bom
}

func TestCycloneDXHeader(t *testing.T) {
	at := time.Date(2026, 12, 1, 14, 0, 0, 0, time.FixedZone("", 2*60*60))
	bom := decodeBOM(t, sample(), Meta{Version: "v0.4.0", Time: at})
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" || bom.Version != 1 {
		t.Errorf("header: %+v", bom)
	}
	if bom.Metadata.Timestamp != "2026-12-01T12:00:00Z" {
		t.Errorf("timestamp %q, want UTC", bom.Metadata.Timestamp)
	}
	uuid := regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuid.MatchString(bom.SerialNumber) {
		t.Errorf("serial number %q is not a v4 UUID URN", bom.SerialNumber)
	}
	if tool := bom.Metadata.Tools.Components[0]; tool.Name != "pqscan" || tool.Version != "v0.4.0" {
		t.Errorf("tool: %+v", tool)
	}
}

func TestCycloneDXGroupsOccurrences(t *testing.T) {
	at := func(file string, line int) finding.Finding {
		f := finding.New(finding.RuleWeakHash, "MD5", "MD5 hash")
		f.File, f.Line = file, line
		return f
	}
	bom := decodeBOM(t, scan.Result{Findings: []finding.Finding{at("a.go", 3), at("b.go", 9)}}, Meta{})
	if len(bom.Components) != 1 {
		t.Fatalf("got %d components, want one per algorithm and rule", len(bom.Components))
	}
	occ := bom.Components[0].Evidence.Occurrences
	if len(occ) != 2 || occ[0].Location != "a.go" || occ[1].Location != "b.go" || occ[1].Line != 9 {
		t.Errorf("occurrences: %+v", occ)
	}
	if bom.Metadata.Timestamp != "" {
		t.Errorf("zero time should leave the timestamp out, got %q", bom.Metadata.Timestamp)
	}
}

func TestCycloneDXAlgorithms(t *testing.T) {
	tests := []struct {
		rule, algorithm string
		want            cdxAlgorithm
	}{
		{finding.RuleRSAKeyTransport, "RSA-OAEP", cdxAlgorithm{Primitive: "pke", Padding: "oaep"}},
		{finding.RuleRSAKey, "RSA-2048", cdxAlgorithm{Primitive: "unknown", ParameterSet: "2048"}},
		{finding.RuleWeakKeySize, "DH-1024", cdxAlgorithm{Primitive: "key-agree", ParameterSet: "1024"}},
		{finding.RuleWeakKeySize, "RSA-1024", cdxAlgorithm{Primitive: "unknown", ParameterSet: "1024"}},
		{finding.RuleECDH, "ECDH P256", cdxAlgorithm{Primitive: "key-agree", Curve: "P-256"}},
		{finding.RuleECDH, "ECDH X25519", cdxAlgorithm{Primitive: "key-agree", Curve: "X25519"}},
		{finding.RuleECKey, "EC P-384", cdxAlgorithm{Primitive: "unknown", Curve: "P-384"}},
		{finding.RuleECKey, "ecdsa-sha2-nistp521", cdxAlgorithm{Primitive: "unknown", Curve: "P-521"}},
		{finding.RuleEdDSA, "ssh-ed25519", cdxAlgorithm{Primitive: "signature", Curve: "Ed25519"}},
		{finding.RuleWeakHash, "SHA-1", cdxAlgorithm{Primitive: "hash"}},
		{finding.RuleWeakCipher, "3DES", cdxAlgorithm{Primitive: "block-cipher"}},
		{finding.RuleWeakCipher, "RC4", cdxAlgorithm{Primitive: "stream-cipher"}},
	}
	for _, tt := range tests {
		c := cryptoComponent("ref", finding.New(tt.rule, tt.algorithm, "m"))
		if c.Crypto.AssetType != "algorithm" || *c.Crypto.Algorithm != tt.want {
			t.Errorf("%s %s: got %s %+v, want %+v", tt.rule, tt.algorithm, c.Crypto.AssetType, c.Crypto.Algorithm, tt.want)
		}
	}
}

func TestCycloneDXProtocols(t *testing.T) {
	for _, tt := range []struct {
		f    finding.Finding
		want string
	}{
		{finding.New(finding.RuleTLSClassicalGroups, "X25519:prime256v1", "m"), "tls"},
		{finding.NewTLS(finding.RuleWeakCipher, "DES-CBC3-SHA", "m"), "tls"},
		{finding.New(finding.RuleSSHClassicalKex, "curve25519-sha256", "m"), "ssh"},
		{finding.NewSSH(finding.RuleWeakCipher, "3des-cbc", "m"), "ssh"},
	} {
		c := cryptoComponent("ref", tt.f)
		if c.Crypto.AssetType != "protocol" || c.Crypto.Protocol.Type != tt.want || c.Crypto.Algorithm != nil {
			t.Errorf("%s: got %+v, want a %s protocol asset", tt.f.Algorithm, c.Crypto, tt.want)
		}
	}
}

func TestCycloneDXNoFindingsIsEmptyArray(t *testing.T) {
	var buf bytes.Buffer
	if err := CycloneDX(&buf, scan.Result{}, Meta{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"components": []`)) {
		t.Errorf("want an empty components array, got %s", buf.String())
	}
}
