package report

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/scan"
)

// CycloneDX 1.6 types, limited to the fields pqscan fills in. The 1.6
// schema added cryptographic assets, which make a BOM a cryptography bill
// of materials (CBOM).

type cdxBOM struct {
	Schema       string         `json:"$schema"`
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber"`
	Version      int            `json:"version"`
	Metadata     cdxMetadata    `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Timestamp string   `json:"timestamp,omitempty"`
	Tools     cdxTools `json:"tools"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type       string         `json:"type"`
	BOMRef     string         `json:"bom-ref,omitempty"`
	Name       string         `json:"name"`
	Version    string         `json:"version,omitempty"`
	Crypto     *cdxCrypto     `json:"cryptoProperties,omitempty"`
	Evidence   *cdxEvidence   `json:"evidence,omitempty"`
	Properties []cdxProperty  `json:"properties,omitempty"`
	References []cdxReference `json:"externalReferences,omitempty"`
}

type cdxCrypto struct {
	AssetType string        `json:"assetType"`
	Algorithm *cdxAlgorithm `json:"algorithmProperties,omitempty"`
	Protocol  *cdxProtocol  `json:"protocolProperties,omitempty"`
}

type cdxAlgorithm struct {
	Primitive    string `json:"primitive"`
	ParameterSet string `json:"parameterSetIdentifier,omitempty"`
	Curve        string `json:"curve,omitempty"`
	Padding      string `json:"padding,omitempty"`
	// QuantumLevel is the NIST security strength category. Everything
	// pqscan reports meets none of them, which the schema encodes as 0.
	QuantumLevel int `json:"nistQuantumSecurityLevel"`
}

type cdxProtocol struct {
	Type string `json:"type"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

type cdxOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
	Context  string `json:"additionalContext,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// CycloneDX writes the result as a CycloneDX 1.6 CBOM. Findings with the
// same rule and algorithm become one component, and each place it was
// found is an occurrence in the component's evidence.
func CycloneDX(w io.Writer, res scan.Result, meta Meta) error {
	serial, err := newSerial()
	if err != nil {
		return err
	}
	bom := cdxBOM{
		Schema:       "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: serial,
		Version:      1,
		Metadata: cdxMetadata{Tools: cdxTools{Components: []cdxComponent{{
			Type: "application", Name: "pqscan", Version: meta.Version,
			References: []cdxReference{{Type: "vcs", URL: projectURL}},
		}}}},
		Components: []cdxComponent{},
	}
	if !meta.Time.IsZero() {
		bom.Metadata.Timestamp = meta.Time.UTC().Format(time.RFC3339)
	}

	index := map[string]int{}
	for _, f := range res.Findings {
		ref := "crypto:" + f.RuleID + ":" + f.Algorithm
		i, ok := index[ref]
		if !ok {
			i = len(bom.Components)
			index[ref] = i
			bom.Components = append(bom.Components, cryptoComponent(ref, f))
		}
		ev := bom.Components[i].Evidence
		ev.Occurrences = append(ev.Occurrences, cdxOccurrence{Location: f.File, Line: f.Line, Context: f.Message})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

func cryptoComponent(ref string, f finding.Finding) cdxComponent {
	c := cdxComponent{
		Type:     "cryptographic-asset",
		BOMRef:   ref,
		Name:     f.Algorithm,
		Evidence: &cdxEvidence{},
		Properties: []cdxProperty{
			{"pqscan:rule", f.RuleID},
			{"pqscan:severity", f.Severity.String()},
			{"pqscan:recommendation", f.Recommendation},
		},
	}
	switch f.Asset {
	case finding.AssetTLS:
		c.Crypto = &cdxCrypto{AssetType: "protocol", Protocol: &cdxProtocol{Type: "tls"}}
		return c
	case finding.AssetSSH:
		c.Crypto = &cdxCrypto{AssetType: "protocol", Protocol: &cdxProtocol{Type: "ssh"}}
		return c
	}
	c.Crypto = &cdxCrypto{AssetType: "algorithm", Algorithm: &cdxAlgorithm{
		Primitive:    primitive(f),
		ParameterSet: modulusBits(f.Algorithm),
		Curve:        curve(f.Algorithm),
	}}
	if strings.HasSuffix(f.Algorithm, "-OAEP") {
		c.Crypto.Algorithm.Padding = "oaep"
	}
	return c
}

// primitive maps a finding to the CycloneDX primitive. Keys whose use is
// not known stay "unknown": an RSA or EC key may encrypt, agree or sign.
func primitive(f finding.Finding) string {
	switch f.RuleID {
	case finding.RuleRSAKeyTransport:
		return "pke"
	case finding.RuleECDH, finding.RuleFFDH:
		return "key-agree"
	case finding.RuleRSASignature, finding.RuleECDSA, finding.RuleEdDSA, finding.RuleDSA:
		return "signature"
	case finding.RuleWeakHash:
		return "hash"
	case finding.RuleWeakKeySize:
		if strings.HasPrefix(f.Algorithm, "DH") {
			return "key-agree"
		}
	case finding.RuleWeakCipher:
		switch {
		case strings.Contains(f.Algorithm, "RC4"):
			return "stream-cipher"
		case strings.Contains(f.Algorithm, "DES"):
			return "block-cipher"
		}
	}
	return "unknown"
}

var (
	modulusSize = regexp.MustCompile(`^(?:RSA|DH)-(\d+)$`)
	nistCurve   = regexp.MustCompile(`(?i)\b(?:P-?|\S*nistp)(256|384|521)\b`)
	namedCurve  = regexp.MustCompile(`(?i)\b(X25519|X448|Ed25519|Ed448)\b`)
)

func modulusBits(algorithm string) string {
	if m := modulusSize.FindStringSubmatch(algorithm); m != nil {
		return m[1]
	}
	return ""
}

// curve reads the curve out of names such as "ECDH P256", "EC P-384" and
// "ecdsa-sha2-nistp256", and spells it one way.
func curve(algorithm string) string {
	if m := nistCurve.FindStringSubmatch(algorithm); m != nil {
		return "P-" + m[1]
	}
	if m := namedCurve.FindStringSubmatch(algorithm); m != nil {
		name := strings.ToUpper(m[1])
		return strings.Replace(name, "ED", "Ed", 1)
	}
	return ""
}

// newSerial returns a random (version 4) UUID as a URN.
func newSerial() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
