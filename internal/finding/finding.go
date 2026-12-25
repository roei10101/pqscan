// Package finding defines the result model shared by every detector and
// reporter: severities, the rule catalog and individual findings.
package finding

import (
	"fmt"
	"strings"
)

// Severity ranks how urgently a finding should be fixed.
type Severity int

// Severities from least to most urgent. The zero value is SeverityInfo.
const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

// String returns the lowercase name used in every output format.
func (s Severity) String() string {
	if s < SeverityInfo || s > SeverityCritical {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity converts a name such as "high" into a Severity. Matching is
// case-insensitive.
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(name, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", name, strings.Join(severityNames[:], ", "))
}

// MarshalText implements encoding.TextMarshaler so severities serialize as
// names rather than numbers.
func (s Severity) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// AssetKind says what kind of thing a finding's Algorithm names.
type AssetKind int

// Asset kinds. The zero value is AssetAlgorithm.
const (
	// AssetAlgorithm is a primitive or a key, e.g. "RSA-2048".
	AssetAlgorithm AssetKind = iota
	// AssetTLS is a TLS setting: a group list, cipher suites or a version.
	AssetTLS
	// AssetSSH is an SSH setting: key exchange, cipher, MAC or signature names.
	AssetSSH
)

// Finding is one occurrence of quantum-vulnerable or weak cryptography.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	// Algorithm is the primitive that was detected, e.g. "RSA-2048" or "ECDH P-256".
	Algorithm string `json:"algorithm"`
	// Message describes what was found at this location.
	Message string `json:"message"`
	// Recommendation is the suggested replacement.
	Recommendation string `json:"recommendation"`
	// File is the path as it should be shown to the user, using forward slashes.
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	// Snippet is the trimmed source line, empty for binary-derived findings.
	Snippet string `json:"snippet,omitempty"`
	// Asset tells inventory formats how to describe Algorithm.
	Asset AssetKind `json:"-"`
}

// Location formats the finding position as file:line:column.
func (f Finding) Location() string {
	return fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Column)
}
