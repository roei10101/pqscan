// Package baseline tells new findings from the ones an earlier report already
// lists, so that a repository with a backlog can fail its builds on new
// cryptography only.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/roei10101/pqscan/internal/finding"
)

// key identifies a finding across edits to its file. The line number is not
// part of it: adding an import at the top of a file must not make everything
// below it look new.
type key struct {
	file, rule, algorithm, text string
}

func keyOf(file, rule, algorithm, snippet, message string) key {
	text := snippet
	if text == "" {
		// Certificates and endpoints have no source line; the message is
		// what tells two of them in one place apart.
		text = message
	}
	return key{file, rule, algorithm, text}
}

// Baseline is a set of known findings. Equal findings are counted, so a
// second copy of a known line is still new.
type Baseline map[key]int

// Read loads a report written with -format json.
func Read(r io.Reader) (Baseline, error) {
	var doc struct {
		Tool     string `json:"tool"`
		Findings *[]struct {
			File      string `json:"file"`
			RuleID    string `json:"rule_id"`
			Algorithm string `json:"algorithm"`
			Snippet   string `json:"snippet"`
			Message   string `json:"message"`
		} `json:"findings"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("not a pqscan JSON report: %w", err)
	}
	// Any JSON object would decode. Taking a wrong file for an empty baseline
	// would only show up as a wall of supposedly new findings.
	if doc.Tool != "pqscan" || doc.Findings == nil {
		return nil, errors.New("not a pqscan JSON report: write one with -format json")
	}
	b := make(Baseline, len(*doc.Findings))
	for _, f := range *doc.Findings {
		b[keyOf(f.File, f.RuleID, f.Algorithm, f.Snippet, f.Message)]++
	}
	return b, nil
}

// Filter returns the findings that are not in the baseline, in their
// original order, and how many were. It does not change b.
func (b Baseline) Filter(findings []finding.Finding) (fresh []finding.Finding, known int) {
	used := make(map[key]int, len(b))
	for _, f := range findings {
		k := keyOf(f.File, f.RuleID, f.Algorithm, f.Snippet, f.Message)
		if used[k] < b[k] {
			used[k]++
			known++
			continue
		}
		fresh = append(fresh, f)
	}
	return fresh, known
}
