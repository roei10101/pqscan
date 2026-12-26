// Package report renders scan results as human-readable text, JSON,
// SARIF 2.1.0 or a CycloneDX 1.6 cryptography bill of materials.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/scan"
)

// Meta describes the tool run that produced a result.
type Meta struct {
	Version string
	// Time stamps formats that record when they were made. Zero leaves
	// the timestamp out.
	Time time.Time
}

// Format names an output format.
type Format string

// Supported formats.
const (
	FormatText      Format = "text"
	FormatJSON      Format = "json"
	FormatSARIF     Format = "sarif"
	FormatCycloneDX Format = "cyclonedx"
)

var formats = []Format{FormatText, FormatJSON, FormatSARIF, FormatCycloneDX}

// Formats returns the supported format names as a readable list, for flag
// help and error messages.
func Formats() string {
	names := make([]string, len(formats))
	for i, f := range formats {
		names[i] = string(f)
	}
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " or " + names[last]
}

// ParseFormat checks that name is a supported format.
func ParseFormat(name string) (Format, error) {
	if f := Format(name); slices.Contains(formats, f) {
		return f, nil
	}
	return "", fmt.Errorf("unknown format %q (want %s)", name, Formats())
}

// Write renders res in the given format.
func Write(w io.Writer, format Format, res scan.Result, meta Meta) error {
	switch format {
	case FormatText:
		return Text(w, res)
	case FormatJSON:
		return JSON(w, res, meta)
	case FormatSARIF:
		return SARIF(w, res, meta)
	case FormatCycloneDX:
		return CycloneDX(w, res, meta)
	}
	return fmt.Errorf("unknown format %q (want %s)", format, Formats())
}

// Text writes one block per finding followed by a summary line. Every value
// that comes from a scanned file is sanitized, so a hostile file cannot
// inject terminal escape sequences.
func Text(w io.Writer, res scan.Result) error {
	ew := &errWriter{w: w}
	const indent = "                  " // aligns detail lines under the location
	for _, f := range res.Findings {
		ew.printf("%-8s  %s  %s\n", strings.ToUpper(f.Severity.String()), f.RuleID, clean(f.Location()))
		ew.printf("%s%s: %s\n", indent, clean(f.Algorithm), clean(f.Message))
		if f.Snippet != "" {
			ew.printf("%s> %s\n", indent, clean(f.Snippet))
		}
		ew.printf("%sfix: %s\n\n", indent, f.Recommendation)
	}
	for _, warn := range res.Warnings {
		ew.printf("warning: %s\n", clean(warn))
	}
	ew.printf("%s\n", summaryLine(res))
	return ew.err
}

// errWriter keeps the first write error so formatting code stays linear.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, args...)
	}
}

func summaryLine(res scan.Result) string {
	if res.Baselined > 0 {
		known := fmt.Sprintf(" %d more in the baseline.", res.Baselined)
		res.Baselined = 0
		if len(res.Findings) == 0 {
			return fmt.Sprintf("No new findings (%s).", scope(res)) + known
		}
		return summaryLine(res) + known
	}
	if len(res.Findings) == 0 {
		return fmt.Sprintf("No quantum-vulnerable cryptography found (%s).", scope(res))
	}
	counts := Counts(res.Findings)
	var parts []string
	for s := finding.SeverityCritical; s >= finding.SeverityInfo; s-- {
		if n := counts[s.String()]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	files := map[string]bool{}
	for _, f := range res.Findings {
		files[f.File] = true
	}
	targets, what := res.FilesScanned, "scanned files"
	if res.EndpointsProbed > 0 {
		targets, what = targets+res.EndpointsProbed, "scanned files and endpoints"
	}
	return fmt.Sprintf("%d findings in %d of %d %s (%s).",
		len(res.Findings), len(files), targets, what, strings.Join(parts, ", "))
}

// scope says how much was looked at.
func scope(res scan.Result) string {
	s := fmt.Sprintf("%d files scanned", res.FilesScanned)
	if res.EndpointsProbed > 0 {
		s += fmt.Sprintf(", %d endpoints probed", res.EndpointsProbed)
	}
	return s
}

// Counts tallies findings by severity name.
func Counts(fs []finding.Finding) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[f.Severity.String()]++
	}
	return out
}

// clean replaces control and format characters (including bidi overrides)
// with U+FFFD.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

// jsonReport is the stable JSON schema. Field names are part of the public
// interface; add fields rather than renaming them.
type jsonReport struct {
	Tool         string            `json:"tool"`
	Version      string            `json:"version"`
	FilesScanned int               `json:"files_scanned"`
	Endpoints    int               `json:"endpoints_probed,omitempty"`
	Baselined    int               `json:"baselined,omitempty"`
	Summary      map[string]int    `json:"summary"`
	Findings     []finding.Finding `json:"findings"`
	Warnings     []string          `json:"warnings,omitempty"`
}

// JSON writes the result as an indented JSON document.
func JSON(w io.Writer, res scan.Result, meta Meta) error {
	findings := res.Findings
	if findings == nil {
		findings = []finding.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonReport{
		Tool:         "pqscan",
		Version:      meta.Version,
		FilesScanned: res.FilesScanned,
		Endpoints:    res.EndpointsProbed,
		Baselined:    res.Baselined,
		Summary:      Counts(res.Findings),
		Findings:     findings,
		Warnings:     res.Warnings,
	})
}
