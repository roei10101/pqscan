package report

import (
	"encoding/json"
	"io"
	"net/url"
	"path"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/scan"
)

// SARIF 2.1.0 (OASIS) types, limited to the fields pqscan fills in. GitHub
// code scanning reads ruleId, level, locations and the rule's
// "security-severity" property.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool     `json:"tool"`
	ColumnKind string        `json:"columnKind"`
	Results    []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifMarkdown struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     sarifText         `json:"shortDescription"`
	FullDescription      sarifText         `json:"fullDescription"`
	Help                 sarifMarkdown     `json:"help"`
	HelpURI              string            `json:"helpUri"`
	DefaultConfiguration sarifRuleConfig   `json:"defaultConfiguration"`
	Properties           sarifRuleProperty `json:"properties"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifRuleProperty struct {
	Tags             []string `json:"tags"`
	Precision        string   `json:"precision"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

const (
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	projectURL  = "https://github.com/roei10101/pqscan"
)

// sarifLevel maps a severity to a SARIF result level.
func sarifLevel(s finding.Severity) string {
	switch {
	case s >= finding.SeverityHigh:
		return "error"
	case s == finding.SeverityMedium:
		return "warning"
	}
	return "note"
}

// securitySeverity maps a severity onto GitHub's 0-10 scale so code scanning
// shows the same label (critical > 9.0, high 7.0-8.9, medium 4.0-6.9,
// low 0.1-3.9).
func securitySeverity(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical:
		return "9.5"
	case finding.SeverityHigh:
		return "8.0"
	case finding.SeverityMedium:
		return "5.5"
	case finding.SeverityLow:
		return "3.0"
	}
	return ""
}

// SARIF writes the result as a SARIF 2.1.0 log, suitable for
// github/codeql-action/upload-sarif.
func SARIF(w io.Writer, res scan.Result, meta Meta) error {
	rules := finding.Rules()
	index := make(map[string]int, len(rules))
	driver := sarifDriver{Name: "pqscan", Version: meta.Version, InformationURI: projectURL}
	for i, r := range rules {
		index[r.ID] = i
		driver.Rules = append(driver.Rules, sarifRule{
			ID:               r.ID,
			Name:             r.Name,
			ShortDescription: sarifText{r.Summary},
			FullDescription:  sarifText{r.Rationale},
			Help: sarifMarkdown{
				Text:     r.Rationale + "\n\nRecommendation: " + r.Recommendation,
				Markdown: r.Rationale + "\n\n**Recommendation:** " + r.Recommendation,
			},
			HelpURI:              projectURL + "#rules",
			DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(r.Severity)},
			Properties: sarifRuleProperty{
				Tags:             []string{"security", "cryptography", "post-quantum"},
				Precision:        "high",
				SecuritySeverity: securitySeverity(r.Severity),
			},
		})
	}

	results := make([]sarifResult, 0, len(res.Findings))
	for _, f := range res.Findings {
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     sarifLevel(f.Severity),
			Message:   sarifText{f.Algorithm + ": " + f.Message + ". " + f.Recommendation},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: artifact(f.File),
				Region:           sarifRegion{StartLine: f.Line, StartColumn: f.Column},
			}}},
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, ColumnKind: "unicodeCodePoints", Results: results}},
	})
}

// artifact turns a report path into a SARIF artifact location. Relative
// paths are resolved against %SRCROOT% so code scanning can link them to the
// repository; absolute paths become file URIs.
func artifact(p string) sarifArtifact {
	segments := strings.Split(p, "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	escaped := strings.Join(segments, "/")
	if path.IsAbs(p) {
		return sarifArtifact{URI: "file://" + escaped}
	}
	return sarifArtifact{URI: strings.TrimPrefix(escaped, "./"), URIBaseID: "%SRCROOT%"}
}
