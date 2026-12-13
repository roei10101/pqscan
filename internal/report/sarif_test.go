package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/scan"
)

type sarifDoc struct {
	Version string `json:"version"`
	Runs    []struct {
		ColumnKind string `json:"columnKind"`
		Tool       struct {
			Driver struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Rules   []struct {
					ID         string `json:"id"`
					Properties struct {
						SecuritySeverity string `json:"security-severity"`
					} `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex int    `json:"ruleIndex"`
			Level     string `json:"level"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI       string `json:"uri"`
						URIBaseID string `json:"uriBaseId"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine   int `json:"startLine"`
						StartColumn int `json:"startColumn"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatSARIF, sample(), Meta{Version: "v0.1.0"}); err != nil {
		t.Fatal(err)
	}
	var doc sarifDoc
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("bad envelope: %+v", doc)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "pqscan" || run.Tool.Driver.Version != "v0.1.0" || run.ColumnKind != "unicodeCodePoints" {
		t.Errorf("driver: %+v", run.Tool.Driver)
	}
	if len(run.Tool.Driver.Rules) != len(finding.Rules()) {
		t.Errorf("got %d rules, want the full catalog", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 3 {
		t.Fatalf("got %d results", len(run.Results))
	}
	for _, r := range run.Results {
		rule := run.Tool.Driver.Rules[r.RuleIndex]
		if rule.ID != r.RuleID {
			t.Errorf("ruleIndex %d points at %s, want %s", r.RuleIndex, rule.ID, r.RuleID)
		}
		if rule.Properties.SecuritySeverity == "" {
			t.Errorf("rule %s has no security-severity", rule.ID)
		}
	}
	first := run.Results[0]
	loc := first.Locations[0].PhysicalLocation
	if first.Level != "error" || loc.ArtifactLocation.URI != "certs/legacy.pem" || loc.ArtifactLocation.URIBaseID != "%SRCROOT%" || loc.Region.StartLine != 1 {
		t.Errorf("first result: %+v", first)
	}
	if run.Results[2].Level != "warning" {
		t.Errorf("medium finding level = %q, want warning", run.Results[2].Level)
	}
}

func TestSARIFEmptyResultsIsArray(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, scan.Result{}, Meta{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"results": []`)) {
		t.Error("results should be an empty array, not null")
	}
}

func TestArtifactURI(t *testing.T) {
	for in, want := range map[string]sarifArtifact{
		"src/main.go":         {URI: "src/main.go", URIBaseID: "%SRCROOT%"},
		"./conf/nginx.conf":   {URI: "conf/nginx.conf", URIBaseID: "%SRCROOT%"},
		"dir with space/a.go": {URI: "dir%20with%20space/a.go", URIBaseID: "%SRCROOT%"},
		"/etc/ssl/cert.pem":   {URI: "file:///etc/ssl/cert.pem"},
	} {
		if got := artifact(in); got != want {
			t.Errorf("artifact(%q) = %+v, want %+v", in, got, want)
		}
	}
}

func TestSeverityMappings(t *testing.T) {
	for s, want := range map[finding.Severity][2]string{
		finding.SeverityCritical: {"error", "9.5"},
		finding.SeverityHigh:     {"error", "8.0"},
		finding.SeverityMedium:   {"warning", "5.5"},
		finding.SeverityLow:      {"note", "3.0"},
		finding.SeverityInfo:     {"note", ""},
	} {
		if got := [2]string{sarifLevel(s), securitySeverity(s)}; got != want {
			t.Errorf("%s: got %v, want %v", s, got, want)
		}
	}
}
