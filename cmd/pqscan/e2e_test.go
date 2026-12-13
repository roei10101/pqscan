package main

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// TestExampleLegacyService pins the findings for examples/legacy-service so
// the README's example output stays accurate.
func TestExampleLegacyService(t *testing.T) {
	code, out, errOut := runCLI("-format", "json", "-fail-on", "critical", "../../examples/legacy-service")
	if code != exitFindings {
		t.Fatalf("exit %d, want %d (stderr %q)", code, exitFindings, errOut)
	}
	var doc struct {
		FilesScanned int `json:"files_scanned"`
		Findings     []struct {
			RuleID string `json:"rule_id"`
			File   string `json:"file"`
			Line   int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range doc.Findings {
		got = append(got, f.File+":"+f.RuleID)
	}
	sort.Strings(got)
	want := []string{
		"KeyExchange.java:PQC002",
		"KeyExchange.java:PQC002",
		"nginx.conf:PQC001",
		"nginx.conf:PQC012",
		"nginx.conf:PQC013",
		"server.crt:PQC008",
		"server.go:PQC005",
		"server.go:PQC010",
		"server.go:PQC011",
		"server.go:PQC013",
		"tokens.py:PQC001",
		"tokens.py:PQC005",
		"tokens.py:PQC009",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if doc.FilesScanned != 5 {
		t.Errorf("files_scanned = %d, want 5", doc.FilesScanned)
	}
}
