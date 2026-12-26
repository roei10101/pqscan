package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/scan"
)

func sample() scan.Result {
	a := finding.New(finding.RuleECDH, "ECDH X25519", "X25519 key agreement")
	a.File, a.Line, a.Column, a.Snippet = "svc/kex.go", 12, 9, "k, _ := ecdh.X25519().GenerateKey(rand.Reader)"
	b := finding.New(finding.RuleWeakKeySize, "RSA-1024", "certificate \"legacy\": 1024-bit RSA key")
	b.File, b.Line, b.Column = "certs/legacy.pem", 1, 1
	c := finding.New(finding.RuleEdDSA, "Ed25519", "Ed25519 signature")
	c.File, c.Line, c.Column = "svc/kex.go", 30, 2
	return scan.Result{Findings: []finding.Finding{b, a, c}, FilesScanned: 7}
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"CRITICAL  PQC010  certs/legacy.pem:1:1",
		"HIGH      PQC002  svc/kex.go:12:9",
		"> k, _ := ecdh.X25519().GenerateKey(rand.Reader)",
		"fix: Migrate key establishment to ML-KEM-768",
		"3 findings in 2 of 7 scanned files (1 critical, 1 high, 1 medium).",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
}

func TestTextNoFindingsAndWarnings(t *testing.T) {
	var buf bytes.Buffer
	res := scan.Result{FilesScanned: 3, Warnings: []string{"x.go: permission denied"}}
	if err := Text(&buf, res); err != nil {
		t.Fatal(err)
	}
	want := "warning: x.go: permission denied\nNo quantum-vulnerable cryptography found (3 files scanned).\n"
	if buf.String() != want {
		t.Errorf("got %q", buf.String())
	}
}

func TestTextSanitizesFileContent(t *testing.T) {
	f := finding.New(finding.RuleWeakHash, "MD5", "MD5 hash")
	f.File, f.Line, f.Column = "evil\x1b[2J.go", 1, 1
	f.Snippet = "h := md5.New() // \u202egnp.exe\x07"
	var buf bytes.Buffer
	if err := Text(&buf, scan.Result{Findings: []finding.Finding{f}, FilesScanned: 1}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(buf.String(), "\x1b\x07\u202e") {
		t.Errorf("control characters leaked into output: %q", buf.String())
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample(), Meta{Version: "v0.1.0"}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Tool         string         `json:"tool"`
		Version      string         `json:"version"`
		FilesScanned int            `json:"files_scanned"`
		Summary      map[string]int `json:"summary"`
		Findings     []struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			File     string `json:"file"`
			Line     int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Tool != "pqscan" || got.Version != "v0.1.0" || got.FilesScanned != 7 {
		t.Errorf("header: %+v", got)
	}
	if got.Summary["critical"] != 1 || got.Summary["high"] != 1 || got.Summary["medium"] != 1 {
		t.Errorf("summary: %v", got.Summary)
	}
	if len(got.Findings) != 3 || got.Findings[0].Severity != "critical" || got.Findings[0].RuleID != "PQC010" {
		t.Errorf("findings: %+v", got.Findings)
	}
}

func TestJSONEmptyFindingsIsArray(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, scan.Result{}, Meta{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Errorf("want empty array, got %s", buf.String())
	}
}

func TestWriteUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, "xml", scan.Result{}, Meta{}); err == nil {
		t.Error("want error for unknown format")
	}
}

func TestSummaryCountsProbedEndpoints(t *testing.T) {
	clean := scan.Result{FilesScanned: 0, EndpointsProbed: 2}
	if got := summaryLine(clean); got != "No quantum-vulnerable cryptography found (0 files scanned, 2 endpoints probed)." {
		t.Errorf("clean: %q", got)
	}
	f := finding.New(finding.RuleTLSClassicalGroups, "TLS 1.3", "m")
	f.File = "example.com:443"
	res := scan.Result{FilesScanned: 4, EndpointsProbed: 1, Findings: []finding.Finding{f}}
	if got := summaryLine(res); got != "1 findings in 1 of 5 scanned files and endpoints (1 high)." {
		t.Errorf("findings: %q", got)
	}
}

func TestSummaryCountsBaselinedFindings(t *testing.T) {
	res := sample()
	res.Baselined = 3
	plain := res
	plain.Baselined = 0
	if got, want := summaryLine(res), summaryLine(plain)+" 3 more in the baseline."; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	got := summaryLine(scan.Result{FilesScanned: 5, Baselined: 3})
	if want := "No new findings (5 files scanned). 3 more in the baseline."; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
}

func TestParseFormat(t *testing.T) {
	if f, err := ParseFormat("sarif"); err != nil || f != FormatSARIF {
		t.Errorf("sarif: got %q, %v", f, err)
	}
	_, err := ParseFormat("xml")
	if err == nil || !strings.Contains(err.Error(), "want text, json, sarif or cyclonedx") {
		t.Errorf("xml: error %v should list the supported formats", err)
	}
}
