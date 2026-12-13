package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func project(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"main.go":    "package main\n\nvar _ = ed25519.Sign\n",
		"nginx.conf": "ssl_ecdh_curve X25519:prime256v1;\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestDefaultTextReportExitsZero(t *testing.T) {
	code, out, _ := runCLI(project(t))
	if code != exitOK {
		t.Errorf("exit %d, want 0 without -fail-on", code)
	}
	if !strings.Contains(out, "2 findings in 2 of 2 scanned files (1 high, 1 medium).") {
		t.Errorf("unexpected output:\n%s", out)
	}
}

func TestFailOn(t *testing.T) {
	root := project(t)
	for _, tc := range []struct {
		level string
		want  int
	}{
		{"medium", exitFindings},
		{"high", exitFindings},
		{"critical", exitOK},
		{"none", exitOK},
	} {
		if code, _, _ := runCLI("-fail-on", tc.level, root); code != tc.want {
			t.Errorf("-fail-on %s: exit %d, want %d", tc.level, code, tc.want)
		}
	}
}

func TestMinSeverityAndJSON(t *testing.T) {
	code, out, _ := runCLI("-format", "json", "-min-severity", "high", project(t))
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	var doc struct {
		Findings []struct {
			RuleID string `json:"rule_id"`
			File   string `json:"file"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].RuleID != "PQC013" || doc.Findings[0].File != "nginx.conf" {
		t.Errorf("findings = %+v", doc.Findings)
	}
}

func TestSARIFToFile(t *testing.T) {
	root := project(t)
	out := filepath.Join(t.TempDir(), "pqscan.sarif")
	code, stdout, _ := runCLI("-format", "sarif", "-o", out, "-exclude", "*.conf", root)
	if code != exitOK || stdout != "" {
		t.Fatalf("exit %d, stdout %q", code, stdout)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"version": "2.1.0"`)) || bytes.Contains(data, []byte("nginx.conf")) {
		t.Errorf("unexpected SARIF:\n%s", data)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"-format", "xml", "."},
		{"-fail-on", "severe", "."},
		{"-min-severity", "loud", "."},
		{"-bogus"},
		{filepath.Join(t.TempDir(), "missing")},
		{"-o", filepath.Join(t.TempDir(), "no", "such", "dir.json"), "."},
	} {
		if code, _, _ := runCLI(args...); code != exitError {
			t.Errorf("%v: exit %d, want %d", args, code, exitError)
		}
	}
}

func TestInfoFlags(t *testing.T) {
	code, out, _ := runCLI("-version")
	if code != exitOK || out != "pqscan dev\n" {
		t.Errorf("-version: %d %q", code, out)
	}
	code, out, _ = runCLI("-list-rules")
	if code != exitOK || !strings.Contains(out, "PQC013  high") || strings.Count(out, "\n") != 13 {
		t.Errorf("-list-rules: %d\n%s", code, out)
	}
	if code, _, errOut := runCLI("-h"); code != exitOK || !strings.Contains(errOut, "Usage: pqscan") {
		t.Errorf("-h: %d %q", code, errOut)
	}
}
