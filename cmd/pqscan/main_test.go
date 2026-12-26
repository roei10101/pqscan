package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestBaselineGatesOnlyNewFindings(t *testing.T) {
	root := project(t)
	base := filepath.Join(t.TempDir(), "baseline.json")
	if code, _, errOut := runCLI("-format", "json", "-o", base, root); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}

	code, out, _ := runCLI("-baseline", base, "-fail-on", "info", root)
	if code != exitOK || !strings.Contains(out, "No new findings (2 files scanned). 2 more in the baseline.") {
		t.Errorf("exit %d for an unchanged project:\n%s", code, out)
	}

	// The known call moves down and a second one is added.
	src := "package main\n\n// comment\nvar _ = ed25519.Sign\n\nvar verify = ed25519.Verify\n"
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI("-baseline", base, "-fail-on", "info", root)
	if code != exitFindings || !strings.Contains(out, "main.go:6:") || strings.Contains(out, "main.go:4:") {
		t.Errorf("exit %d, want only the new call reported:\n%s", code, out)
	}
}

func TestBaselineErrors(t *testing.T) {
	root := project(t)
	for _, path := range []string{filepath.Join(root, "missing.json"), filepath.Join(root, "nginx.conf")} {
		if code, _, errOut := runCLI("-baseline", path, root); code != exitError || !strings.Contains(errOut, "-baseline: ") {
			t.Errorf("%s: exit %d: %s", path, code, errOut)
		}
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
	if code != exitOK || !strings.Contains(out, "PQC013  high") || strings.Count(out, "\n") != 14 {
		t.Errorf("-list-rules: %d\n%s", code, out)
	}
	if code, _, errOut := runCLI("-h"); code != exitOK || !strings.Contains(errOut, "Usage: pqscan") {
		t.Errorf("-h: %d %q", code, errOut)
	}
}

func tlsServer(t *testing.T, groups ...tls.CurveID) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{CurvePreferences: groups}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://")
}

func TestTLSProbeOnly(t *testing.T) {
	addr := tlsServer(t, tls.X25519)
	code, out, errOut := runCLI("-tls", addr, "-fail-on", "high")
	if code != exitFindings {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	if !strings.Contains(out, addr) || !strings.Contains(out, "PQC013") {
		t.Errorf("output:\n%s", out)
	}
	if !strings.Contains(out, "of 1 scanned files and endpoints") {
		t.Errorf("summary should count only the endpoint:\n%s", out)
	}
}

func TestTLSProbeWithPathsAndJSON(t *testing.T) {
	addr := tlsServer(t, tls.X25519MLKEM768)
	code, out, errOut := runCLI("-format", "json", "-tls", addr, project(t))
	if code != exitOK {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	var rep struct {
		FilesScanned    int `json:"files_scanned"`
		EndpointsProbed int `json:"endpoints_probed"`
		Findings        []struct {
			RuleID string `json:"rule_id"`
			File   string `json:"file"`
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.FilesScanned != 2 || rep.EndpointsProbed != 1 {
		t.Errorf("files=%d endpoints=%d", rep.FilesScanned, rep.EndpointsProbed)
	}
	for _, f := range rep.Findings {
		if f.File == addr && f.RuleID == "PQC013" {
			t.Errorf("hybrid server flagged: %+v", f)
		}
	}
}

func TestTLSProbeErrors(t *testing.T) {
	if code, _, errOut := runCLI("-tls", "no-port"); code != exitError || !strings.Contains(errOut, "host:port") {
		t.Errorf("bad address: exit %d, stderr %s", code, errOut)
	}
	if code, _, _ := runCLI("-timeout", "0s", "-tls", "localhost:1"); code != exitError {
		t.Errorf("zero timeout: exit %d", code)
	}
}

func TestSSHProbeErrors(t *testing.T) {
	// A TLS server is reachable but does not speak SSH.
	addr := tlsServer(t, tls.X25519)
	code, _, errOut := runCLI("-ssh", addr, "-timeout", "2s")
	if code != exitError || !strings.Contains(errOut, "-ssh "+addr) {
		t.Errorf("exit %d, stderr %s", code, errOut)
	}
}
