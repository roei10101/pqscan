package baseline

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/report"
	"github.com/roei10101/pqscan/internal/scan"
)

// record writes findings the way pqscan does and reads them back.
func record(t *testing.T, findings ...finding.Finding) Baseline {
	t.Helper()
	var buf bytes.Buffer
	if err := report.JSON(&buf, scan.Result{Findings: findings}, report.Meta{}); err != nil {
		t.Fatal(err)
	}
	b, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFilter(t *testing.T) {
	known := finding.Finding{
		RuleID: "PQC001", Severity: finding.SeverityHigh, Algorithm: "RSA-2048",
		File: "a.go", Line: 10, Column: 2, Snippet: "rsa.GenerateKey(r, 2048)", Message: "RSA key",
	}
	with := func(change func(*finding.Finding)) finding.Finding {
		f := known
		change(&f)
		return f
	}
	moved := with(func(f *finding.Finding) { f.Line, f.Column = 99, 7 })
	reworded := with(func(f *finding.Finding) { f.Message = "wording of a later version" })
	otherFile := with(func(f *finding.Finding) { f.File = "b.go" })
	otherLine := with(func(f *finding.Finding) { f.Snippet = "k := rsa.GenerateKey(r, 2048)" })
	otherRule := with(func(f *finding.Finding) { f.RuleID = "PQC010" })
	cert := with(func(f *finding.Finding) { f.Snippet, f.Message = "", "certificate for a.example" })
	otherCert := with(func(f *finding.Finding) { f.Snippet, f.Message = "", "certificate for b.example" })

	b := record(t, known, cert)
	for _, tc := range []struct {
		name  string
		in    []finding.Finding
		fresh []finding.Finding
		known int
	}{
		{"unchanged", []finding.Finding{known, cert}, nil, 2},
		{"moved within the file", []finding.Finding{moved}, nil, 1},
		{"message reworded", []finding.Finding{reworded}, nil, 1},
		{"second copy", []finding.Finding{known, moved}, []finding.Finding{moved}, 1},
		{"elsewhere", []finding.Finding{otherFile, known, otherLine, otherRule}, []finding.Finding{otherFile, otherLine, otherRule}, 1},
		{"another certificate", []finding.Finding{otherCert}, []finding.Finding{otherCert}, 0},
		{"all fixed", nil, nil, 0},
	} {
		// The same baseline serves every case, so Filter must not use it up.
		fresh, n := b.Filter(tc.in)
		if !reflect.DeepEqual(fresh, tc.fresh) || n != tc.known {
			t.Errorf("%s: got %d known and %v, want %d and %v", tc.name, n, fresh, tc.known, tc.fresh)
		}
	}
}

func TestReadRejectsOtherDocuments(t *testing.T) {
	for _, doc := range []string{
		"", "[]", "{}", "not json",
		`{"version": "2.1.0", "runs": []}`,
		`{"tool": "toolsentry", "findings": []}`,
		`{"tool": "pqscan"}`,
	} {
		if _, err := Read(strings.NewReader(doc)); err == nil || !strings.Contains(err.Error(), "not a pqscan JSON report") {
			t.Errorf("Read(%q) error = %v", doc, err)
		}
	}
	if b := record(t); len(b) != 0 {
		t.Errorf("empty report gives %v", b)
	}
}
