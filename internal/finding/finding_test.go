package finding

import (
	"encoding/json"
	"regexp"
	"testing"
)

func TestParseSeverity(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Severity
	}{
		{"info", SeverityInfo},
		{"LOW", SeverityLow},
		{"Medium", SeverityMedium},
		{"high", SeverityHigh},
		{"critical", SeverityCritical},
	} {
		got, err := ParseSeverity(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseSeverity(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Error("ParseSeverity(\"urgent\") succeeded, want error")
	}
}

func TestSeverityJSON(t *testing.T) {
	b, err := json.Marshal(struct{ S Severity }{SeverityHigh})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"S":"high"}` {
		t.Errorf("got %s", b)
	}
}

func TestSeverityStringOutOfRange(t *testing.T) {
	if got := Severity(42).String(); got != "severity(42)" {
		t.Errorf("got %q", got)
	}
}

func TestCatalogIsComplete(t *testing.T) {
	idPattern := regexp.MustCompile(`^PQC\d{3}$`)
	names := map[string]bool{}
	rules := Rules()
	if len(rules) == 0 {
		t.Fatal("empty catalog")
	}
	for i, r := range rules {
		if !idPattern.MatchString(r.ID) {
			t.Errorf("rule ID %q does not match PQCnnn", r.ID)
		}
		if i > 0 && rules[i-1].ID >= r.ID {
			t.Errorf("rules not sorted: %s before %s", rules[i-1].ID, r.ID)
		}
		if r.Name == "" || r.Summary == "" || r.Rationale == "" || r.Recommendation == "" {
			t.Errorf("rule %s has empty text fields", r.ID)
		}
		if names[r.Name] {
			t.Errorf("duplicate rule name %q", r.Name)
		}
		names[r.Name] = true
	}
}

func TestNew(t *testing.T) {
	f := New(RuleECDH, "X25519", "x25519 key agreement")
	if f.Severity != SeverityHigh || f.Recommendation == "" || f.RuleID != RuleECDH {
		t.Errorf("unexpected finding %+v", f)
	}
	defer func() {
		if recover() == nil {
			t.Error("New with unknown rule did not panic")
		}
	}()
	New("PQC999", "", "")
}
