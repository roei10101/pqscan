package config

import (
	"strings"
	"testing"
)

func TestCheckELBPolicy(t *testing.T) {
	for policy, want := range map[string]bool{
		"ELBSecurityPolicy-2016-08":                  true,
		"ELBSecurityPolicy-TLS13-1-2-2021-06":        true,
		"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09": false,
		"my-classic-elb-policy":                      false,
		"":                                           false,
	} {
		f, got := CheckELBPolicy(policy, "message")
		if got != want {
			t.Errorf("CheckELBPolicy(%q) reported = %v, want %v", policy, got, want)
		}
		if got && (f.Algorithm != policy || !strings.Contains(f.Recommendation, "-PQ-")) {
			t.Errorf("CheckELBPolicy(%q) = %+v, want the policy and a hybrid one to move to", policy, f)
		}
	}
}
