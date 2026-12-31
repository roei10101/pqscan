package config

import (
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
)

// DefaultELBPolicy is what the API uses for a listener without a policy. The
// AWS console picks a post-quantum policy instead, infrastructure code does
// not.
const DefaultELBPolicy = "ELBSecurityPolicy-2016-08"

// CheckELBPolicy reports an AWS load balancer security policy without ML-KEM
// groups. Policies that have them all carry PQ in their name. Names outside
// the ELBSecurityPolicy- family are custom policies and are not judged.
func CheckELBPolicy(policy, message string) (finding.Finding, bool) {
	if !strings.HasPrefix(policy, "ELBSecurityPolicy-") || strings.Contains(policy, "-PQ-") {
		return finding.Finding{}, false
	}
	f := finding.New(finding.RuleTLSClassicalGroups, policy, message)
	f.Recommendation = "Use a policy with ML-KEM hybrid groups, such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."
	return f, true
}
