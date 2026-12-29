package approval

import (
	"testing"

	"github.com/dhinesh2411/valari/internal/model"
)

func BenchmarkEvaluateRules(b *testing.B) {
	auto := "approve"
	deny := "deny"
	rules := []model.ApprovalRule{
		rule("deny-destructive", 10, "regex", `"(?i)(^|[;&|])\\s*(rm\\s+-rf|shutdown|reboot)\\b"`, "*", EffectDeny, &deny),
		rule("allow-http-read", 100, "regex", `"^(GET|HEAD|OPTIONS) https?://[^\\s]+$"`, "*", EffectAutoApprove, &auto),
		rule("allow-internal", 5, "regex", `"^valari_(submit_intents|submit_worker_report|record_finding|list_findings|share_note|verify_finding|oob|h1_search) "`, "*", EffectAutoApprove, &auto),
	}
	in := Input{ToolName: "valari_http_request", Canonical: "GET https://app.example.com/api/users"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := Evaluate(rules, in); !res.Matched || res.Effect != EffectAutoApprove {
			b.Fatal(res)
		}
	}
}
