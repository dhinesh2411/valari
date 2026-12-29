package pricing

import "testing"

func TestEstimateAndMatch(t *testing.T) {
	p := Price{Input: 4, Output: 20, Known: true}
	if got := Estimate(1_000_000, 500_000, p); got != 14 {
		t.Fatalf("estimate = %v want 14", got)
	}
	if got := Estimate(100, 100, Price{}); got != 0 {
		t.Fatalf("unknown price = %v want 0", got)
	}
	for _, tc := range []struct {
		pattern, model string
		want           bool
	}{
		{"gpt-6-sol", "gpt-6-sol", true},
		{"gpt-6-sol", "openai/gpt-6-sol", true},
		{"gpt-*", "openai/gpt-6-mini", true},
		{"deepseek-*", "deepseek-v4.1-flash", true},
		{"gpt-6-sol", "gpt-6-mini", false},
	} {
		if got := Match(tc.pattern, tc.model); got != tc.want {
			t.Errorf("Match(%q,%q)=%v want %v", tc.pattern, tc.model, got, tc.want)
		}
	}
}
