// Package pricing computes token costs from a model price table.
package pricing

import (
	"path"
	"strings"
)

// Price is USD per million tokens.
type Price struct {
	Input       float64
	CachedInput float64
	Output      float64
	Known       bool
}

// Estimate returns the USD cost of input+output tokens. Reasoning tokens are
// billed as output by most providers, so callers pass them in outputTokens.
func Estimate(inputTokens, outputTokens int64, p Price) float64 {
	if !p.Known || (p.Input == 0 && p.Output == 0) {
		return 0
	}
	if inputTokens < 0 {
		inputTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	return (float64(inputTokens)/1_000_000)*p.Input + (float64(outputTokens)/1_000_000)*p.Output
}

// Match reports whether a pricing pattern matches a model id. Patterns are
// case-insensitive globs (path.Match syntax), matched against the full model
// id and against the id after the last "/" so "gpt-6-sol" matches
// "openai/gpt-6-sol".
func Match(pattern, model string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	model = strings.ToLower(strings.TrimSpace(model))
	if pattern == "" || model == "" {
		return false
	}
	candidates := []string{model}
	if i := strings.LastIndex(model, "/"); i >= 0 && i+1 < len(model) {
		candidates = append(candidates, model[i+1:])
	}
	for _, c := range candidates {
		if c == pattern {
			return true
		}
		if ok, err := path.Match(pattern, c); err == nil && ok {
			return true
		}
	}
	return false
}
