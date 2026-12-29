package httpapi

import "testing"

func TestHelperAgentDraftMissingOrInvalidToolsAndSkills(t *testing.T) {
	contexts := []map[string]any{
		{},
		{"tools": nil, "skills": nil},
		{"tools": "not-an-object", "skills": []any{}},
		{"tools": map[string]any{"items": nil}, "skills": map[string]any{"items": "bad"}},
	}
	for i, ctx := range contexts {
		resp := helperDraft(helperRequest{Message: "draft an agent for xss and sql", Kind: "agent"}, ctx)
		if resp.Kind != "agent" || len(resp.Draft) == 0 {
			t.Fatalf("context %d: helperDraft = %+v", i, resp)
		}
	}
}
