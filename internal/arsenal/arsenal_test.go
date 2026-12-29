package arsenal

import (
	"strings"
	"testing"
)

func TestCatalogLoadAndLookup(t *testing.T) {
	all := All()
	if len(all) < 100 {
		t.Fatalf("arsenal catalog = %d items, want >= 100", len(all))
	}
	if Source() == "" {
		t.Fatal("catalog source is empty")
	}
	first := all[0]
	if first.Slug == "" || first.Name == "" || first.Phase == "" {
		t.Fatalf("malformed catalog item: %+v", first)
	}
	got, ok := Get("  " + strings.ToUpper(first.Slug) + " ")
	if !ok || got.Slug != first.Slug {
		t.Fatalf("Get(%q) = %+v, %v", first.Slug, got, ok)
	}
	if _, ok := Get("definitely-not-a-real-slug"); ok {
		t.Fatal("unknown slug found")
	}
	// All returns a copy that cannot mutate package state.
	all[0].Name = "MUTATED"
	if All()[0].Name == "MUTATED" {
		t.Fatal("All returned the internal slice")
	}
}

func TestFilteredPaginationAndFacets(t *testing.T) {
	native, total := Filtered(Filter{NativeOnly: true, Limit: 500})
	if total == 0 || len(native) == 0 {
		t.Fatalf("native filter returned %d/%d", len(native), total)
	}
	for _, it := range native {
		if it.Adapter != "native" {
			t.Fatalf("NativeOnly returned adapter %q", it.Adapter)
		}
	}
	page, total2 := Filtered(Filter{Limit: 2, Offset: 0})
	if len(page) != 2 || total2 == 0 {
		t.Fatalf("first page len=%d total=%d", len(page), total2)
	}
	page2, _ := Filtered(Filter{Limit: 2, Offset: 2})
	if len(page2) == 0 || page2[0].Slug == page[0].Slug {
		t.Fatalf("pagination did not advance: %v vs %v", page[0].Slug, page2[0].Slug)
	}
	beyond, _ := Filtered(Filter{Limit: 10, Offset: len(All()) + 5})
	if len(beyond) != 0 {
		t.Fatalf("offset beyond total returned %d", len(beyond))
	}
	if _, n := Filtered(Filter{Query: "zzzzzz-not-in-catalog"}); n != 0 {
		t.Fatalf("unknown query matched %d", n)
	}
	f := FacetsFor()
	if f.Total != len(All()) || len(f.Categories) == 0 || len(f.Phases) == 0 || len(f.Adapters) == 0 {
		t.Fatalf("facets = %+v", f)
	}
	if f.Native == 0 {
		t.Fatal("native facet count is zero")
	}
	for _, c := range f.Categories {
		if c.Value == "" || c.Count <= 0 {
			t.Fatalf("bad category facet: %+v", c)
		}
	}
}

func TestTemplatesRecommendAndPlaybook(t *testing.T) {
	ts := Templates()
	if len(ts) == 0 {
		t.Fatal("no built-in templates")
	}
	if got := MatchTemplate("totally unknown profile"); got.ID != "web-blackbox" {
		t.Fatalf("fallback template = %q, want web-blackbox", got.ID)
	}
	if got := MatchTemplate("entra id tenant attack"); got.ID == "" {
		t.Fatal("template match returned empty id")
	}
	byID, ok := GetTemplate(strings.ToUpper(ts[0].ID))
	if !ok || byID.ID != ts[0].ID {
		t.Fatalf("GetTemplate(%q) = %+v, %v", ts[0].ID, byID, ok)
	}
	if _, ok := GetTemplate("does-not-exist"); ok {
		t.Fatal("unknown template found")
	}
	recs := Recommend("recon", 3)
	if len(recs) > 3 {
		t.Fatalf("Recommend returned %d > 3", len(recs))
	}
	for _, it := range recs {
		if it.Adapter == "reference" || it.Kind == "resource" {
			t.Fatalf("Recommend returned non-actionable item: %+v", it)
		}
	}
	md := Playbook(All()[0], PlaybookContext{
		EngagementName: "Acme", Scope: "app.example.com", AuthorizationRef: "AUTH-1",
		RulesOfEngagement: "no destructive tests", Objective: "prove IDOR",
	})
	for _, want := range []string{"# Playbook:", "app.example.com", "AUTH-1", "Authorization and scope"} {
		if !strings.Contains(md, want) {
			t.Errorf("playbook missing %q", want)
		}
	}
	if PhaseChecklist("recon") == "" {
		t.Fatal("PhaseChecklist(recon) empty")
	}
}
