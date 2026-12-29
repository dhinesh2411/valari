package attack

import "testing"

func TestBundledTechniquesAndLookup(t *testing.T) {
	all := All()
	if len(all) < 500 {
		t.Fatalf("bundled ATT&CK techniques = %d, want >= 500", len(all))
	}
	seen := map[string]bool{}
	validStages := map[string]bool{}
	for _, s := range Stages {
		validStages[s] = true
	}
	for _, tech := range all {
		if tech.ID == "" || tech.Name == "" {
			t.Fatalf("malformed technique: %+v", tech)
		}
		if seen[tech.ID] {
			t.Fatalf("duplicate technique ID %s", tech.ID)
		}
		seen[tech.ID] = true
		if !validStages[tech.Stage] {
			t.Fatalf("technique %s has invalid stage %q", tech.ID, tech.Stage)
		}
		if len(tech.Tactics) == 0 {
			t.Fatalf("technique %s has no tactics", tech.ID)
		}
	}
	got, ok := Lookup(" t1190 ")
	if !ok || got.ID != "T1190" || got.Name == "" {
		t.Fatalf("Lookup(T1190) = %+v, %v", got, ok)
	}
	if _, ok := Lookup("T99999"); ok {
		t.Fatal("unknown technique found")
	}
	if Stage("T1190") == "" {
		t.Fatal("Stage(T1190) empty")
	}
	if got := Stage("T99999"); got != "objective" {
		t.Fatalf("unknown technique stage = %q, want objective", got)
	}
	// All returns a copy callers cannot use to corrupt package state.
	a := All()
	a[0].Name = "MUTATED"
	if All()[0].Name == "MUTATED" {
		t.Fatal("All returned the internal slice")
	}
}

func TestStageFor(t *testing.T) {
	cases := []struct {
		tactics []string
		want    string
	}{
		{[]string{"reconnaissance"}, "recon"},
		{[]string{"resource-development"}, "recon"},
		{[]string{"initial-access"}, "initial_access"},
		{[]string{"execution"}, "execution"},
		{[]string{"persistence"}, "persistence"},
		{[]string{"privilege-escalation"}, "privilege_escalation"},
		{[]string{"credential-access"}, "privilege_escalation"},
		{[]string{"defense-evasion"}, "privilege_escalation"},
		{[]string{"discovery"}, "lateral_movement"},
		{[]string{"lateral-movement"}, "lateral_movement"},
		{[]string{"collection"}, "objective"},
		{[]string{"impact"}, "objective"},
		{[]string{"unknown-tactic"}, "objective"},
		{nil, "objective"},
		{[]string{"unknown", "execution"}, "execution"},
	}
	for _, tc := range cases {
		if got := stageFor(tc.tactics); got != tc.want {
			t.Errorf("stageFor(%v) = %q, want %q", tc.tactics, got, tc.want)
		}
	}
}
