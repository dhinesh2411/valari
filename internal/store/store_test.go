package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dhinesh2411/valari/internal/model"
)

func TestClampPagination(t *testing.T) {
	cases := []struct {
		limit, offset, wantLimit, wantOffset int
	}{
		{0, 0, 100, 0},
		{-5, -2, 100, 0},
		{50, 10, 50, 10},
		{999, 0, 500, 0},
		{500, 5, 500, 5},
	}
	for _, tc := range cases {
		l, o := clampPagination(tc.limit, tc.offset)
		if l != tc.wantLimit || o != tc.wantOffset {
			t.Errorf("clampPagination(%d,%d) = (%d,%d), want (%d,%d)",
				tc.limit, tc.offset, l, o, tc.wantLimit, tc.wantOffset)
		}
	}
}

func TestMapErr(t *testing.T) {
	if mapErr(nil) != nil {
		t.Fatal("mapErr(nil) should be nil")
	}
	if !errors.Is(mapErr(pgx.ErrNoRows), ErrNotFound) {
		t.Fatal("ErrNoRows was not mapped to ErrNotFound")
	}
	cases := []struct {
		code string
		want error
	}{
		{"23505", ErrConflict},
		{"23503", ErrInvalid},
		{"23514", ErrInvalid},
		{"22P02", ErrInvalid},
		{"22007", ErrInvalid},
		{"22003", ErrInvalid},
	}
	for _, tc := range cases {
		err := mapErr(&pgconn.PgError{Code: tc.code, ConstraintName: "c_test"})
		if !errors.Is(err, tc.want) {
			t.Errorf("mapErr(%s) = %v, want wrapping %v", tc.code, err, tc.want)
		}
	}
	plain := errors.New("connection reset")
	if got := mapErr(plain); !errors.Is(got, plain) {
		t.Fatalf("plain error was not preserved: %v", got)
	}
}

func TestJSONAndPointerHelpers(t *testing.T) {
	if got := string(jsonOrEmpty(nil)); got != "{}" {
		t.Fatalf("jsonOrEmpty(nil) = %q", got)
	}
	if got := string(jsonOrEmpty([]byte(`{"a":1}`))); got != `{"a":1}` {
		t.Fatalf("jsonOrEmpty(value) = %q", got)
	}
	if got := string(jsonArrayOrEmpty(nil)); got != "[]" {
		t.Fatalf("jsonArrayOrEmpty(nil) = %q", got)
	}
	if got := string(jsonArrayOrEmpty([]byte(`[1]`))); got != "[1]" {
		t.Fatalf("jsonArrayOrEmpty(value) = %q", got)
	}
	if derefString(nil) != "" {
		t.Fatal("derefString(nil) not empty")
	}
	s := "x"
	if derefString(&s) != "x" || derefInt64(&[]int64{7}[0]) != 7 || derefInt64(nil) != 0 {
		t.Fatal("pointer deref helpers mismatch")
	}
}

func TestMatchGlob(t *testing.T) {
	ok, err := MatchGlob("probe")
	if err != nil || !ok {
		t.Fatalf("MatchGlob(probe) = %v, %v", ok, err)
	}
	ok, err = MatchGlob("other")
	if err != nil || ok {
		t.Fatalf("MatchGlob(other) = %v, %v", ok, err)
	}
	if _, err := MatchGlob("["); err == nil {
		t.Fatal("malformed glob accepted")
	}
}

func TestMemoryDedupeKey(t *testing.T) {
	fid := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	a := memoryDedupeKey("retest", &fid, "title", "content")
	b := memoryDedupeKey("retest", &fid, "title", "content")
	if a != b || len(a) != 64 {
		t.Fatalf("dedupe key unstable: %q vs %q", a, b)
	}
	if memoryDedupeKey("note", &fid, "title", "content") == a {
		t.Fatal("kind not included in dedupe key")
	}
	if memoryDedupeKey("retest", nil, "title", "content") == a {
		t.Fatal("finding id not included in dedupe key")
	}
	if memoryDedupeKey("retest", &fid, "title", "content2") == a {
		t.Fatal("content not included in dedupe key")
	}
}

func TestDefaultSkillPolicy(t *testing.T) {
	eng := uuid.New()
	p := DefaultSkillPolicy(eng)
	if p.EngagementID != eng || p.Mode != "manual" ||
		p.MaxWorker != 6 || p.MaxPlanner != 2 || p.MaxReporter != 2 || p.MaxChars != 40000 {
		t.Fatalf("DefaultSkillPolicy = %+v", p)
	}
	if p.Include == nil || p.Exclude == nil || len(p.Include) != 0 || len(p.Exclude) != 0 {
		t.Fatalf("default include/exclude must be empty slices: %+v", p)
	}
}

func TestFilterWhereBuilders(t *testing.T) {
	eng := uuid.New()
	af := AssetFilter{EngagementID: eng, Type: "domain", Query: "example", Coverage: "tested", Limit: 10}
	sql, args := af.where()
	if len(args) != 3 || args[0] != eng || args[1] != "domain" || args[2] != "%example%" {
		t.Fatalf("asset args = %v", args)
	}
	for _, want := range []string{"a.engagement_id = $1", "a.type = $2", "a.value ILIKE $3", "COALESCE(c.tested, false)"} {
		if !strings.Contains(sql, want) {
			t.Errorf("asset where missing %q: %s", want, sql)
		}
	}
	_, args = (AssetFilter{EngagementID: eng, Coverage: "untested"}).where()
	if len(args) != 1 {
		t.Fatalf("untested asset args = %v", args)
	}
	sql, _ = (AssetFilter{EngagementID: eng, Coverage: "untested"}).where()
	if !strings.Contains(sql, "NOT COALESCE(c.tested, false)") {
		t.Fatalf("untested where = %s", sql)
	}

	task := uuid.New()
	ff := FindingFilter{
		EngagementID: &eng, TaskID: &task, Status: "open", Severity: "high",
		TriageState: "open", ExcludeDismissed: true, AssignedTo: "patch1", Query: "xss",
	}
	sql, args = ff.where()
	if len(args) != 7 {
		t.Fatalf("finding args = %d (%v), want 7", len(args), args)
	}
	for _, want := range []string{
		"t.engagement_id = $1", "f.task_id = $2", "f.status = $3", "f.severity = $4",
		"f.triage_state = $5", "f.triage_state <> 'dismissed'", "f.assigned_to = $6", "f.title ILIKE $7",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("finding where missing %q: %s", want, sql)
		}
	}
	sql, args = (FindingFilter{}).where()
	if len(args) != 0 || sql != "(true)" {
		t.Fatalf("empty finding where = %q args=%v", sql, args)
	}
}

func TestToolIDSerialization(t *testing.T) {
	id1, id2 := uuid.New(), uuid.New()
	raw := MarshalToolIDs([]uuid.UUID{id1, id2})
	got := ParseToolIDs(raw)
	if len(got) != 2 || got[0] != id1 || got[1] != id2 {
		t.Fatalf("roundtrip = %v", got)
	}
	if got := ParseToolIDs(json.RawMessage(`not json`)); got != nil {
		t.Fatalf("invalid JSON parsed as %v", got)
	}
	if got := ParseToolIDs(nil); got != nil {
		t.Fatalf("nil parsed as %v", got)
	}
	if string(MarshalToolIDs(nil)) != "[]" {
		t.Fatalf("nil marshaled as %s", MarshalToolIDs(nil))
	}
}

func TestContainsSeparatorAndTypeHelpers(t *testing.T) {
	cases := []struct {
		tool, server string
		want         bool
	}{
		{"github.list", "github", true},
		{"github-list", "github", true},
		{"github_list", "github", true},
		{"github/list", "github", true},
		{"mcp__github__list", "github", false},
		{"github:list", "github", false},
		{"githublist", "github", false},
		{"mygithub_list", "github", false},
	}
	for _, tc := range cases {
		if got := containsSeparator(tc.tool, tc.server); got != tc.want {
			t.Errorf("containsSeparator(%q,%q)=%v want %v", tc.tool, tc.server, got, tc.want)
		}
	}
	// Type-level sanity: model.Contains and the store package share enums.
	for _, typ := range model.AssetTypes {
		if !model.Contains(model.AssetTypes, typ) {
			t.Fatalf("asset type %q not in enum", typ)
		}
	}
	_ = fmt.Sprint("store tests compile")
}
