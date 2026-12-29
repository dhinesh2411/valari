package h1brain

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestTerms(t *testing.T) {
	got := terms("  IDOR/BOLA, idor  --  \"SQL-injection\"  a  x 1234567890 ")
	if !reflect.DeepEqual(got, []string{"idor", "bola", "sql", "injection", "1234567890"}) {
		t.Fatalf("terms = %v", got)
	}
	many := terms("one two three four five six seven eight nine ten")
	if len(many) != 8 {
		t.Fatalf("terms limit = %d (%v), want 8", len(many), many)
	}
	if len(terms("  -- !! ")) != 0 {
		t.Fatal("punctuation should produce no terms")
	}
}

func TestSearcherUnavailable(t *testing.T) {
	if New("   ").Enabled() {
		t.Fatal("empty path reported enabled")
	}
	if New(filepath.Join(t.TempDir(), "missing.db")).Enabled() != true {
		// Enabled only checks configuration; availability is checked on Search.
		t.Fatal("configured path should report enabled")
	}
	s := New("")
	res, err := s.Search(context.Background(), "  -- !! ", 5)
	if err != nil || len(res) != 0 {
		t.Fatalf("empty-query on disabled searcher = %v, %v", res, err)
	}
	if _, err := s.Search(context.Background(), "idor", 5); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("disabled searcher err = %v, want ErrUnavailable", err)
	}
	missing := New(filepath.Join(t.TempDir(), "missing.db"))
	if _, err := missing.Search(context.Background(), "idor", 5); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing db err = %v, want ErrUnavailable", err)
	}
}

func makeH1DB(t *testing.T, withFTS bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "h1.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	schema := `CREATE TABLE reports (
		id INTEGER PRIMARY KEY,
		program TEXT, title TEXT, severity TEXT, weakness TEXT, body TEXT, url TEXT
	);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if withFTS {
		if _, err := db.Exec(`CREATE VIRTUAL TABLE reports_fts USING fts5(title, weakness, program)`); err != nil {
			t.Skipf("sqlite build has no FTS5: %v", err)
		}
	}
	reports := []struct {
		id                             int
		program, title, weakness, body string
	}{
		{1, "Acme", "IDOR in session token endpoint", "IDOR", "Read another user's session token"},
		{2, "Globex", "GraphQL IDOR exposes orders", "Broken Access Control", "orders query leaks data"},
		{3, "Initech", "Reflected XSS in search", "XSS", "search parameter is reflected"},
	}
	ftsStmt := `INSERT INTO reports_fts(rowid, title, weakness, program) VALUES (?, ?, ?, ?)`
	for _, r := range reports {
		if _, err := db.Exec(`INSERT INTO reports(id, program, title, severity, weakness, body, url)
			VALUES (?, ?, ?, 'high', ?, ?, ?)`,
			r.id, r.program, r.title, r.weakness, r.body, "https://hackerone.com/reports/"+string(rune('0'+r.id))); err != nil {
			t.Fatal(err)
		}
		if withFTS {
			if _, err := db.Exec(ftsStmt, r.id, r.title, r.weakness, r.program); err != nil {
				t.Fatal(err)
			}
		}
	}
	return path
}

func TestSearchFTSAndInjectionSafety(t *testing.T) {
	path := makeH1DB(t, true)
	s := New(path)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := s.Search(ctx, "session token", 5)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(res) != 1 || res[0].ID != 1 || res[0].Program != "Acme" {
		t.Fatalf("search results = %+v", res)
	}
	if res[0].Snippet == "" || res[0].URL == "" {
		t.Fatalf("result missing snippet/url: %+v", res[0])
	}
	// FTS operators/punctuation are stripped into plain terms and cannot
	// inject SQL or FTS syntax.
	res, err = s.Search(ctx, `"); DELETE FROM reports; --`, 5)
	if err != nil {
		t.Fatalf("injection-style query errored: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("injection-style query matched %+v", res)
	}
	var count int
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`SELECT count(*) FROM reports`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("reports table rows = %d, want 3", count)
	}
}

func TestSearchFallsBackToLikeWithoutFTS(t *testing.T) {
	path := makeH1DB(t, false)
	s := New(path)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := s.Search(ctx, "graphql orders", 5)
	if err != nil {
		t.Fatalf("fallback Search: %v", err)
	}
	if len(res) != 1 || res[0].ID != 2 {
		t.Fatalf("fallback results = %+v", res)
	}
	// Limit is clamped: <=0 or >20 becomes 5; a tiny DB returns what matches.
	res, err = s.Search(ctx, "xss", 0)
	if err != nil || len(res) != 1 || res[0].ID != 3 {
		t.Fatalf("limited results = %+v, %v", res, err)
	}
}
