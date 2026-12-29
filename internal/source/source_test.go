package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInventorySkipsSecretsAndRespectsIgnore(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md", "# app")
	write(".env", "SECRET=1")
	write("src/auth/login.ts", "import { db } from '../db';\nrouter.post('/api/login', handler);\nexport async function POST(req) {}\n")
	write("src/db.ts", "export const db = {};")
	write("src/app.ts", "import { login } from './auth/login';\nexport function run() { login(); }")
	write("node_modules/pkg/index.js", "evil")
	write(".valariignore", "generated/\n")
	write("generated/big.ts", "do not read")
	write("src/ignored.ts", "const x = '<script>alert(1)</script>'; alert(document.cookie)")
	// add symlink and binary
	_ = os.Symlink(filepath.Join(root, "src/db.ts"), filepath.Join(root, "src/link.ts"))
	write("src/blob.bin", "\x00\x01\x02")

	snapDir := t.TempDir()
	s, err := Inventory(root, snapDir, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, skipped := range []string{".env", "node_modules/pkg/index.js", "generated/big.ts", "src/link.ts"} {
		if _, ok := s.Files[skipped]; ok {
			t.Errorf("snapshot should skip %s", skipped)
		}
	}
	for _, want := range []string{"README.md", "src/auth/login.ts", "src/db.ts", "src/app.ts"} {
		if _, ok := s.Files[want]; !ok {
			t.Errorf("snapshot missing %s", want)
		}
		if _, err := os.Stat(filepath.Join(snapDir, filepath.FromSlash(want))); err != nil {
			t.Errorf("snapshot copy missing %s: %v", want, err)
		}
	}
	g := BuildGraph(s)
	if g.ImportEdges == 0 || len(g.Routes) == 0 {
		t.Fatalf("graph edges=%d routes=%d", g.ImportEdges, len(g.Routes))
	}
	batches := Plan(s)
	total := 0
	for _, b := range batches {
		total += len(b.Segments)
		if b.Chars > maxBatchChars {
			t.Errorf("batch too large: %d", b.Chars)
		}
		if !strings.Contains(BatchPrompt(s, b), "REVIEW KEY") {
			t.Errorf("prompt missing review key")
		}
	}
	if total == 0 {
		t.Fatal("no segments planned")
	}
}

func TestEvidenceValidationAndRelocation(t *testing.T) {
	s := &Snapshot{Files: map[string]string{"a.ts": "line one\n  const key = req.query.key;\n  eval(key);\nline four\n"}}
	c := Candidate{Title: "eval on query", Severity: "high", CWE: "cwe-95", File: "a.ts", Line: 1, EndLine: 2,
		Evidence: "const key = req.query.key;\n  eval(key);", Summary: "s", DataFlow: "query->eval", Impact: "rce", Remediation: "no eval"}
	if err := ValidateCandidate(c); err != nil {
		t.Fatal(err)
	}
	// The evidence is actually at lines 2-3, unique; relocation fixes lines and indentation.
	c = CanonicalizeEvidence(s, c)
	if c.Line != 2 || c.EndLine != 3 {
		t.Fatalf("relocated lines = %d-%d evidence=%q", c.Line, c.EndLine, c.Evidence)
	}
	if err := CheckEvidence(s, c); err != nil {
		t.Fatalf("canonical evidence rejected: %v", err)
	}
	c.Evidence = "totally invented"
	if CheckEvidence(s, c) == nil {
		t.Fatal("invented evidence accepted")
	}
	c2 := c
	c2.File = "../etc/passwd"
	if CheckEvidence(s, c2) == nil {
		t.Fatal("outside snapshot accepted")
	}
}

func TestWSTGChecklistEmbedded(t *testing.T) {
	if !strings.Contains(WSTGChecklist(), "WSTG-ATHZ") {
		t.Fatal("embedded WSTG checklist missing")
	}
}
