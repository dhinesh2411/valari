package httpapi_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSourceScanRequiresAllowlistedRootAndBlocksSymlinkEscape(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "source-root-security", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)

	testServer.SetPhaseARunner(newPhaseAManager(t))
	defer testServer.SetPhaseARunner(nil)

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "repo", "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	// No allowlist configured: source scans are disabled (fail closed).
	t.Setenv("VALARI_SOURCE_SCAN_ROOTS", "")
	out := e.expect(http.MethodPost, "/api/source-scans", map[string]any{
		"engagement_id": eng, "name": "disabled", "root_path": root,
	}, http.StatusForbidden)
	if errCode(out) != "source_scan_roots_not_configured" {
		t.Fatalf("disabled source scan code = %q", errCode(out))
	}

	t.Setenv("VALARI_SOURCE_SCAN_ROOTS", root)
	outside := t.TempDir()
	escape := filepath.Join(root, "escape-link")
	symlinkOK := os.Symlink(outside, escape) == nil
	if symlinkOK {
		out = e.expect(http.MethodPost, "/api/source-scans", map[string]any{
			"engagement_id": eng, "name": "symlink-escape", "root_path": escape,
		}, http.StatusForbidden)
		if errCode(out) != "source_scan_root_denied" {
			t.Fatalf("symlink escape code = %q", errCode(out))
		}
	}
	// Path traversal / sibling paths must not pass prefix matching.
	sibling := root + "2"
	if err := os.MkdirAll(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sibling)
	for _, bad := range []string{
		filepath.Join(root, "repo", "..", ".."),
		outside,
		sibling,
	} {
		out = e.expect(http.MethodPost, "/api/source-scans", map[string]any{
			"engagement_id": eng, "name": "outside", "root_path": bad,
		}, http.StatusForbidden)
		if errCode(out) != "source_scan_root_denied" {
			t.Fatalf("root %q code = %q", bad, errCode(out))
		}
	}
	// An allowed directory inside the allowlist succeeds and is stored canonicalized.
	scan := e.expect(http.MethodPost, "/api/source-scans", map[string]any{
		"engagement_id": eng, "name": "allowed", "root_path": filepath.Join(root, "repo"),
	}, http.StatusCreated)
	gotRoot := str(scan["root_path"])
	if resolved, _ := filepath.EvalSymlinks(root); !strings.HasPrefix(gotRoot, resolved) {
		t.Fatalf("stored root_path = %q, want under %q", gotRoot, resolved)
	}

	// Revoking the allowlist blocks starting an already-created scan.
	scanID := idOf(scan)
	t.Setenv("VALARI_SOURCE_SCAN_ROOTS", "")
	out = e.expect(http.MethodPost, "/api/source-scans/"+scanID+"/start", nil, http.StatusForbidden)
	if errCode(out) != "source_scan_root_denied" {
		t.Fatalf("start with revoked allowlist code = %q", errCode(out))
	}
}

func TestPhaseAPocRunRequiresConsentAndFailsClosed(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "poc-consent", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng)
	f := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "PoC consent test", "severity": "high",
		"vulnerability_class": "XSS", "endpoint": "app.example.com", "method": "GET", "path": "/search",
	}, http.StatusCreated)
	fid := idOf(f)
	mgr := newPhaseAManager(t)
	testServer.SetPhaseARunner(mgr)
	defer testServer.SetPhaseARunner(nil)

	script := "#!/bin/bash\nif [ \"$1\" = \"control\" ]; then exit 1; fi\necho VALARI-POC-CONFIRMED\n"
	// Stale/missing consent is rejected synchronously by the handler.
	e.expect(http.MethodPatch, "/api/engagements/"+eng, map[string]any{"authorization_confirmed": false}, http.StatusOK)
	out := e.expect(http.MethodPost, "/api/findings/"+fid+"/poc-runs", map[string]any{
		"script": script, "language": "bash",
	}, http.StatusConflict)
	if errCode(out) != "consent_required" {
		t.Fatalf("stale consent PoC run code = %q", errCode(out))
	}

	// Defense in depth: a pre-existing queued run must also fail closed in the
	// background runner when consent becomes stale before it starts.
	e.expect(http.MethodPatch, "/api/engagements/"+eng, map[string]any{"authorization_confirmed": true}, http.StatusOK)
	run, err := testServer.Store().CreatePOCRun(context.Background(), uuid.MustParse(fid), "bash", script, "", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	e.expect(http.MethodPatch, "/api/engagements/"+eng, map[string]any{"authorization_confirmed": false}, http.StatusOK)
	if err := mgr.StartPOCRun(context.Background(), run.ID); err != nil {
		t.Fatalf("StartPOCRun: %v", err)
	}
	var finalRun map[string]any
	waitFor(t, 20*time.Second, func() (bool, string) {
		got := e.expect(http.MethodGet, "/api/poc-runs/"+run.ID.String(), nil, http.StatusOK)
		finalRun = got
		st := str(got["status"])
		return st == "failed" || st == "proven" || st == "unproven", "poc status=" + st
	})
	if str(finalRun["status"]) != "failed" || !strings.Contains(str(finalRun["reason"]), "authorization") {
		t.Fatalf("stale-consent background run = %v", finalRun)
	}
}

func TestPhaseBSingleKnownIssueRetestRequiresConsent(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "known-retest-consent", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng)
	f := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Reflected XSS in search", "severity": "high",
		"vulnerability_class": "XSS", "endpoint": "app.example.com", "method": "GET", "path": "/search",
	}, http.StatusCreated)
	issue := e.expect(http.MethodPost, "/api/engagements/"+eng+"/known-issues", map[string]any{
		"finding_id": idOf(f), "language": "bash",
		"poc_script": "#!/bin/bash\nif [ \"$1\" = \"control\" ]; then exit 1; fi\necho VALARI-POC-CONFIRMED\n",
	}, http.StatusCreated)
	issueID := idOf(issue)

	mgr := newPhaseBManager(t, &phaseBFakeRunner{}, time.Minute, 3)
	testServer.SetPhaseBRunner(mgr)
	defer testServer.SetPhaseBRunner(nil)

	e.expect(http.MethodPatch, "/api/engagements/"+eng, map[string]any{"authorization_confirmed": false}, http.StatusOK)
	out := e.expect(http.MethodPost, "/api/known-issues/"+issueID+"/retest", nil, http.StatusConflict)
	if errCode(out) != "consent_required" {
		t.Fatalf("single known-issue retest consent code = %q", errCode(out))
	}
	runs := e.expect(http.MethodGet, "/api/known-issues/"+issueID+"/runs", nil, http.StatusOK)
	if len(items(runs)) != 0 {
		t.Fatalf("consent-rejected retest created runs: %v", runs)
	}
}
