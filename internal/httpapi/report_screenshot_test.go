package httpapi_test

import (
	"encoding/base64"
	stdhtml "html"
	"net/http"
	"strings"
	"testing"
)

func TestReportScreenshotFallbackAndExplicitSelection(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "report-screenshot-fallback", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng)

	png, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	if err != nil {
		t.Fatal(err)
	}
	pngB64 := base64.StdEncoding.EncodeToString(png)

	// Screenshot A: browser page URL is unrelated to the finding's API URL/path,
	// which used to make the report drop the screenshot.
	shotA := e.expect(http.MethodPost, "/api/evidence", map[string]any{
		"task_id": task, "method": "SCREENSHOT", "url": "https://app.example.com/account/profile", "source": "browser",
		"request":  map[string]any{"method": "SCREENSHOT", "url": "https://app.example.com/account/profile"},
		"response": map[string]any{"status": 200, "body": pngB64, "mime": "image/png", "encoding": "base64"},
	}, http.StatusCreated)
	shotAID := idOf(shotA)
	e.expect(http.MethodPatch, "/api/evidence/"+shotAID+"/annotations", map[string]any{
		"annotations": []any{map[string]any{"x": 0.1, "y": 0.2, "w": 0.3, "h": 0.25, "label": "account profile", "color": "red"}},
	}, http.StatusOK)

	httpURL := "https://app.example.com/api/users?id=1"
	ev := makeEvidence(t, e, task, map[string]any{
		"method": "GET", "url": httpURL,
		"headers": map[string]string{"Accept": "application/json"},
	}, map[string]any{"status": 200, "body": `{"id":1}`, "headers": map[string]string{"Content-Type": "application/json"}}, httpURL, "GET", 200, "")

	find := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Finding without matching screenshot URL", "severity": "high",
		"evidence_id": ev, "endpoint": "https://app.example.com/api/users", "method": "GET", "path": "/api/users",
		"vulnerability_class": "IDOR", "cvss_score": 7.5,
		"poc": map[string]any{"description": "Screenshot URL differs from the API endpoint."},
	}, http.StatusCreated)
	fid := idOf(find)

	code, body, _ := e.raw(http.MethodGet, "/api/tasks/"+task+"/report.html?print=1")
	if code != http.StatusOK {
		t.Fatalf("task report = %d", code)
	}
	plain := stdhtml.UnescapeString(body)
	if !strings.Contains(plain, "data:image/png;base64,"+pngB64) {
		t.Errorf("report missing nearest screenshot when URLs differ")
	}
	if !strings.Contains(body, "ann-box ann-red") || !strings.Contains(body, "account profile") {
		t.Errorf("report missing screenshot annotation overlay")
	}

	// Finding report uses the same fallback.
	code, fbody, _ := e.raw(http.MethodGet, "/api/findings/"+fid+"/report.html?print=1")
	if code != http.StatusOK || !strings.Contains(stdhtml.UnescapeString(fbody), "data:image/png;base64,"+pngB64) {
		t.Errorf("finding report missing screenshot (status %d)", code)
	}

	// A newer screenshot B (stored with a data: URI prefix) exists, but an
	// explicit PoC screenshot_evidence_id selects screenshot A deterministically.
	pngB := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p9sAAAAASUVORK5CYII="
	shotB := e.expect(http.MethodPost, "/api/evidence", map[string]any{
		"task_id": task, "method": "SCREENSHOT", "url": "https://app.example.com/other", "source": "browser",
		"request":  map[string]any{"method": "SCREENSHOT", "url": "https://app.example.com/other"},
		"response": map[string]any{"status": 200, "body": "data:image/png;base64," + pngB, "mime": "image/png", "encoding": "base64"},
	}, http.StatusCreated)
	_ = shotB

	// Point the finding at screenshot A via PoC.
	e.expect(http.MethodPatch, "/api/findings/"+fid, map[string]any{
		"poc": map[string]any{
			"description":            "Screenshot URL differs from the API endpoint.",
			"screenshot_evidence_id": shotAID,
		},
	}, http.StatusOK)
	code, body, _ = e.raw(http.MethodGet, "/api/tasks/"+task+"/report.html?print=1")
	if code != http.StatusOK {
		t.Fatalf("task report after explicit screenshot = %d", code)
	}
	plain = stdhtml.UnescapeString(body)
	if !strings.Contains(plain, "data:image/png;base64,"+pngB64) || strings.Contains(plain, "data:image/png;base64,"+pngB) {
		t.Errorf("explicit screenshot_evidence_id did not override the newer nearest screenshot")
	}
	if !strings.Contains(body, "ann-box ann-red") {
		t.Errorf("explicit screenshot annotation missing")
	}

	// A finding with a data: URI body screenshot (no raw base64) is also supported.
	find2 := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Finding with data URI screenshot", "severity": "low",
		"endpoint": "https://app.example.com/other", "method": "GET", "path": "/other",
		"poc": map[string]any{"description": "Data URI screenshot payload.", "screenshot_evidence_id": idOf(shotB)},
	}, http.StatusCreated)
	code, body2, _ := e.raw(http.MethodGet, "/api/findings/"+idOf(find2)+"/report.html?print=1")
	if code != http.StatusOK || !strings.Contains(stdhtml.UnescapeString(body2), "data:image/png;base64,"+pngB) {
		t.Errorf("data URI screenshot body was not rendered in report")
	}
}

func TestEvidenceAcceptsLargeScreenshotBody(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "large-screenshot-evidence", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng)

	// Older builds capped JSON bodies at 2 MiB, so a realistic >500 KB
	// screenshot (base64 plus JSON overhead) could not be saved as evidence.
	big := strings.Repeat("A", 2_200_000)
	out := e.expect(http.MethodPost, "/api/evidence", map[string]any{
		"task_id": task, "method": "SCREENSHOT", "url": "https://app.example.com/", "source": "browser",
		"request":  map[string]any{"method": "SCREENSHOT", "url": "https://app.example.com/"},
		"response": map[string]any{"status": 200, "body": big, "mime": "image/png", "encoding": "base64"},
	}, http.StatusCreated)
	if idOf(out) == "" {
		t.Fatal("large screenshot evidence was not created")
	}
}
