package httpapi_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	stdhtml "html"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

// uploadMultipart posts a single file field as multipart/form-data.
func (e *env) uploadMultipart(path, field, filename string, data []byte) (int, map[string]any, string) {
	e.t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile(field, filename)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		e.t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		e.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, e.base+path, &buf)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	if e.token != "" {
		req.Header.Set("Authorization", "Bearer "+e.token)
	}
	resp, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	return resp.StatusCode, m, string(raw)
}

func TestBrandingLogoUploadAndReport(t *testing.T) {
	e := newEnv(t)
	anon := &env{t: t, base: testBaseURL, http: e.http}

	// Branding metadata and logo URL are public so the login screen can render them.
	pub := anon.expect(http.MethodGet, "/api/branding", nil, http.StatusOK)
	if str(pub["org_name"]) == "" {
		t.Fatalf("public branding missing org_name: %v", pub)
	}

	t.Cleanup(func() {
		e.expect(http.MethodDelete, "/api/branding/logo", nil, http.StatusOK)
		e.expect(http.MethodPut, "/api/branding", map[string]any{"org_name": "Valari"}, http.StatusOK)
	})

	// Organization name is editable by admin and reflected in reports.
	out := e.expect(http.MethodPut, "/api/branding", map[string]any{"org_name": "Northwind Security"}, http.StatusOK)
	if str(out["org_name"]) != "Northwind Security" {
		t.Fatalf("org_name = %v", out)
	}
	if code, m, _ := e.request(http.MethodPut, "/api/branding", map[string]any{"org_name": "  "}); code != http.StatusBadRequest || errCode(m) != "validation_error" {
		t.Fatalf("blank org_name = %d %v", code, m)
	}
	if code, _, _ := anon.request(http.MethodPut, "/api/branding", map[string]any{"org_name": "Anon"}); code != http.StatusUnauthorized {
		t.Fatalf("anonymous branding write = %d", code)
	}

	// Upload a valid PNG logo.
	png, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	if err != nil {
		t.Fatal(err)
	}
	code, m, raw := e.uploadMultipart("/api/branding/logo", "file", "acme-logo.png", png)
	if code != http.StatusOK {
		t.Fatalf("upload logo = %d %s", code, raw)
	}
	if m["has_logo"] != true || !strings.HasPrefix(str(m["logo_url"]), "/api/branding/logo?v=") {
		t.Fatalf("upload response = %v", m)
	}
	if str(m["logo_mime"]) != "image/png" || num(m["logo_width"]) != 1 || num(m["logo_height"]) != 1 {
		t.Fatalf("upload metadata = %v", m)
	}

	// The logo is served publicly with the detected content type.
	code, body, hdr := anon.raw(http.MethodGet, "/api/branding/logo")
	if code != http.StatusOK || hdr.Get("Content-Type") != "image/png" || hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("get logo = %d %q %q", code, hdr.Get("Content-Type"), hdr.Get("X-Content-Type-Options"))
	}
	if body != string(png) {
		t.Fatalf("served logo bytes differ from upload")
	}

	// Report HTML embeds the uploaded logo as a data URI and uses the org name.
	eng := makeEngagementWithScope(t, e, "branding-report", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng)
	dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	for _, path := range []string{
		"/api/tasks/" + task + "/report.html?print=1",
		"/api/engagements/" + eng + "/report.html",
	} {
		code, html, hdr := e.raw(http.MethodGet, path)
		if code != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
			t.Fatalf("%s = %d %q", path, code, hdr.Get("Content-Type"))
		}
		// The base64 padding/symbols may be HTML-entity encoded inside src="…";
		// browsers decode the attribute before resolving the data URI.
		plain := stdhtml.UnescapeString(html)
		if !strings.Contains(plain, dataURI) || !strings.Contains(html, `alt="Northwind Security logo"`) || !strings.Contains(html, "Northwind Security Security Assessment Team") {
			t.Errorf("%s missing uploaded branding: data_uri=%v alt=%v team=%v", path,
				strings.Contains(plain, dataURI), strings.Contains(html, `alt="Northwind Security logo"`),
				strings.Contains(html, "Northwind Security Security Assessment Team"))
		}
		if strings.Contains(html, legacyBrandMarker) {
			t.Errorf("%s still contains legacy branding", path)
		}
	}

	// Invalid image payloads are rejected.
	code, m, raw = e.uploadMultipart("/api/branding/logo", "file", "notes.txt", []byte("not an image"))
	if code != http.StatusBadRequest || errCode(m) != "validation_error" {
		t.Fatalf("invalid upload = %d %s", code, raw)
	}
	// Missing multipart file field is rejected.
	code, m, raw = e.uploadMultipart("/api/branding/logo", "wrong_field", "logo.png", png)
	if code != http.StatusBadRequest || errCode(m) != "validation_error" {
		t.Fatalf("missing field upload = %d %s", code, raw)
	}

	// Non-admin roles cannot change branding.
	off := newEnvAs(t, "branding-offense", "branding-pass-123", "offense")
	if code, _, _ := off.uploadMultipart("/api/branding/logo", "file", "x.png", png); code != http.StatusForbidden {
		t.Fatalf("offense logo upload = %d, want 403", code)
	}
	if code, _, _ := off.request(http.MethodPut, "/api/branding", map[string]any{"org_name": "Nope"}); code != http.StatusForbidden {
		t.Fatalf("offense org update = %d, want 403", code)
	}

	// Deleting the logo removes it from the dashboard metadata and reports.
	out = e.expect(http.MethodDelete, "/api/branding/logo", nil, http.StatusOK)
	if out["has_logo"] != false || str(out["logo_url"]) != "" {
		t.Fatalf("delete logo response = %v", out)
	}
	if code, _, _ := anon.raw(http.MethodGet, "/api/branding/logo"); code != http.StatusNotFound {
		t.Fatalf("logo after delete = %d, want 404", code)
	}
	code, html, _ := e.raw(http.MethodGet, "/api/tasks/"+task+"/report.html?print=1")
	if code != http.StatusOK || strings.Contains(stdhtml.UnescapeString(html), dataURI) {
		t.Fatalf("report after logo delete = %d, still has logo", code)
	}
	if !strings.Contains(html, `<div class="cover-brand">Northwind Security</div>`) {
		t.Fatalf("report fallback brand missing after logo delete")
	}
}
