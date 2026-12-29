"use client";

import React, { useEffect, useState } from "react";
import { api, apiForm, errMessage, jsonInit } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useBranding } from "@/lib/branding";
import type { Branding } from "@/lib/types";
import { Button, Card, EmptyState, ErrorBox, Field, PageHeader, Pill, fmtTime } from "@/components/ui";

const MAX_LOGO_BYTES = 2 * 1024 * 1024;

function fmtBytes(n?: number): string {
  if (!n) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export default function BrandingPage() {
  const { role } = useAuth();
  const { branding, refresh } = useBranding();
  const [orgName, setOrgName] = useState(branding.org_name || "Valari");
  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => { setOrgName(branding.org_name || "Valari"); }, [branding.org_name]);
  useEffect(() => {
    if (!file) { setPreviewUrl(""); return; }
    const url = URL.createObjectURL(file);
    setPreviewUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [file]);

  if (role !== "admin") {
    return <EmptyState title="Admin only" hint="Logo and organization branding are managed by the admin role." />;
  }

  const saveName = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy("name"); setError(""); setNotice("");
    try {
      await api<Branding>("/api/branding", jsonInit("PUT", { org_name: orgName }));
      refresh();
      setNotice("Organization name saved.");
    } catch (err) { setError(errMessage(err)); }
    finally { setBusy(""); }
  };

  const uploadLogo = async () => {
    if (!file) return;
    if (file.size > MAX_LOGO_BYTES) { setError("Logo must be 2 MB or smaller."); return; }
    setBusy("upload"); setError(""); setNotice("");
    try {
      const form = new FormData();
      form.append("file", file);
      await apiForm<Branding>("/api/branding/logo", form, "POST");
      setFile(null);
      const input = document.getElementById("branding-logo-input") as HTMLInputElement | null;
      if (input) input.value = "";
      refresh();
      setNotice("Logo uploaded. It now appears in the dashboard and in HTML reports.");
    } catch (err) { setError(errMessage(err)); }
    finally { setBusy(""); }
  };

  const removeLogo = async () => {
    if (!confirm("Remove the uploaded logo? Reports will fall back to the organization name.")) return;
    setBusy("remove"); setError(""); setNotice("");
    try {
      await api<Branding>("/api/branding/logo", { method: "DELETE" });
      setFile(null);
      refresh();
      setNotice("Logo removed.");
    } catch (err) { setError(errMessage(err)); }
    finally { setBusy(""); }
  };

  const currentLogo = previewUrl || (branding.has_logo ? branding.logo_url : "");
  const displayName = orgName.trim() || "Valari";

  return (
    <div className="stack" style={{ gap: 18 }}>
      <PageHeader
        title="Branding"
        description="Upload a logo and set the organization name. The logo appears in the dashboard header, login screen, browser tab and HTML reports (embedded, so exports work offline)."
        actions={branding.has_logo ? <Pill tone="ok">custom logo</Pill> : <Pill tone="muted">default wordmark</Pill>}
      />

      <div className="grid grid-2">
        <Card>
          <h2>Organization &amp; logo</h2>
          <form className="stack" onSubmit={saveName} style={{ gap: 12 }}>
            <Field label="Organization name" hint="Shown next to the logo and in report sign-offs. Default: Valari.">
              <input value={orgName} onChange={e => setOrgName(e.target.value)} maxLength={120} required />
            </Field>
            <div className="actions">
              <Button type="submit" disabled={busy !== "" || !orgName.trim()}>{busy === "name" ? "Saving…" : "Save name"}</Button>
            </div>
          </form>

          <div style={{ borderTop: "1px solid var(--line)", margin: "18px 0" }} />

          <Field label="Logo file" hint="PNG or JPEG, up to 2 MB, max 4096 px per side. A horizontal/wide logo works best.">
            <input
              id="branding-logo-input"
              type="file"
              accept="image/png,image/jpeg"
              onChange={e => { setFile(e.target.files?.[0] || null); setError(""); setNotice(""); }}
            />
          </Field>
          <div className="actions" style={{ marginTop: 10, flexWrap: "wrap" }}>
            <Button onClick={uploadLogo} disabled={!file || busy !== ""}>{busy === "upload" ? "Uploading…" : "Upload logo"}</Button>
            {branding.has_logo ? <Button variant="danger" onClick={removeLogo} disabled={busy !== ""}>{busy === "remove" ? "Removing…" : "Remove logo"}</Button> : null}
            {file ? <span className="help">{file.name} · {fmtBytes(file.size)}</span> : null}
          </div>
          {error ? <ErrorBox message={error} /> : null}
          {notice ? <div className="notice" style={{ marginTop: 10 }}>{notice}</div> : null}

          {branding.has_logo ? (
            <div className="muted small" style={{ marginTop: 14, lineHeight: 1.7 }}>
              <div><strong>Current file:</strong> {branding.logo_filename || "logo"} ({branding.logo_mime || "image"})</div>
              <div><strong>Dimensions:</strong> {branding.logo_width || "?"} × {branding.logo_height || "?"} px · {fmtBytes(branding.logo_size)}</div>
              <div><strong>Updated:</strong> {fmtTime(branding.updated_at)}{branding.updated_by ? ` by ${branding.updated_by}` : ""}</div>
            </div>
          ) : (
            <p className="help" style={{ marginTop: 12 }}>No logo uploaded yet — the dashboard shows the built-in “H” mark and reports show the organization name.</p>
          )}
        </Card>

        <Card>
          <h2>Preview</h2>
          <div className="brand-preview dark">
            <span className="brand-preview-label">DASHBOARD HEADER</span>
            <div className="brand-preview-row">
              {currentLogo ? <img className="brand-preview-logo" src={currentLogo} alt="Logo preview" /> : <span className="brand-mark small">H</span>}
              <strong>{displayName}</strong>
            </div>
          </div>
          <div className="brand-preview light" style={{ marginTop: 12 }}>
            <span className="brand-preview-label">REPORT COVER</span>
            <div className="brand-preview-row">
              {currentLogo ? <img className="brand-preview-logo report-logo" src={currentLogo} alt="Logo preview" /> : <strong className="brand-preview-wordmark">{displayName}</strong>}
            </div>
            <div className="brand-preview-sub">Prepared by <strong>{displayName}</strong> Security Assessment Team</div>
          </div>
          <ul className="brand-usage muted small">
            <li><strong>Dashboard:</strong> top navigation bar, login screen, browser tab title and favicon.</li>
            <li><strong>Reports:</strong> task, engagement and finding HTML reports embed the current logo and name; <code>?print=1</code> keeps them in the PDF output.</li>
            <li><strong>Storage:</strong> the image is kept in PostgreSQL and embedded as a data URI, so report exports remain self-contained.</li>
            <li><strong>Updates:</strong> already-opened reports show the new logo after a refresh; new exports use the latest branding.</li>
          </ul>
        </Card>
      </div>
    </div>
  );
}
