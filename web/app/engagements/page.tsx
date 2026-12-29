"use client";

import React, { useEffect, useMemo, useState } from "react";
import { api, downloadFile, errMessage, jsonInit, openFile } from "@/lib/api";
import { useEngagement } from "@/lib/engagement";
import { useApi } from "@/lib/hooks";
import type { Engagement, EngagementMemory, ListResponse, ScopeRules } from "@/lib/types";
import ScopeEditor from "@/components/ScopeEditor";
import { Button, Card, ErrorBox, EmptyState, Field, Loading, PageHeader, Pill, Stat, fmtTime, scopeSummary } from "@/components/ui";

function canonJSON(v: unknown): string {
  if (Array.isArray(v)) {
    const items = v.filter(x => x !== undefined && x !== null && x !== "").map(canonJSON);
    return "[" + items.join(",") + "]";
  }
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    const parts: string[] = [];
    for (const k of Object.keys(o).sort()) {
      const val = o[k];
      if (val === undefined || val === null || val === "") continue;
      if (Array.isArray(val) && val.length === 0) continue;
      if (val && typeof val === "object" && !Array.isArray(val) && Object.keys(val as object).length === 0) continue;
      parts.push(JSON.stringify(k) + ":" + canonJSON(val));
    }
    return "{" + parts.join(",") + "}";
  }
  return JSON.stringify(v ?? null);
}

function metaFromEngagement(e: Engagement | null) {
  return {
    authorized_by: e?.authorized_by || "", authorization_reference: e?.authorization_reference || "",
    authorization_confirmed: !!e?.authorization_confirmed,
    allow_scanners: e?.allow_scanners !== false, accept_invalid_tls: !!e?.accept_invalid_tls,
    max_requests_per_second: e?.max_requests_per_second ?? 20,
    rules_notes: e?.rules_notes || "", budget_minutes: e?.budget_minutes ?? 0,
    budget_usd: e?.budget_usd ?? 0, recon_enabled: !!e?.recon_enabled,
  };
}

export default function EngagementsPage() {
  const { engagements, selected, selectedId, select, refresh, loading, error: listError } = useEngagement();
  const [name, setName] = useState("");
  const [coverageProfile, setCoverageProfile] = useState<"quick" | "standard" | "deep">("standard");
  const [allowDestructive, setAllowDestructive] = useState(false);
  const [createRules, setCreateRules] = useState<ScopeRules>({});
  const [createValid, setCreateValid] = useState(false);
  const [editRules, setEditRules] = useState<ScopeRules>({});
  const [editValid, setEditValid] = useState(false);
  const [createError, setCreateError] = useState("");
  const [saveError, setSaveError] = useState("");
  const [aiScopeDesc, setAiScopeDesc] = useState("");
  const [scopeDraft, setScopeDraft] = useState<ScopeRules | null>(null);
  const [scopeDraftKey, setScopeDraftKey] = useState(0);
  const [aiScopeBusy, setAiScopeBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [creating, setCreating] = useState(false);
  const [checkTarget, setCheckTarget] = useState("https://app.example.com/api");
  const [checkResult, setCheckResult] = useState<Record<string, unknown> | null>(null);
  const [checkError, setCheckError] = useState("");
  const [memoryText, setMemoryText] = useState("");
  const [memoryTitle, setMemoryTitle] = useState("");
  const [memoryBusy, setMemoryBusy] = useState(false);
  const [memoryError, setMemoryError] = useState("");
  const defaultMeta = {
    authorized_by: "", authorization_reference: "", authorization_confirmed: false,
    allow_scanners: true, accept_invalid_tls: false, max_requests_per_second: 20,
    rules_notes: "", budget_minutes: 0, budget_usd: 0, recon_enabled: false,
  };
  const [createMeta, setCreateMeta] = useState({ ...defaultMeta });
  const [editMeta, setEditMeta] = useState({ ...defaultMeta });
  const [scopeDirty, setScopeDirty] = useState(false);
  const initialScope=useMemo(() => canonJSON((selected?.scope_rules || {}) as Record<string, unknown>), [selected?.id]);

  const coverage = useApi<{ total: number; tested: number; untested: number; percent: number }>(
    selected ? `/api/engagements/${selected.id}/coverage` : null
  );
  const memories = useApi<ListResponse<EngagementMemory>>(
    selected ? `/api/engagements/${selected.id}/memories?limit=20` : null
  );

  useEffect(() => {
    if (selected) {
      setEditRules((selected.scope_rules || {}) as ScopeRules);
      setCoverageProfile(selected.coverage_profile || "standard");
      setAllowDestructive(!!selected.allow_destructive);
      setEditMeta(metaFromEngagement(selected));
      setScopeDirty(false);
    }
  }, [selected]);

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError(""); setCreating(true);
    if (!createValid) { setCreateError("Add at least one valid include scope row (default deny)."); setCreating(false); return; }
    if (!createMeta.authorized_by.trim() || !createMeta.authorization_reference.trim() || !createMeta.authorization_confirmed) {
      setCreateError("Authorization is required: who authorized the test, the reference, and the confirmation checkbox.");
      setCreating(false); return;
    }
    if (!(createMeta.max_requests_per_second >= 0.1 && createMeta.max_requests_per_second <= 100)) {
      setCreateError("Max requests per second must be between 0.1 and 100.");
      setCreating(false); return;
    }
    try {
      const eng = await api<Engagement>("/api/engagements", jsonInit("POST", { name, scope_rules: createRules, coverage_profile: coverageProfile, allow_destructive: allowDestructive, ...createMeta }));
      select(eng.id);
      refresh();
      setName("");
      setCreateMeta({ ...defaultMeta });
      setCheckResult(null);
    } catch (e) { setCreateError(errMessage(e)); }
    finally { setCreating(false); }
  };

  const saveScope = async () => {
    if (!selected) return;
    setSaveError(""); setSaving(true);
    if (!editValid) { setSaveError("Add at least one valid include scope row (default deny)."); setSaving(false); return; }
    if (!editMeta.authorized_by.trim() || !editMeta.authorization_reference.trim() || !editMeta.authorization_confirmed) {
      setSaveError("Confirm authorization (authorized by, reference, and the confirmation checkbox) for this scope.");
      setSaving(false); return;
    }
    if (!(editMeta.max_requests_per_second >= 0.1 && editMeta.max_requests_per_second <= 100)) {
      setSaveError("Max requests per second must be between 0.1 and 100.");
      setSaving(false); return;
    }
    try {
      await api(`/api/engagements/${selected.id}`, jsonInit("PATCH", { scope_rules: editRules, coverage_profile: coverageProfile, allow_destructive: allowDestructive, ...editMeta }));
      setScopeDirty(false);
      refresh();
    } catch (e) { setSaveError(errMessage(e)); }
    finally { setSaving(false); }
  };

  const draftScope = async () => {
    if (!aiScopeDesc.trim()) return;
    setAiScopeBusy(true); setCreateError("");
    try {
      const out = await api<{ text: string; error?: string; draft?: ScopeRules }>("/api/helper", jsonInit("POST", { engagement_id: selected?.id, message: aiScopeDesc, kind: "scope" }));
      if (out.draft) { setScopeDraft(out.draft); setScopeDraftKey(k => k + 1); }
      if (out.error) setCreateError(out.error);
    } catch (e) { setCreateError(errMessage(e)); }
    finally { setAiScopeBusy(false); }
  };
  const addMemory = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !memoryText.trim()) return;
    setMemoryBusy(true); setMemoryError("");
    try {
      await api(`/api/engagements/${selected.id}/memories`, jsonInit("POST", {
        kind: "note", title: memoryTitle.trim() || memoryText.trim().slice(0, 120), content: memoryText.trim(),
      }));
      setMemoryText(""); setMemoryTitle(""); memories.refresh();
    } catch (e) { setMemoryError(errMessage(e)); }
    finally { setMemoryBusy(false); }
  };

  const check = async () => {
    if (!selected) return;
    setCheckError(""); setCheckResult(null);
    try {
      const out = await api<Record<string, unknown>>(`/api/engagements/${selected.id}/scope-check`, jsonInit("POST", { target: checkTarget }));
      setCheckResult(out);
    } catch (e) { setCheckError(errMessage(e)); }
  };

  const remove = async () => {
    if (!selected) return;
    if (!confirm(`Delete engagement "${selected.name}"? This cascades assets, tasks, findings, evidence and tool calls.`)) return;
    try {
      await api(`/api/engagements/${selected.id}?confirm=true`, { method: "DELETE" });
      select("");
      refresh();
    } catch (e) { setSaveError(errMessage(e)); }
  };

  return (
    <div className="stack" style={{ gap: 20 }}>
      <PageHeader title="Engagements" description="Authorized scope, assets and tasks live under one engagement. The top bar keeps your selection." />
      <div className="grid grid-2">
        <Card>
          <h2>New engagement</h2>
          <form className="stack" onSubmit={create}>
            <Field label="Name"><input value={name} onChange={e => setName(e.target.value)} placeholder="ACME internal Q4" required /></Field>
            <Field label="Coverage profile" hint="quick = 6 classes, standard = 12, deep = all 20. Use quick for a short event window.">
              <select value={coverageProfile} onChange={e => setCoverageProfile(e.target.value as "quick" | "standard" | "deep")}>
                <option value="quick">quick — 6 classes</option>
                <option value="standard">standard — 12 classes</option>
                <option value="deep">deep — 20 classes</option>
              </select>
            </Field>
            <div className="form-grid">
              <Field label="Authorized by" hint="Who authorized testing this target? Required."><input value={createMeta.authorized_by} onChange={e => setCreateMeta({ ...createMeta, authorized_by: e.target.value })} placeholder="Security owner / client name" required /></Field>
              <Field label="Authorization reference" hint="Ticket, contract, ROE or email reference. Required."><input value={createMeta.authorization_reference} onChange={e => setCreateMeta({ ...createMeta, authorization_reference: e.target.value })} placeholder="TICKET-123 / SOW-2026" required /></Field>
            </div>
            <label className="checkline"><input type="checkbox" checked={createMeta.authorization_confirmed} onChange={e => setCreateMeta({ ...createMeta, authorization_confirmed: e.target.checked })} /> I confirm I am authorized to test the scope entered below</label>
            <div className="form-grid">
              <Field label="Max requests / second" hint="Pacing for recon and sandbox egress (0.1–100)."><input type="number" step="0.1" min={0.1} max={100} value={createMeta.max_requests_per_second} onChange={e => setCreateMeta({ ...createMeta, max_requests_per_second: Number(e.target.value) })} /></Field>
              <Field label="Default budget (minutes)" hint="0 = unlimited. Tasks inherit unless overridden."><input type="number" min={0} value={createMeta.budget_minutes} onChange={e => setCreateMeta({ ...createMeta, budget_minutes: Number(e.target.value) })} /></Field>
              <Field label="Default budget (USD)" hint="0 = unlimited. Cost uses profile prices or the model pricing table."><input type="number" min={0} step="0.01" value={createMeta.budget_usd} onChange={e => setCreateMeta({ ...createMeta, budget_usd: Number(e.target.value) })} /></Field>
              <div className="field"><span>Rules</span>
                <label className="checkline"><input type="checkbox" checked={createMeta.allow_scanners} onChange={e => setCreateMeta({ ...createMeta, allow_scanners: e.target.checked })} /> Allow scanners/fuzzers</label>
                <label className="checkline"><input type="checkbox" checked={createMeta.accept_invalid_tls} onChange={e => setCreateMeta({ ...createMeta, accept_invalid_tls: e.target.checked })} /> Accept invalid TLS</label>
                <label className="checkline"><input type="checkbox" checked={createMeta.recon_enabled} onChange={e => setCreateMeta({ ...createMeta, recon_enabled: e.target.checked })} /> Run mechanical recon at task start</label>
              </div>
            </div>
            <Field label="Rules notes"><textarea rows={2} value={createMeta.rules_notes} onChange={e => setCreateMeta({ ...createMeta, rules_notes: e.target.value })} placeholder="Out-of-bounds areas, rate limits, test windows, stop conditions…" /></Field>
            <label className="checkline"><input type="checkbox" checked={allowDestructive} onChange={e => setAllowDestructive(e.target.checked)} /> Allow destructive commands (default off; guardrail still audits)</label>
            <div className="field"><span>Scope</span>
              <div className="row" style={{ marginBottom: 8 }}><input value={aiScopeDesc} onChange={e => setAiScopeDesc(e.target.value)} placeholder="AI draft scope: describe targets, e.g. lab at 127.0.0.1:18080 excluding /admin" style={{ flex: 1 }} /><Button type="button" variant="ghost" onClick={draftScope} disabled={aiScopeBusy || !aiScopeDesc.trim()}>{aiScopeBusy ? "Drafting…" : "AI draft scope"}</Button></div>
              <ScopeEditor key={`create-scope-${scopeDraftKey}`} initial={scopeDraft || undefined} onChange={(r, ok) => { setCreateRules(r); setCreateValid(ok); }} />
            </div>
            <div className="row"><Button type="submit" disabled={creating || !createValid}>{creating ? "Creating…" : "Create engagement"}</Button><span className="muted small">Empty scope is blocked; excludes always win.</span></div>
            {createError ? <ErrorBox message={createError} /> : null}
          </form>
        </Card>
        <Card>
          <h2>Engagements</h2>
          {loading ? <Loading /> : null}
          {listError ? <ErrorBox message={listError} /> : null}
          {!loading && engagements.length === 0 ? <EmptyState title="No engagements" hint="Create the first authorized scope to start." /> : null}
          {engagements.length ? (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>Scope</th><th>Created</th><th></th></tr></thead>
                <tbody>
                  {engagements.map(e => (
                    <tr key={e.id} style={e.id === selectedId ? { background: "var(--selected)" } : undefined}>
                      <td><strong>{e.name}</strong><div className="muted mono small">{e.id.slice(0, 8)} · {e.coverage_profile || "standard"}</div>{e.authorization_confirmed ? <Pill tone="ok">consent confirmed</Pill> : <Pill tone="warn">consent needed</Pill>}</td>
                      <td className="muted">{scopeSummary(e.scope_rules)}</td>
                      <td className="muted small">{fmtTime(e.created_at)}</td>
                      <td className="right"><Button variant={e.id === selectedId ? "primary" : "ghost"} className="btn-sm" onClick={() => select(e.id)}>{e.id === selectedId ? "Selected" : "Select"}</Button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </Card>
      </div>

      {selected ? (
        <>
          <PageHeader title={selected.name} description={<span className="mono">{selected.id}</span>}
            actions={<>
              <Button variant="ghost" onClick={() => downloadFile(`/api/engagements/${selected.id}/report.md?download=1`, `valari-${selected.name.replace(/\s+/g, "-")}.md`)}>Report .md</Button>
              <Button onClick={() => openFile(`/api/engagements/${selected.id}/report.html?print=1`)}>Findings Report PDF</Button>
              <Button variant="danger" onClick={remove}>Delete</Button>
            </>} />
          <div className="grid grid-4">
            <Stat label="Assets" value={coverage.data?.total ?? "—"} sub={coverage.data ? `${coverage.data.tested} tested` : undefined} />
            <Stat label="Coverage" value={coverage.data ? `${coverage.data.percent.toFixed(0)}%` : "—"} sub="anchored fact/finding" />
            <Stat label="Tasks" value={engagements.find(e => e.id === selectedId) ? `${selected.id.slice(0, 8)}…` : "—"} sub="open Tasks for the list" />
            <Stat label="Scope" value={scopeSummary(selected.scope_rules)} sub="hard gate" />
          </div>
          <div className="grid grid-2">
            <Card>
              <h2>Scope rules</h2>
              <Field label="Coverage profile" hint="Controls how many classes the Coverage Matrix counts. Findings/evidence can still use any canonical class.">
                <select value={coverageProfile} onChange={e => setCoverageProfile(e.target.value as "quick" | "standard" | "deep")}>
                  <option value="quick">quick — 6 classes (fastest)</option>
                  <option value="standard">standard — 12 classes</option>
                  <option value="deep">deep — 20 classes</option>
                </select>
              </Field>
              {!editMeta.authorization_confirmed ? <div className="notice warning" style={{ marginBottom: 8 }}>Authorization is not confirmed for the current scope. Re-confirm below before creating or starting tasks.</div> : null}
              {scopeDirty ? <div className="notice warning" style={{ marginBottom: 8 }}>Scope changed — re-confirm authorization for the new scope before saving.</div> : null}
              <ScopeEditor key={selected.id} initial={selected.scope_rules as ScopeRules} onChange={(r, ok) => {
                setEditRules(r); setEditValid(ok);
                const dirty = canonJSON(r as Record<string, unknown>) !== initialScope;
                setScopeDirty(dirty);
                if (dirty && editMeta.authorization_confirmed) setEditMeta(m => ({ ...m, authorization_confirmed: false }));
              }} />
              <div className="form-grid" style={{ marginTop: 10 }}>
                <Field label="Authorized by"><input value={editMeta.authorized_by} onChange={e => setEditMeta({ ...editMeta, authorized_by: e.target.value })} /></Field>
                <Field label="Authorization reference"><input value={editMeta.authorization_reference} onChange={e => setEditMeta({ ...editMeta, authorization_reference: e.target.value })} /></Field>
                <Field label="Max requests / second"><input type="number" step="0.1" min={0.1} max={100} value={editMeta.max_requests_per_second} onChange={e => setEditMeta({ ...editMeta, max_requests_per_second: Number(e.target.value) })} /></Field>
                <Field label="Default budget (minutes)"><input type="number" min={0} value={editMeta.budget_minutes} onChange={e => setEditMeta({ ...editMeta, budget_minutes: Number(e.target.value) })} /></Field>
                <Field label="Default budget (USD)"><input type="number" min={0} step="0.01" value={editMeta.budget_usd} onChange={e => setEditMeta({ ...editMeta, budget_usd: Number(e.target.value) })} /></Field>
                <div className="field"><span>Rules</span>
                  <label className="checkline"><input type="checkbox" checked={editMeta.allow_scanners} onChange={e => setEditMeta({ ...editMeta, allow_scanners: e.target.checked })} /> Allow scanners/fuzzers</label>
                  <label className="checkline"><input type="checkbox" checked={editMeta.accept_invalid_tls} onChange={e => setEditMeta({ ...editMeta, accept_invalid_tls: e.target.checked })} /> Accept invalid TLS</label>
                  <label className="checkline"><input type="checkbox" checked={editMeta.recon_enabled} onChange={e => setEditMeta({ ...editMeta, recon_enabled: e.target.checked })} /> Mechanical recon at task start</label>
                </div>
              </div>
              <Field label="Rules notes"><textarea rows={2} value={editMeta.rules_notes} onChange={e => setEditMeta({ ...editMeta, rules_notes: e.target.value })} /></Field>
              <label className="checkline" style={{ marginTop: 8 }}><input type="checkbox" checked={editMeta.authorization_confirmed} onChange={e => setEditMeta({ ...editMeta, authorization_confirmed: e.target.checked })} /> I confirm I am authorized to test this exact scope</label>
              <label className="checkline" style={{ marginTop: 4 }}><input type="checkbox" checked={allowDestructive} onChange={e => setAllowDestructive(e.target.checked)} /> Allow destructive commands for this engagement</label>
              <div className="row" style={{ marginTop: 10 }}><Button onClick={saveScope} disabled={saving || !editValid}>{saving ? "Saving…" : "Save scope, consent & rules"}</Button></div>
              {saveError ? <ErrorBox message={saveError} /> : null}
            </Card>
            <Card>
              <h2>Scope check</h2>
              <Field label="Target (URL / host / CIDR)"><input value={checkTarget} onChange={e => setCheckTarget(e.target.value)} /></Field>
              <div className="row" style={{ marginTop: 10 }}><Button onClick={check}>Test target</Button></div>
              {checkError ? <ErrorBox message={checkError} /> : null}
              {checkResult ? (
                <div className="stack" style={{ marginTop: 12 }}>
                  <div className="row"><Pill tone={checkResult.allowed ? "ok" : "bad"}>{checkResult.allowed ? "ALLOWED" : "DENIED"}</Pill><span className="muted small">{String(checkResult.reason || "")}</span></div>
                  <pre className="json-block">{JSON.stringify(checkResult, null, 2)}</pre>
                </div>
              ) : <p className="muted small" style={{ marginTop: 10 }}>Runs the same compiled scope engine as the tool gate.</p>}
            </Card>
          </div>
          <Card>
            <div className="row"><h2 style={{ margin: 0 }}>Learning memory</h2><div className="spacer" /><Pill tone="muted">{memories.data?.total ?? 0} note(s)</Pill></div>
            <p className="muted small">Findings and fix-verification results automatically leave lessons here. The planner includes recent memories in later tasks for this engagement.</p>
            <form className="row" onSubmit={addMemory} style={{ gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <input value={memoryTitle} onChange={e => setMemoryTitle(e.target.value)} placeholder="Title (optional)" style={{ width: 240 }} />
              <input value={memoryText} onChange={e => setMemoryText(e.target.value)} placeholder="What should the next scan remember?" style={{ flex: 1, minWidth: 320 }} />
              <Button type="submit" disabled={memoryBusy || !memoryText.trim()}>{memoryBusy ? "Saving…" : "Remember"}</Button>
            </form>
            {memoryError ? <ErrorBox message={memoryError} /> : null}
            {memories.data?.items?.length ? (
              <div className="table-wrap"><table><thead><tr><th>Kind</th><th>Lesson</th><th>When</th></tr></thead><tbody>
                {memories.data.items.map(m => <tr key={m.id}><td><Pill tone={m.kind === "finding" ? "bad" : m.kind === "retest" ? "warn" : "muted"}>{m.kind}</Pill></td><td><strong>{m.title}</strong><div className="muted small">{m.content}</div></td><td className="muted small">{fmtTime(m.created_at)}</td></tr>)}
              </tbody></table></div>
            ) : <p className="muted small">No memories yet. Finding and retest events will populate this automatically, or add a note above.</p>}
          </Card>
        </>
      ) : null}
    </div>
  );
}
