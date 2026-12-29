"use client";

import React, { useState } from "react";
import { api, errMessage, jsonInit } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useEngagement } from "@/lib/engagement";
import { useApi, useInterval } from "@/lib/hooks";
import type { Finding, KnownIssue, KnownIssueMatch, KnownIssueRun, ListResponse } from "@/lib/types";
import { Button, Card, EmptyState, ErrorBox, Field, Loading, PageHeader, Pill, fmtTime, truncate } from "@/components/ui";

const EMPTY = { finding_id: "", title: "", vulnerability_class: "", cwe: "", endpoint: "", target_url: "", language: "bash", poc_script: "", expected: "" };

export default function KnownIssuesPage() {
  const { role } = useAuth();
  const { selected } = useEngagement();
  const canWrite = role === "admin" || role === "offense";
  const [tick, setTick] = useState(0);
  const [form, setForm] = useState({ ...EMPTY });
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [expanded, setExpanded] = useState<string>("");

  const issues = useApi<ListResponse<KnownIssue>>(selected ? `/api/engagements/${selected.id}/known-issues?limit=200&_=${tick}` : null);
  const runs = useApi<ListResponse<KnownIssueRun>>(selected ? `/api/engagements/${selected.id}/known-issue-runs?limit=80&_=${tick}` : null);
  const matches = useApi<ListResponse<KnownIssueMatch>>(selected ? `/api/engagements/${selected.id}/known-issue-matches?limit=20&_=${tick}` : null);
  const findings = useApi<ListResponse<Finding>>(selected ? `/api/findings?engagement_id=${selected.id}&limit=200` : null);
  const running = (runs.data?.items || []).some(r => r.status === "queued" || r.status === "running") ||
    (matches.data?.items || []).some(m => m.status === "queued" || m.status === "running");
  useInterval(() => setTick(t => t + 1), 2500, Boolean(selected) && running);

  if (!selected) return <EmptyState title="Select an engagement" hint="Known issues, retests and matching are engagement-scoped." />;

  const refreshAll = () => { issues.refresh(); runs.refresh(); matches.refresh(); setTick(t => t + 1); };

  const createIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(""); setNotice(""); setBusy("create");
    try {
      const body: Record<string, unknown> = {
        title: form.title.trim(), vulnerability_class: form.vulnerability_class.trim(), cwe: form.cwe.trim(),
        endpoint: form.endpoint.trim(), target_url: form.target_url.trim(), language: form.language,
        poc_script: form.poc_script, expected: form.expected.trim(),
      };
      if (form.finding_id) body.finding_id = form.finding_id;
      const item = await api<KnownIssue>(`/api/engagements/${selected.id}/known-issues`, jsonInit("POST", body));
      setForm({ ...EMPTY });
      setNotice(`Known issue created: ${item.title}`);
      refreshAll();
    } catch (e) { setError(errMessage(e)); }
    finally { setBusy(""); }
  };

  const retestOne = async (id: string) => {
    setError(""); setNotice(""); setBusy(id);
    try { await api(`/api/known-issues/${id}/retest`, { method: "POST" }); setNotice("Retest queued; results appear below."); refreshAll(); }
    catch (e) { setError(errMessage(e)); }
    finally { setBusy(""); }
  };

  const retestAll = async () => {
    setError(""); setNotice(""); setBusy("retest-all");
    try {
      const out = await api<{ count: number }>(`/api/engagements/${selected.id}/known-issues/retest`, jsonInit("POST", {}));
      setNotice(`${out.count} retest run(s) queued.`);
      refreshAll();
    } catch (e) { setError(errMessage(e)); }
    finally { setBusy(""); }
  };

  const matchNow = async () => {
    setError(""); setNotice(""); setBusy("match");
    try { await api(`/api/engagements/${selected.id}/known-issues/match`, jsonInit("POST", {})); setNotice("Advisory matching pass queued."); refreshAll(); }
    catch (e) { setError(errMessage(e)); }
    finally { setBusy(""); }
  };

  const removeIssue = async (id: string) => {
    if (!confirm("Delete this known issue and its retest history?")) return;
    setError("");
    try { await api(`/api/known-issues/${id}`, { method: "DELETE" }); refreshAll(); }
    catch (e) { setError(errMessage(e)); }
  };

  const selectFinding = (fid: string) => {
    const f = (findings.data?.items || []).find(x => x.id === fid);
    setForm(prev => ({
      ...prev, finding_id: fid,
      title: prev.title || (f?.title || ""),
      vulnerability_class: prev.vulnerability_class || (f?.vulnerability_class || ""),
      cwe: prev.cwe || (f?.cwe || ""),
      endpoint: prev.endpoint || ((f?.endpoint || "") + (f?.path || "")),
    }));
  };

  const lastRunFor = (issueID: string) => (runs.data?.items || []).find(r => r.known_issue_id === issueID);

  return (
    <div className="stack" style={{ gap: 18 }}>
      <PageHeader title="Known issues" description={<>Regression corpus for <strong>{selected.name}</strong>. Retests mechanically re-run stored PoC scripts (attack + control) and the model-only matching pass links new findings to known issues without ever dropping or rewriting them.</>}
        actions={<>
          {canWrite ? <Button onClick={retestAll} disabled={busy !== "" || (issues.data?.items || []).length === 0}>{busy === "retest-all" ? "Queueing…" : "Retest all"}</Button> : null}
          {canWrite ? <Button variant="ghost" onClick={matchNow} disabled={busy !== ""}>{busy === "match" ? "Starting…" : "Match findings to known issues"}</Button> : null}
        </>} />
      {error ? <ErrorBox message={error} /> : null}
      {notice ? <div className="notice">{notice}</div> : null}

      {canWrite ? (
        <Card>
          <h2>Add known issue</h2>
          <p className="muted small">Pick a finding to auto-fill metadata and reuse its latest proven PoC script, or paste a standalone script. Scripts run with <code>BASE_URL</code> set to target_url (or the engagement&apos;s derived base URL) and must print <code>VALARI-POC-CONFIRMED</code> on the attack run while failing on the <code>control</code> run.</p>
          <form className="stack" onSubmit={createIssue} style={{ gap: 10 }}>
            <div className="form-grid">
              <Field label="From finding (optional)" hint="Pre-fills fields and the latest proven PoC script when available.">
                <select value={form.finding_id} onChange={e => selectFinding(e.target.value)}>
                  <option value="">standalone issue</option>
                  {(findings.data?.items || []).map(f => <option key={f.id} value={f.id}>{f.severity} · {f.title}</option>)}
                </select>
              </Field>
              <Field label="Title"><input value={form.title} onChange={e => setForm({ ...form, title: e.target.value })} placeholder="Reflected XSS in /search" /></Field>
              <Field label="Vulnerability class"><input value={form.vulnerability_class} onChange={e => setForm({ ...form, vulnerability_class: e.target.value })} placeholder="XSS" /></Field>
              <Field label="CWE"><input value={form.cwe} onChange={e => setForm({ ...form, cwe: e.target.value })} placeholder="CWE-79" /></Field>
              <Field label="Endpoint"><input value={form.endpoint} onChange={e => setForm({ ...form, endpoint: e.target.value })} placeholder="app.example.com/search" /></Field>
              <Field label="Target base URL (optional)" hint="Blank uses the engagement's derived base URL."><input value={form.target_url} onChange={e => setForm({ ...form, target_url: e.target.value })} placeholder="https://app.example.com" /></Field>
              <Field label="Language"><select value={form.language} onChange={e => setForm({ ...form, language: e.target.value })}><option value="bash">bash</option><option value="python">python</option><option value="javascript">javascript</option></select></Field>
              <Field label="Expected observation"><input value={form.expected} onChange={e => setForm({ ...form, expected: e.target.value })} placeholder="marker printed when the payload reflects" /></Field>
            </div>
            <Field label="PoC script"><textarea rows={5} value={form.poc_script} onChange={e => setForm({ ...form, poc_script: e.target.value })} placeholder="#!/bin/bash&#10;if [ &quot;$1&quot; = &quot;control&quot; ]; then exit 1; fi&#10;curl -s &quot;$BASE_URL/...&quot; | grep -q ... && echo VALARI-POC-CONFIRMED" style={{ fontFamily: "var(--mono)" }} /></Field>
            <div className="row"><Button type="submit" disabled={busy === "create" || (!form.title.trim() && !form.finding_id) || (!form.poc_script.trim() && !form.finding_id)}>{busy === "create" ? "Saving…" : "Add known issue"}</Button><span className="muted small">Scripts are checked by the destructive guardrail before execution.</span></div>
          </form>
        </Card>
      ) : null}

      <Card>
        <div className="row"><h2 style={{ margin: 0 }}>Corpus</h2><div className="spacer" /><span className="muted small">{issues.data?.total ?? 0} issue(s)</span></div>
        {issues.loading ? <Loading /> : null}
        {issues.error ? <ErrorBox message={issues.error} /> : null}
        {!issues.loading && (issues.data?.items || []).length === 0 ? <EmptyState title="No known issues" hint="Record a proven finding or paste a PoC script to build the regression corpus." /> : null}
        <div className="stack" style={{ gap: 8, marginTop: 8 }}>
          {(issues.data?.items || []).map(k => {
            const last = lastRunFor(k.id);
            return (
              <div key={k.id} className="order-item">
                <div className="order-name" style={{ width: "100%" }}>
                  <div className="row" style={{ flexWrap: "wrap" }}>
                    <strong>{k.title}</strong>
                    {k.vulnerability_class ? <Pill tone="muted">{k.vulnerability_class}</Pill> : null}
                    {k.cwe ? <span className="pill pill-muted">{k.cwe}</span> : null}
                    {k.last_result ? <Pill tone={k.last_result === "reproduced" ? "bad" : k.last_result === "not_reproduced" ? "ok" : "warn"}>{k.last_result}</Pill> : <Pill tone="muted">never retested</Pill>}
                    <span className="muted small">{k.language}</span>
                    {k.last_run_at ? <span className="muted small">last {fmtTime(k.last_run_at)}</span> : null}
                  </div>
                  {k.endpoint ? <div className="muted mono small">{k.endpoint}</div> : null}
                  {k.last_reason ? <div className="small" style={{ marginTop: 4 }}>{k.last_reason}</div> : null}
                  <div className="row" style={{ marginTop: 8, flexWrap: "wrap" }}>
                    {canWrite ? <Button className="btn-sm" onClick={() => retestOne(k.id)} disabled={busy !== ""}>{busy === k.id ? "Queueing…" : "Retest"}</Button> : null}
                    <Button variant="ghost" className="btn-sm" onClick={() => setExpanded(expanded === k.id ? "" : k.id)}>{expanded === k.id ? "Hide" : "Script & runs"}</Button>
                    {k.finding_id ? <a className="btn btn-ghost btn-sm" href={`/findings/detail?id=${k.finding_id}`}>Finding</a> : null}
                    {canWrite ? <Button variant="ghost" className="btn-sm" onClick={() => removeIssue(k.id)}>Delete</Button> : null}
                  </div>
                  {expanded === k.id ? (
                    <div className="stack" style={{ gap: 8, marginTop: 8 }}>
                      <pre className="json-block" style={{ whiteSpace: "pre-wrap" }}>{k.poc_script}</pre>
                      {last ? (
                        <div className="small">
                          <Pill tone={last.status === "reproduced" ? "bad" : last.status === "not_reproduced" ? "ok" : "warn"}>{last.status}</Pill>
                          <span className="muted"> runner: {last.runner || "—"} · {fmtTime(last.created_at)}</span>
                          {last.reason ? <div className="muted">{last.reason}</div> : null}
                          {last.output ? <details><summary className="muted small">Attack output</summary><pre className="json-block">{last.output}</pre></details> : null}
                          {last.control_output ? <details><summary className="muted small">Control output</summary><pre className="json-block">{last.control_output}</pre></details> : null}
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              </div>
            );
          })}
        </div>
      </Card>

      <div className="grid grid-2">
        <Card>
          <h2>Retest runs</h2>
          {(runs.data?.items || []).length === 0 ? <p className="muted small">No retest runs yet.</p> : (
            <div className="table-wrap"><table>
              <thead><tr><th>Status</th><th>Issue</th><th>Runner</th><th>Reason</th><th>Created</th></tr></thead>
              <tbody>{(runs.data?.items || []).map(r => {
                const issue = (issues.data?.items || []).find(k => k.id === r.known_issue_id);
                return <tr key={r.id}><td><Pill tone={r.status === "reproduced" ? "bad" : r.status === "not_reproduced" ? "ok" : r.status === "failed" ? "bad" : r.status === "inconclusive" ? "warn" : "info"}>{r.status}</Pill></td><td className="small">{truncate(issue?.title || r.known_issue_id, 44)}</td><td className="muted small">{r.runner || "—"}</td><td className="muted small">{truncate(r.reason, 100)}</td><td className="muted small">{fmtTime(r.created_at)}</td></tr>;
              })}</tbody>
            </table></div>
          )}
        </Card>
        <Card>
          <h2>Advisory match passes</h2>
          {(matches.data?.items || []).length === 0 ? <p className="muted small">No matching passes yet.</p> : (
            <div className="stack" style={{ gap: 8 }}>
              {(matches.data?.items || []).map(m => (
                <div key={m.id} className="order-item">
                  <div className="order-name">
                    <div className="row"><Pill tone={m.status === "completed" ? "ok" : m.status === "failed" ? "bad" : "warn"}>{m.status}</Pill><span className="muted small">{fmtTime(m.created_at)}</span>{m.error ? <span className="small" style={{ color: "var(--danger)" }}>{truncate(m.error, 120)}</span> : null}</div>
                    <div className="small" style={{ marginTop: 4 }}>{(m.matches || []).length} match(es){m.status === "completed" && (m.matches || []).length === 0 ? " — no known-issue matches" : ""}</div>
                    {(m.matches || []).slice(0, 20).map((x, i) => <div key={i} className="muted small">finding {x.finding_id.slice(0, 8)} → {x.issue_id ? x.issue_id.slice(0, 8) : "new"} · {x.reason}</div>)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
