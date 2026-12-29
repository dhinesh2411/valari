"use client";

import React, { useEffect, useMemo, useState } from "react";
import { api, errMessage, jsonInit } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useEngagement } from "@/lib/engagement";
import { useApi, useDebounced, useQueryParam } from "@/lib/hooks";
import type { Finding, ListResponse, Task } from "@/lib/types";
import { Button, Card, EmptyState, ErrorBox, Loading, PageHeader, Pill, StatusPill, fmtTime, truncate } from "@/components/ui";

const STATUSES = ["open", "assigned", "patched", "retest_requested", "verified_fixed", "reopened", "unverified", "verified", "fixed", "wont_fix"];
const SEVERITIES = ["info", "low", "medium", "high", "critical"];

export default function FindingsPage() {
  const { selected } = useEngagement();
  const { role, user } = useAuth();
  const canBulk = role === "admin" || role === "offense";
  const [sanitized, setSanitized] = useState(role === "blue");
  const [assignedOnly, setAssignedOnly] = useState(role === "patch");
  const taskFilter = useQueryParam("task_id");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [triageState, setTriageState] = useState("");
  const [showDismissed, setShowDismissed] = useState(false);
  const [q, setQ] = useState("");
  const search = useDebounced(q, 300);
  const [visible, setVisible] = useState(100);
  const canTriage = role === "admin" || role === "offense" || role === "patch";
  // URL-state filters: read once and mirror changes back so a filtered view is shareable.
  useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    setStatus(p.get("status") || "");
    setSeverity(p.get("severity") || "");
    setTriageState(p.get("triage_state") || "");
    setShowDismissed(p.get("show_dismissed") === "1");
    setQ(p.get("q") || "");
  }, []);
  const syncUrl = (patch: Record<string, string>) => {
    const p = new URLSearchParams(window.location.search);
    for (const [k, v] of Object.entries(patch)) { if (v) p.set(k, v); else p.delete(k); }
    const qs = p.toString();
    window.history.replaceState(null, "", window.location.pathname + (qs ? `?${qs}` : ""));
  };
  const [selectedRows, setSelectedRows] = useState<Set<string>>(new Set());
  const [bulkStatus, setBulkStatus] = useState("verified");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);

  const path = selected ? `/api/findings?engagement_id=${selected.id}${taskFilter ? `&task_id=${taskFilter}` : ""}${status ? `&status=${status}` : ""}${severity ? `&severity=${severity}` : ""}${triageState ? `&triage_state=${triageState}` : ""}${!showDismissed ? "&hide_dismissed=1" : ""}${assignedOnly && user ? `&assigned_to=${encodeURIComponent(user)}` : ""}${search ? `&q=${encodeURIComponent(search)}` : ""}${sanitized ? "&sanitized=1" : ""}&limit=300&_=${tick}` : null;
  const findings = useApi<ListResponse<Finding>>(path);
  const canReadTasks = role === "admin" || role === "offense" || role === "dfir";
  const tasks = useApi<ListResponse<Task>>(selected && canReadTasks ? `/api/tasks?engagement_id=${selected.id}&limit=200` : null);
  const taskMap = useMemo(() => new Map((tasks.data?.items || []).map(t => [t.id, t])), [tasks.data]);

  const toggle = (id: string) => {
    const next = new Set(selectedRows);
    if (next.has(id)) next.delete(id); else next.add(id);
    setSelectedRows(next);
  };
  const all = findings.data?.items || [];
  const allSelected = all.length > 0 && all.every(f => selectedRows.has(f.id));

  const triage = async (findingId: string, next: string) => {
    let note = "";
    if (next !== "open") {
      const input = window.prompt(next === "dismissed" ? "Reason for dismissing this finding (optional)" : "Resolution note (optional)", "");
      if (input === null) return;
      note = input;
    }
    setError("");
    try { await api(`/api/findings/${findingId}/triage`, jsonInit("PATCH", { state: next, note })); setTick(t => t + 1); }
    catch (e) { setError(errMessage(e)); }
  };

  const bulk = async () => {
    if (!selectedRows.size) return;
    setBusy(true); setError("");
    try {
      await api("/api/findings/bulk-status", jsonInit("POST", { ids: Array.from(selectedRows), status: bulkStatus }));
      setSelectedRows(new Set());
      setTick(t => t + 1);
    } catch (e) { setError(errMessage(e)); }
    finally { setBusy(false); }
  };

  if (!selected) return <EmptyState title="Select an engagement" hint="Findings are scoped to the engagement in the top bar." />;

  return (
    <div className="stack" style={{ gap: 18 }}>
      <PageHeader title="Findings" description={<>Scoped to <strong>{selected.name}</strong>{taskFilter ? <> and one task</> : null}. Proof strength reflects whether evidence is attached.</>}
        actions={<>
          {taskFilter ? <a className="btn btn-ghost" href="/findings">Clear task filter</a> : null}
          <Button variant="ghost" onClick={() => setTick(t => t + 1)}>Refresh</Button>
        </>} />
      <Card>
        <div className="row">
          <select value={status} onChange={e => { setStatus(e.target.value); syncUrl({ status: e.target.value }); }}><option value="">all statuses</option>{STATUSES.map(s => <option key={s} value={s}>{s}</option>)}</select>
          <select value={severity} onChange={e => { setSeverity(e.target.value); syncUrl({ severity: e.target.value }); }}><option value="">all severities</option>{SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}</select>
          <select value={triageState} onChange={e => { setTriageState(e.target.value); syncUrl({ triage_state: e.target.value }); }}>
            <option value="">all triage states</option>
            <option value="open">triage: open</option>
            <option value="resolved">triage: resolved</option>
            <option value="dismissed">triage: dismissed</option>
          </select>
          <input placeholder="search title…" value={q} onChange={e => { setQ(e.target.value); syncUrl({ q: e.target.value }); }} style={{ minWidth: 240 }} />
          <label className="checkline"><input type="checkbox" checked={showDismissed} onChange={e => { setShowDismissed(e.target.checked); syncUrl({ show_dismissed: e.target.checked ? "1" : "" }); }} /> show dismissed</label>
          <label className="checkline"><input type="checkbox" checked={sanitized} onChange={e => { if (role !== "blue") setSanitized(e.target.checked); }} disabled={role === "blue"} /> sanitized view</label>
          {role === "patch" ? <label className="checkline"><input type="checkbox" checked={assignedOnly} onChange={e => setAssignedOnly(e.target.checked)} /> my assigned</label> : null}
          <div className="spacer" />
          <span className="muted small">{all.length} shown · role {role}</span>
        </div>
        {canBulk && selectedRows.size > 0 ? (
          <div className="notice row" style={{ marginTop: 12 }}>
            <strong>{selectedRows.size} selected</strong>
            <select value={bulkStatus} onChange={e => setBulkStatus(e.target.value)}>{STATUSES.map(s => <option key={s} value={s}>{s}</option>)}</select>
            <Button onClick={bulk} disabled={busy}>{busy ? "Updating…" : "Bulk update status"}</Button>
            <Button variant="ghost" onClick={() => setSelectedRows(new Set())}>Clear</Button>
          </div>
        ) : null}
        {error ? <ErrorBox message={error} /> : null}
      </Card>
      <Card>
        {findings.loading ? <Loading /> : null}
        {findings.error ? <ErrorBox message={findings.error} /> : null}
        {!findings.loading && !findings.error && all.length === 0 ? <EmptyState title="No findings yet" hint="A worker's valari_record_finding call creates one with evidence." /> : null}
        {all.length ? (
          <div className="table-wrap">
            <table>
              <thead><tr>
                {canBulk ? <th><input type="checkbox" checked={allSelected} onChange={e => setSelectedRows(e.target.checked ? new Set(all.map(f => f.id)) : new Set())} /></th> : null}
                <th>Title</th><th>Severity</th><th>Triage</th><th>Status</th><th>ATT&CK</th><th>Detected</th><th>Assigned</th><th>Proof</th><th>Task</th><th>Created</th>
              </tr></thead>
              <tbody>
                {all.slice(0, visible).map(f => {
                  const task = taskMap.get(f.task_id);
                  const triageVal = f.triage_state || "open";
                  return (
                    <tr key={f.id}>
                      {canBulk ? <td><input type="checkbox" checked={selectedRows.has(f.id)} onChange={() => toggle(f.id)} /></td> : null}
                      <td><a href={`/findings/detail?id=${f.id}`}>{f.title}</a><div className="muted mono small">{f.id.slice(0, 8)}</div>{f.incident_notes ? <div className="muted small">{truncate(f.incident_notes, 80)}</div> : null}</td>
                      <td><Pill tone={f.severity}>{f.severity}</Pill></td>
                      <td>
                        <Pill tone={triageVal === "resolved" ? "ok" : triageVal === "dismissed" ? "muted" : "info"}>{triageVal}</Pill>
                        {canTriage ? (
                          <select aria-label="triage state" value={triageVal} onChange={e => triage(f.id, e.target.value)} style={{ marginTop: 4, fontSize: 11 }}>
                            <option value="open">open</option><option value="resolved">resolved</option><option value="dismissed">dismissed</option>
                          </select>
                        ) : null}
                        {f.triage_note ? <div className="muted small">{truncate(f.triage_note, 60)}</div> : null}
                      </td>
                      <td><StatusPill status={f.status} />{f.verification_status === "eligible" ? <Pill tone="ok">2-of-2 verified</Pill> : null}</td>
                      <td className="mono small">{(f.technique_ids || []).join(", ") || "—"}</td>
                      <td><Pill tone={f.detected === "yes" ? "ok" : f.detected === "no" ? "bad" : "muted"}>{f.detected || "unknown"}</Pill></td>
                      <td className="small">{f.assigned_to || "—"}</td>
                      <td>{f.evidence_id ? <Pill tone="ok">evidence</Pill> : <Pill tone="bad">no evidence</Pill>}{sanitized ? <div className="muted small">sanitized</div> : null}</td>
                      <td className="small">{canReadTasks ? <a href={`/tasks/detail?id=${f.task_id}`}>{truncate(task?.goal || f.task_id, 60)}</a> : <span className="mono">{f.task_id.slice(0, 8)}</span>}</td>
                      <td className="muted small">{fmtTime(f.created_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {all.length > visible ? <div className="row" style={{ justifyContent: "center", marginTop: 10 }}><Button variant="ghost" onClick={() => setVisible(v => v + 100)}>Show 100 more ({all.length - visible} remaining)</Button></div> : null}
          </div>
        ) : null}
      </Card>
    </div>
  );
}
