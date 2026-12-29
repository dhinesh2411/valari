"use client";

import React, { useEffect, useState } from "react";
import { api, errMessage, jsonInit } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useEngagement } from "@/lib/engagement";
import { useApi, useInterval } from "@/lib/hooks";
import type { ListResponse, LLMProfile, SourceCandidate, SourceScan } from "@/lib/types";
import { Button, Card, EmptyState, ErrorBox, Field, Loading, PageHeader, Pill, fmtTime, truncate } from "@/components/ui";

const STATE_TONE: Record<string, string> = {
  validated: "ok", rejected: "bad", uncertain: "warn", hardening: "info", pending: "muted",
};

export default function SourceScansPage() {
  const { role } = useAuth();
  const { selected } = useEngagement();
  const canWrite = role === "admin" || role === "offense";
  const scans = useApi<ListResponse<SourceScan>>(selected ? `/api/source-scans?engagement_id=${selected.id}` : null);
  const profiles = useApi<ListResponse<LLMProfile>>(canWrite ? "/api/llm-profiles?limit=200" : null);
  const [name, setName] = useState("");
  const [rootPath, setRootPath] = useState("");
  const [profileId, setProfileId] = useState("");
  const [maxBatches, setMaxBatches] = useState("60");
  const [skipPoc, setSkipPoc] = useState(false);
  const [selectedScan, setSelectedScan] = useState<SourceScan | null>(null);
  const [candidates, setCandidates] = useState<SourceCandidate[]>([]);
  const [candTotal, setCandTotal] = useState(0);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [tick, setTick] = useState(0);

  const scanDetail = useApi<SourceScan>(selectedScan ? `/api/source-scans/${selectedScan.id}?_=${tick}` : null);
  const candidateList = useApi<ListResponse<SourceCandidate>>(selectedScan ? `/api/source-scans/${selectedScan.id}/candidates?limit=200&_=${tick}` : null);
  const running = (scanDetail.data?.status || selectedScan?.status) === "running" || (selectedScan?.status === "queued" && busy === "start");
  useInterval(() => setTick(t => t + 1), 2500, running || (selectedScan?.status === "running"));

  useEffect(() => {
    if (scanDetail.data) setSelectedScan(scanDetail.data);
  }, [scanDetail.data]);
  useEffect(() => {
    if (candidateList.data) { setCandidates(candidateList.data.items || []); setCandTotal(candidateList.data.total || 0); }
  }, [candidateList.data]);

  if (!selected) {
    return <EmptyState title="Select an engagement" hint="Source scans belong to an engagement. Pick or create one first." />;
  }

  const refreshAll = () => { scans.refresh(); if (selectedScan) { scanDetail.refresh(); candidateList.refresh(); } setTick(t => t + 1); };

  const createScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(""); setNotice(""); setBusy("create");
    try {
      const opts: Record<string, unknown> = { max_batches: Math.max(1, Number(maxBatches) || 60) };
      if (skipPoc) opts.skip_poc = true;
      const body: Record<string, unknown> = { engagement_id: selected.id, name: name.trim(), root_path: rootPath.trim(), options: opts };
      if (profileId) body.llm_profile_id = profileId;
      const scan = await api<SourceScan>("/api/source-scans", jsonInit("POST", body));
      setName(""); setRootPath("");
      setSelectedScan(scan);
      setCandidates([]); setCandTotal(0);
      scans.refresh();
      setNotice("Source scan created. Review the plan and press Start scan.");
    } catch (e) { setError(errMessage(e)); }
    finally { setBusy(""); }
  };

  const startScan = async (scan: SourceScan) => {
    setError(""); setNotice(""); setBusy("start");
    try {
      await api(`/api/source-scans/${scan.id}/start`, { method: "POST" });
      setNotice("Source scan started. Progress and candidates update automatically.");
      setSelectedScan({ ...scan, status: "running" });
      refreshAll();
    } catch (e) { setError(errMessage(e)); }
    finally { setBusy(""); }
  };

  const openScan = (s: SourceScan) => { setSelectedScan(s); setCandidates([]); setCandTotal(0); setError(""); setNotice(""); setTick(t => t + 1); };

  const scan = scanDetail.data || selectedScan;
  const showCandidates = scan && (candidates.length > 0 || ["running", "completed", "partial"].includes(scan.status));
  const enabledProfiles = (profiles.data?.items || []).filter(p => p.enabled);

  return (
    <div className="stack" style={{ gap: 18 }}>
      <PageHeader
        title="Source scans"
        description={<>Read-only white-box scanning for <strong>{selected.name}</strong>. Snapshots honor <code>.gitignore</code> / <code>.valariignore</code>, build a source graph and review every segment with evidence checks, an advocate/skeptic/judge council and a consolidation review.</>}
        actions={<Pill tone={canWrite ? "ok" : "muted"}>{canWrite ? "offense/admin write" : "read only"}</Pill>}
      />
      {error ? <ErrorBox message={error} /> : null}
      {notice ? <div className="notice">{notice}</div> : null}

      {canWrite ? (
        <Card>
          <h2>New source scan</h2>
          <form className="stack" onSubmit={createScan} style={{ gap: 12 }}>
            <div className="grid grid-2">
              <Field label="Name" hint="Shown in the scan list and report."><input value={name} onChange={e => setName(e.target.value)} placeholder="API service review" /></Field>
              <Field label="Source root (server path)" hint="Absolute or relative path to the project on the Valari host. It is snapshotted read-only before analysis."><input value={rootPath} onChange={e => setRootPath(e.target.value)} placeholder="/srv/repos/orders-api" required /></Field>
              <Field label="LLM profile (optional)" hint="Uses the task/profile default when blank.">
                <select value={profileId} onChange={e => setProfileId(e.target.value)}>
                  <option value="">default enabled profile</option>
                  {enabledProfiles.map(p => <option key={p.id} value={p.id}>{p.name} · {p.model}</option>)}
                </select>
              </Field>
              <Field label="Max batches" hint="Each batch is a bounded packet of source. Remaining batches mark the scan partial."><input type="number" min={1} max={500} value={maxBatches} onChange={e => setMaxBatches(e.target.value)} /></Field>
              <label className="checkline"><input type="checkbox" checked={skipPoc} onChange={e => setSkipPoc(e.target.checked)} /> Skip static PoC script generation</label>
            </div>
            <div className="actions"><Button type="submit" disabled={busy !== "" || !rootPath.trim() || !name.trim()}>{busy === "create" ? "Creating…" : "Create source scan"}</Button><span className="muted small">The scanner never executes project code and never modifies the source tree.</span></div>
          </form>
        </Card>
      ) : null}

      <div className="grid grid-2">
        <Card>
          <h2>Scans</h2>
          {scans.loading ? <Loading /> : null}
          {scans.error ? <ErrorBox message={scans.error} /> : null}
          {!scans.loading && (scans.data?.items || []).length === 0 ? <EmptyState title="No source scans" hint="Create one with a project path above." /> : null}
          {(scans.data?.items || []).length ? (
            <div className="table-wrap"><table>
              <thead><tr><th>Scan</th><th>Status</th><th>Phase</th><th>Created</th><th /></tr></thead>
              <tbody>{(scans.data?.items || []).map(s => (
                <tr key={s.id} style={selectedScan?.id === s.id ? { background: "var(--selected)" } : undefined}>
                  <td><strong>{s.name}</strong><div className="muted mono small">{s.id.slice(0, 8)} · {truncate(s.root_path, 70)}</div></td>
                  <td><Pill tone={s.status === "completed" ? "ok" : s.status === "failed" ? "bad" : s.status === "partial" ? "warn" : s.status === "running" ? "info" : "muted"}>{s.status}</Pill></td>
                  <td className="muted small">{truncate(s.phase || "—", 60)}</td>
                  <td className="muted small">{fmtTime(s.created_at)}</td>
                  <td className="right"><Button variant="ghost" className="btn-sm" onClick={() => openScan(s)}>open</Button></td>
                </tr>
              ))}</tbody>
            </table></div>
          ) : null}
        </Card>

        <Card>
          <h2>Selected scan</h2>
          {!scan ? <p className="muted small">Choose a scan from the list to see inventory, coverage plan and candidates.</p> : (
            <div className="stack" style={{ gap: 10 }}>
              <div className="row" style={{ flexWrap: "wrap" }}>
                <strong>{scan.name}</strong>
                <Pill tone={scan.status === "completed" ? "ok" : scan.status === "failed" ? "bad" : scan.status === "partial" ? "warn" : scan.status === "running" ? "info" : "muted"}>{scan.status}</Pill>
                <span className="muted small">{scan.phase}</span>
                <div className="spacer" />
                {canWrite && scan.status === "queued" ? <Button className="btn-sm" onClick={() => startScan(scan)} disabled={busy !== ""}>{busy === "start" ? "Starting…" : "Start scan"}</Button> : null}
              </div>
              {scan.error ? <ErrorBox message={scan.error} /> : null}
              <div className="muted small mono">{scan.root_path}</div>
              <div className="grid grid-4">
                <div><span className="muted small">FILES</span><div><strong>{String((scan.inventory as any)?.files ?? scan.summary?.files ?? "—")}</strong></div></div>
                <div><span className="muted small">BATCHES</span><div><strong>{String(scan.summary?.batches_processed ?? "—")} / {String(scan.summary?.batches_total ?? (scan.plan as any)?.batches ?? "—")}</strong></div></div>
                <div><span className="muted small">CANDIDATES</span><div><strong>{String(scan.summary?.candidates ?? candTotal ?? "—")}</strong></div></div>
                <div><span className="muted small">FINDINGS</span><div><strong>{String(scan.summary?.findings_created ?? "—")}</strong></div></div>
              </div>
              {scan.summary && Object.keys(scan.summary).length > 0 ? (
                <details><summary className="muted small">Summary / review JSON</summary><pre className="json-block" style={{ maxHeight: 220 }}>{JSON.stringify(scan.summary, null, 2)}</pre></details>
              ) : null}
              {(scan.plan as any)?.routes?.length ? (
                <details><summary className="muted small">Detected routes({(scan.plan as any).routes.length})</summary><pre className="json-block" style={{ maxHeight: 200 }}>{JSON.stringify((scan.plan as any).routes, null, 2)}</pre></details>
              ) : null}
            </div>
          )}
        </Card>
      </div>

      {showCandidates ? (
        <Card>
          <div className="row"><h2 style={{ margin: 0 }}>Candidates</h2><span className="muted small">{candTotal} total · validated candidates are promoted to findings; hardening candidates stay listed here</span></div>
          {candidates.length === 0 ? <Loading label={scan?.status === "running" ? "Waiting for candidates…" : "No candidates"} /> : (
            <div className="stack" style={{ gap: 10, marginTop: 10 }}>
              {candidates.map(c => (
                <div key={c.id} className="order-item">
                  <div className="order-name">
                    <div className="row" style={{ flexWrap: "wrap" }}>
                      <strong>{c.title}</strong>
                      <Pill tone={c.severity}>{c.severity}</Pill>
                      <Pill tone={STATE_TONE[c.state] || "muted"}>{c.state}</Pill>
                      <span className="muted mono small">{c.file}:{c.line}{c.end_line > c.line ? `-${c.end_line}` : ""}</span>
                      {c.cwe ? <span className="pill pill-muted">{c.cwe}</span> : null}
                    </div>
                    <p className="small" style={{ margin: "6px 0" }}>{c.summary}</p>
                    {c.validation_reason ? <div className="muted small">Council: {c.validation_reason}</div> : null}
                    {c.data_flow ? <div className="muted small">Flow: {c.data_flow}</div> : null}
                    <details style={{ marginTop: 6 }}><summary className="muted small">Evidence / remediation / verdicts</summary>
                      <pre className="json-block" style={{ whiteSpace: "pre-wrap", maxHeight: 240 }}>{c.evidence}</pre>
                      <div className="small"><strong>Remediation:</strong> {c.remediation}</div>
                      <div className="row" style={{ gap: 8, flexWrap: "wrap", marginTop: 6 }}>
                        {c.advocate_verdict ? <details><summary className="muted small">Advocate</summary><pre className="json-block">{JSON.stringify(c.advocate_verdict, null, 2)}</pre></details> : null}
                        {c.skeptic_verdict ? <details><summary className="muted small">Skeptic</summary><pre className="json-block">{JSON.stringify(c.skeptic_verdict, null, 2)}</pre></details> : null}
                        {c.judge_verdict ? <details><summary className="muted small">Judge</summary><pre className="json-block">{JSON.stringify(c.judge_verdict, null, 2)}</pre></details> : null}
                        {c.poc && Object.keys(c.poc).length ? <details><summary className="muted small">Static PoC</summary><pre className="json-block">{JSON.stringify(c.poc, null, 2)}</pre></details> : null}
                      </div>
                    </details>
                    {c.finding_id ? <div className="small" style={{ marginTop: 6 }}><a href={`/findings/detail?id=${c.finding_id}`}>Open promoted finding →</a></div> : null}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      ) : null}
    </div>
  );
}
