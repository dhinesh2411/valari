"use client";

import React, { useState } from "react";
import { api, errMessage, jsonInit } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useEngagement } from "@/lib/engagement";
import { useApi, useInterval } from "@/lib/hooks";
import type { CoverageLedgerSummary, ListResponse, ReconRoute, ReconRun } from "@/lib/types";
import { Button, Card, EmptyState, ErrorBox, Loading, PageHeader, Pill, fmtTime, truncate } from "@/components/ui";

export default function ReconPage() {
  const { role } = useAuth();
  const { selected } = useEngagement();
  const canWrite = role === "admin" || role === "offense";
  const [tick, setTick] = useState(0);
  const [baseURL, setBaseURL] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const runs = useApi<ListResponse<ReconRun>>(selected ? `/api/engagements/${selected.id}/recon-runs?limit=20&_=${tick}` : null);
  const routes = useApi<ListResponse<ReconRoute>>(selected ? `/api/engagements/${selected.id}/recon-routes?limit=400&_=${tick}` : null);
  const ledger = useApi<CoverageLedgerSummary>(selected ? `/api/engagements/${selected.id}/coverage-ledger?_=${tick}` : null);
  const active = (runs.data?.items || []).some(r => r.status === "queued" || r.status === "running");
  useInterval(() => setTick(t => t + 1), 2500, Boolean(selected) && active);

  if (!selected) return <EmptyState title="Select an engagement" hint="Mechanical recon and the command-derived coverage ledger are engagement-scoped." />;

  const startRecon = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(""); setNotice(""); setBusy(true);
    try {
      await api(`/api/engagements/${selected.id}/recon-runs`, jsonInit("POST", baseURL.trim() ? { base_url: baseURL.trim() } : {}));
      setBaseURL("");
      setNotice("Recon run queued. Routes and endpoints appear below as the probe finishes.");
      runs.refresh();
      setTick(t => t + 1);
    } catch (e) { setError(errMessage(e)); }
    finally { setBusy(false); }
  };

  const ledgerSummary = ledger.data;
  const entries = ledgerSummary?.items || [];

  return (
    <div className="stack" style={{ gap: 18 }}>
      <PageHeader title="Recon & coverage ledger" description={<>Mechanical, scope-safe route mapping and command-derived coverage gaps for <strong>{selected.name}</strong>. The planner and workers receive both in their prompts.</>} />
      {!selected.authorization_confirmed ? <div className="notice warning">Authorization is not confirmed for this engagement&apos;s current scope. Confirm it on Engagements before running recon.</div> : null}
      {error ? <ErrorBox message={error} /> : null}
      {notice ? <div className="notice">{notice}</div> : null}
      {canWrite ? (
        <Card>
          <h2>Run mechanical recon</h2>
          <p className="muted small">Follows links, reads scripts, checks robots.txt / sitemap / OpenAPI and (when the engagement allows scanners) probes a compact unlinked-path wordlist. Every request is scope-checked, paced at the engagement&apos;s max_requests_per_second, and carries X-Valari-Engagement. It never modifies the target.</p>
          <form className="row" onSubmit={startRecon} style={{ flexWrap: "wrap" }}>
            <input value={baseURL} onChange={e => setBaseURL(e.target.value)} placeholder="Optional base URL (default: derived from in-scope assets / domains)" style={{ flex: 1, minWidth: 340 }} />
            <Button type="submit" disabled={busy}>{busy ? "Queueing…" : "Start recon"}</Button>
          </form>
        </Card>
      ) : null}
      <Card>
        <div className="row"><h2 style={{ margin: 0 }}>Recon runs</h2><div className="spacer" /><span className="muted small">{(runs.data?.total ?? 0)} run(s)</span></div>
        {runs.loading ? <Loading /> : null}
        {runs.error ? <ErrorBox message={runs.error} /> : null}
        {!runs.loading && (runs.data?.items || []).length === 0 ? <p className="muted small">No recon runs yet.</p> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Status</th><th>Base</th><th>Requests</th><th>Routes</th><th>New</th><th>Started</th><th>Finished</th></tr></thead>
            <tbody>{(runs.data?.items || []).map(r => (
              <tr key={r.id}>
                <td><Pill tone={r.status === "completed" ? "ok" : r.status === "failed" ? "bad" : r.status === "running" ? "info" : "muted"}>{r.status}</Pill>{r.error ? <div className="small" style={{ color: "var(--danger)" }}>{truncate(r.error, 90)}</div> : null}</td>
                <td className="mono small">{r.base_url || "derived"}</td>
                <td>{r.requests}</td><td>{r.routes_found}</td><td>{r.new_routes}</td>
                <td className="muted small">{fmtTime(r.started_at)}</td><td className="muted small">{fmtTime(r.finished_at)}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Card>
      <div className="grid grid-2">
        <Card>
          <div className="row"><h2 style={{ margin: 0 }}>Mapped routes</h2><div className="spacer" /><span className="muted small">{routes.data?.total ?? 0} route(s)</span></div>
          {routes.loading ? <Loading /> : null}
          {routes.error ? <ErrorBox message={routes.error} /> : null}
          {!routes.loading && (routes.data?.items || []).length === 0 ? <p className="muted small">No routes mapped yet. Start a recon run above.</p> : (
            <div className="table-wrap" style={{ maxHeight: 480, overflowY: "auto" }}><table>
              <thead><tr><th>Method</th><th>Path</th><th>Status</th><th>Kind</th><th>Source</th></tr></thead>
              <tbody>{(routes.data?.items || []).map(r => (
                <tr key={r.id}>
                  <td className="mono small">{r.method}</td>
                  <td className="mono small" style={{ overflowWrap: "anywhere" }}>{r.path}</td>
                  <td><Pill tone={r.status_code && r.status_code < 400 ? "ok" : "warn"}>{r.status_code ?? "—"}</Pill></td>
                  <td className="small">{r.kind}</td><td className="muted small">{r.source}</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </Card>
        <Card>
          <div className="row"><h2 style={{ margin: 0 }}>Command-derived coverage gaps</h2><div className="spacer" /><span className="muted small">{ledger.data?.routes ?? 0} route(s) · {ledger.data?.entries ?? 0} command(s)</span></div>
          <p className="muted small">Built from tool calls that actually ran (plus explicit vulnerability_class metadata and payload signatures). It is the same gap text injected into the planner prompt.</p>
          {ledger.loading ? <Loading /> : null}
          {ledger.error ? <ErrorBox message={ledger.error} /> : null}
          {ledgerSummary ? (
            <div className="stack" style={{ gap: 10 }}>
              <div className="row" style={{ flexWrap: "wrap" }}>
                <Pill tone={ledgerSummary.routes_with_no_class ? "warn" : "ok"}>{ledgerSummary.routes_with_no_class} route(s) with no class tried</Pill>
                <Pill tone={ledgerSummary.routes_with_one_identity_or_none ? "warn" : "ok"}>{ledgerSummary.routes_with_one_identity_or_none} with ≤1 identity</Pill>
              </div>
              {ledgerSummary.classes_never_tried?.length ? <div className="small"><strong>Classes never tried:</strong> {ledgerSummary.classes_never_tried.join(", ")}</div> : null}
              {ledgerSummary.least_tested?.length ? (
                <div className="table-wrap" style={{ maxHeight: 300, overflowY: "auto" }}><table>
                  <thead><tr><th>Method</th><th>Path</th><th>Classes tried</th><th>Identities</th></tr></thead>
                  <tbody>{ledgerSummary.least_tested.slice(0, 20).map((g, i) => (
                    <tr key={`${g.method}-${g.path}-${i}`}>
                      <td className="mono small">{g.method}</td>
                      <td className="mono small" style={{ overflowWrap: "anywhere" }}>{g.path}</td>
                      <td className="small">{g.classes.length ? g.classes.join(", ") : <span className="muted">nothing</span>}</td>
                      <td className="small">{g.identities.length ? g.identities.map(x => x.slice(0, 18)).join(", ") : <span className="muted">unknown</span>}</td>
                    </tr>
                  ))}</tbody>
                </table></div>
              ) : <p className="muted small">No ledger entries yet. Run tools and complete their tool calls; explicit vulnerability_class values accelerate class attribution.</p>}
              {entries.length ? (
                <details><summary className="muted small">Recent ledger observations ({entries.length})</summary>
                  <div className="table-wrap" style={{ maxHeight: 260, overflowY: "auto", marginTop: 6 }}><table>
                    <thead><tr><th>When</th><th>Method / path</th><th>Classes</th><th>Identity</th><th>Evidence excerpt</th></tr></thead>
                    <tbody>{entries.slice(0, 80).map(e => (
                      <tr key={e.id}>
                        <td className="muted small">{fmtTime(e.observed_at)}</td>
                        <td className="mono small">{e.method} {e.path}</td>
                        <td className="small">{e.vulnerability_classes.join(", ") || "—"}</td>
                        <td className="small">{e.identities.join(", ") || "—"}</td>
                        <td className="muted small" style={{ overflowWrap: "anywhere" }}>{truncate(e.excerpt, 120)}</td>
                      </tr>
                    ))}</tbody>
                  </table></div>
                </details>
              ) : null}
            </div>
          ) : null}
        </Card>
      </div>
    </div>
  );
}
