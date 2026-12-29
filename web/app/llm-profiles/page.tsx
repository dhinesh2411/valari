"use client";

import React, { useEffect, useState } from "react";
import { api, errMessage, jsonInit } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useApi } from "@/lib/hooks";
import type { ListResponse, LLMProfile, ModelPricing, ProviderPreset } from "@/lib/types";
import { Button, Card, EmptyState, ErrorBox, Field, Loading, PageHeader, Pill, fmtTime } from "@/components/ui";

const FORMATS = ["anthropic", "openai", "openai-compatible", "native"];
const EFFORTS = ["", "minimal", "low", "medium", "high"];
const EMPTY = {
  name: "", provider: "", format: "openai-compatible", base_url: "http://127.0.0.1:11434/v1", model: "",
  api_key: "", extra_headers: "{}", reasoning_effort: "", input_price: "0", output_price: "0",
  enabled: true, clear_key: false,
};
const EMPTY_PRICE = { pattern: "", input: "0", cached: "0", output: "0", note: "" };

export default function LLMProfilesPage() {
  const { role } = useAuth();
  const canWrite = role === "admin" || role === "offense";
  const profiles = useApi<ListResponse<LLMProfile>>("/api/llm-profiles");
  const presets = useApi<{ items: ProviderPreset[] }>("/api/llm-providers/presets");
  const pricing = useApi<ListResponse<ModelPricing>>("/api/model-pricing");
  const [priceForm, setPriceForm] = useState({ ...EMPTY_PRICE });
  const [priceBusy, setPriceBusy] = useState(false);
  const [editing, setEditing] = useState("");
  const [form, setForm] = useState({ ...EMPTY });
  const [models, setModels] = useState<string[]>([]);
  const [test, setTest] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!editing) return;
    const p = (profiles.data?.items || []).find(x => x.id === editing);
    if (!p) return;
    setForm({
      name: p.name, provider: p.provider || "", format: p.format, base_url: p.base_url, model: p.model,
      api_key: "", extra_headers: JSON.stringify(p.extra_headers || {}, null, 2),
      reasoning_effort: p.reasoning_effort || "",
      input_price: String(p.input_price_per_m ?? 0), output_price: String(p.output_price_per_m ?? 0),
      enabled: p.enabled, clear_key: false,
    });
    setModels([]); setTest(null);
  }, [editing, profiles.data]);

  const reset = () => { setEditing(""); setForm({ ...EMPTY }); setModels([]); setTest(null); setError(""); };

  const save = async () => {
    setBusy(true); setError(""); setTest(null);
    try {
      let headers: unknown = {};
      try { headers = JSON.parse(form.extra_headers || "{}"); } catch { throw new Error("extra_headers must be valid JSON"); }
      const body: Record<string, unknown> = {
        name: form.name, provider: form.provider, format: form.format,
        base_url: form.format === "native" ? "" : form.base_url,
        model: form.model, extra_headers: headers, enabled: form.enabled,
        reasoning_effort: form.reasoning_effort,
        input_price_per_m: Number(form.input_price) || 0, output_price_per_m: Number(form.output_price) || 0,
      };
      if (form.api_key) body.api_key = form.api_key;
      if (form.clear_key) body.api_key = "";
      if (editing) await api(`/api/llm-profiles/${editing}`, jsonInit("PATCH", body));
      else {
        if (!form.api_key) delete body.api_key;
        const p = await api<LLMProfile>("/api/llm-profiles", jsonInit("POST", body));
        setEditing(p.id);
      }
      setTick(t => t + 1);
      profiles.refresh();
    } catch (e) { setError(errMessage(e)); }
    finally { setBusy(false); }
  };

  const refreshModels = async () => {
    if (!editing) return;
    setError(""); setModels([]);
    try {
      const out = await api<{ models: string[] }>(`/api/llm-profiles/${editing}/fetch-models`, { method: "POST" });
      setModels(out.models || []);
      if (!form.model && out.models?.length) setForm(f => ({ ...f, model: out.models[0] }));
    } catch (e) { setError(errMessage(e)); }
  };

  const runTest = async () => {
    if (!editing) return;
    setError(""); setTest(null);
    try {
      const out = await api<Record<string, unknown>>(`/api/llm-profiles/${editing}/test`, { method: "POST" });
      setTest(out);
    } catch (e) { setError(errMessage(e)); }
  };

  const applyPreset = (key: string) => {
    const preset = (presets.data?.items || []).find(p => p.key === key);
    if (!preset) { setForm({ ...form, provider: key }); return; }
    setForm({
      ...form, provider: preset.key, format: preset.format,
      base_url: preset.format === "native" ? "" : preset.base_url,
      model: form.model || preset.default_model || "",
      name: form.name || preset.label,
    });
  };
  const savePrice = async () => {
    setPriceBusy(true); setError("");
    try {
      await api("/api/model-pricing", jsonInit("POST", {
        pattern: priceForm.pattern.trim(), input_usd_per_m: Number(priceForm.input) || 0,
        cached_input_usd_per_m: Number(priceForm.cached) || 0, output_usd_per_m: Number(priceForm.output) || 0,
        note: priceForm.note.trim(),
      }));
      setPriceForm({ ...EMPTY_PRICE });
      pricing.refresh();
    } catch (e) { setError(errMessage(e)); }
    finally { setPriceBusy(false); }
  };
  const removePrice = async (id: string) => {
    setError("");
    try { await api(`/api/model-pricing/${id}`, { method: "DELETE" }); pricing.refresh(); }
    catch (e) { setError(errMessage(e)); }
  };
  const remove = async (id: string) => {
    if (!confirm("Delete this LLM profile? Tasks referencing it fall back to their role/default settings.")) return;
    try { await api(`/api/llm-profiles/${id}`, { method: "DELETE" }); if (editing === id) reset(); profiles.refresh(); }
    catch (e) { setError(errMessage(e)); }
  };

  return (
    <div className="stack" style={{ gap: 18 }}>
      <PageHeader title="LLM Profiles" description="Provider endpoints and models. API keys are encrypted at rest and never echoed back." />
      <div className="grid grid-2">
        {canWrite ? <Card>
          <div className="row"><h2 style={{ margin: 0 }}>{editing ? "Edit profile" : "New profile"}</h2><div className="spacer" />{editing ? <Button variant="ghost" className="btn-sm" onClick={reset}>New</Button> : null}</div>
          <div className="form-grid">
            <Field label="Provider preset" hint="Fills format and base URL for hosted or local providers.">
              <select value={form.provider} onChange={e => applyPreset(e.target.value)}>
                <option value="">custom / manual</option>
                {(presets.data?.items || []).map(p => <option key={p.key} value={p.key}>{p.label}</option>)}
              </select>
            </Field>
            <Field label="Name"><input value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} /></Field>
            <Field label="Format"><select value={form.format} onChange={e => setForm({ ...form, format: e.target.value })}>{FORMATS.map(f => <option key={f} value={f}>{f}</option>)}</select></Field>
            <Field label="Base URL" hint={form.format === "native" ? "Native uses opencode's own provider auth; no base URL." : "For openai-compatible include /v1 if the relay expects it."}>
              <input value={form.base_url} onChange={e => setForm({ ...form, base_url: e.target.value })} disabled={form.format === "native"} />
            </Field>
            <Field label="Model"><input value={form.model} onChange={e => setForm({ ...form, model: e.target.value })} placeholder="deepseek-v4.1-flash / gemini-2.5-flash-lite" /></Field>
            <Field label="API key (write-only)" hint={editing ? "Leave blank to keep the stored key. Check clear to remove it." : "Stored encrypted; never returned by the API."}>
              <input type="password" value={form.api_key} onChange={e => setForm({ ...form, api_key: e.target.value })} placeholder={editing ? "unchanged" : "sk-…"} autoComplete="new-password" />
            </Field>
            <div className="field"><span>Key management</span>{editing ? <label className="checkline"><input type="checkbox" checked={form.clear_key} onChange={e => setForm({ ...form, clear_key: e.target.checked })} /> Clear stored key</label> : null}<label className="checkline"><input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} /> Enabled</label></div>
            <Field label="Reasoning effort" hint="Passed to the model request when the provider/model supports it.">
              <select value={form.reasoning_effort} onChange={e => setForm({ ...form, reasoning_effort: e.target.value })}>{EFFORTS.map(x => <option key={x} value={x}>{x || "provider default"}</option>)}</select>
            </Field>
            <Field label="Input price (USD / 1M tokens)" hint="Overrides the model pricing table for this profile. 0 = use table."><input type="number" min={0} step="0.01" value={form.input_price} onChange={e => setForm({ ...form, input_price: e.target.value })} /></Field>
            <Field label="Output price (USD / 1M tokens)"><input type="number" min={0} step="0.01" value={form.output_price} onChange={e => setForm({ ...form, output_price: e.target.value })} /></Field>
          </div>
          <Field label="Extra headers (JSON object)"><textarea rows={3} value={form.extra_headers} onChange={e => setForm({ ...form, extra_headers: e.target.value })} spellCheck={false} /></Field>
          <div className="actions" style={{ marginTop: 10 }}>
            <Button onClick={save} disabled={busy || !form.name || !form.model}>{busy ? "Saving…" : editing ? "Save changes" : "Create profile"}</Button>
            {editing ? <Button variant="ghost" onClick={refreshModels}>↻ Refresh models</Button> : <span className="help">Save first to refresh models.</span>}
            {editing ? <Button variant="ghost" onClick={runTest}>Connection test</Button> : null}
          </div>
          {models.length ? (
            <div style={{ marginTop: 10 }}>
              <Field label={`Fetched models (${models.length})`}><select value={form.model} onChange={e => setForm({ ...form, model: e.target.value })}>{models.map(m => <option key={m} value={m}>{m}</option>)}</select></Field>
              <p className="help">Cached in this panel until you press refresh again.</p>
            </div>
          ) : null}
          {test ? (
            <div className="notice" style={{ marginTop: 10 }}>
              <div className="row"><Pill tone={test.ok ? "ok" : "bad"}>{test.ok ? "PASS" : "FAIL"}</Pill><span className="mono small">HTTP {String(test.status)} · {String(test.latency_ms)} ms</span></div>
              {test.endpoint ? <div className="mono small" style={{ marginTop: 4, overflowWrap: "anywhere" }}>{String(test.endpoint)}</div> : null}
              {test.error ? <div className="error-box" style={{ marginTop: 6 }}>{String(test.error)}</div> : null}
              {test.response ? <pre className="json-block" style={{ marginTop: 6, maxHeight: 180 }}>{String(test.response)}</pre> : null}
            </div>
          ) : null}
          {error ? <ErrorBox message={error} /> : null}
        </Card> : null}
        <Card>
          <h2>Profiles</h2>
          {profiles.loading ? <Loading /> : null}
          {profiles.error ? <ErrorBox message={profiles.error} /> : null}
          {!profiles.loading && (profiles.data?.items || []).length === 0 ? <EmptyState title="No profiles" hint="Add a provider or a native opencode profile." /> : null}
          {(profiles.data?.items || []).map(p => (
            <div key={p.id} className="order-item" style={{ marginBottom: 8 }}>
              <div className="order-name">
                <strong>{p.name}</strong> <Pill tone={p.enabled ? "ok" : "muted"}>{p.enabled ? "enabled" : "disabled"}</Pill>
                <div className="muted mono small">{p.provider ? p.provider + " · " : ""}{p.format} · {p.model}{p.reasoning_effort ? " · effort " + p.reasoning_effort : ""}</div>
                <div className="muted small">{p.base_url || "native provider"} · key: {p.has_api_key ? "••••" + p.api_key_last4 : "none"} · price: {p.input_price_per_m || p.output_price_per_m ? `$${p.input_price_per_m ?? 0}/$${p.output_price_per_m ?? 0} per 1M` : "table/default"} · {fmtTime(p.updated_at)}</div>
              </div>
              {canWrite ? <><Button variant="ghost" className="btn-sm" onClick={() => setEditing(p.id)}>edit</Button><Button variant="ghost" className="btn-sm" onClick={() => remove(p.id)}>delete</Button></> : null}
            </div>
          ))}
          <p className="help">Format <span className="mono">native</span> delegates provider auth to opencode (real HOME). Other formats render a provider block with the decrypted key into the 0600 session config.</p>
        </Card>
      </div>
      <Card>
        <div className="row"><h2 style={{ margin: 0 }}>Model pricing table</h2><div className="spacer" /><span className="muted small">USD per million tokens; glob patterns like gpt-* are supported. Profile-level prices override this table.</span></div>
        {canWrite ? <div className="row" style={{ marginTop: 10, flexWrap: "wrap" }}>
          <input value={priceForm.pattern} onChange={e => setPriceForm({ ...priceForm, pattern: e.target.value })} placeholder="model pattern (e.g. gpt-6-sol or deepseek-*)" style={{ minWidth: 240 }} />
          <input type="number" min={0} step="0.01" value={priceForm.input} onChange={e => setPriceForm({ ...priceForm, input: e.target.value })} placeholder="input $/1M" style={{ width: 110 }} />
          <input type="number" min={0} step="0.01" value={priceForm.cached} onChange={e => setPriceForm({ ...priceForm, cached: e.target.value })} placeholder="cached $/1M" style={{ width: 115 }} />
          <input type="number" min={0} step="0.01" value={priceForm.output} onChange={e => setPriceForm({ ...priceForm, output: e.target.value })} placeholder="output $/1M" style={{ width: 115 }} />
          <input value={priceForm.note} onChange={e => setPriceForm({ ...priceForm, note: e.target.value })} placeholder="note" style={{ flex: 1, minWidth: 140 }} />
          <Button onClick={savePrice} disabled={priceBusy || !priceForm.pattern.trim()}>{priceBusy ? "Saving…" : "Save price"}</Button>
        </div> : null}
        {pricing.loading ? <Loading /> : null}
        {pricing.error ? <ErrorBox message={pricing.error} /> : null}
        {(pricing.data?.items || []).length ? (
          <div className="table-wrap" style={{ marginTop: 10 }}><table>
            <thead><tr><th>Pattern</th><th>Input $/1M</th><th>Cached $/1M</th><th>Output $/1M</th><th>Note</th><th /></tr></thead>
            <tbody>{(pricing.data?.items || []).map(p => (
              <tr key={p.id}><td className="mono small">{p.pattern}</td><td>{p.input_usd_per_m}</td><td>{p.cached_input_usd_per_m}</td><td>{p.output_usd_per_m}</td><td className="muted small">{p.note}</td>{canWrite ? <td className="right"><Button variant="ghost" className="btn-sm" onClick={() => removePrice(p.id)}>delete</Button></td> : null}</tr>
            ))}</tbody>
          </table></div>
        ) : <p className="muted small">No pricing rows yet. Usage cost stays 0 until a profile override or pricing row is set.</p>}
      </Card>
    </div>
  );
}
