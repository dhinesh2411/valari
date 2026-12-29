"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";

export interface PaletteItem { href: string; label: string }

// CommandPalette is a keyboard-first navigation switcher (Ctrl/Cmd+K or "/").
export default function CommandPalette({ open, onClose, items }: { open: boolean; onClose: () => void; items: PaletteItem[] }) {
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (open) {
      setQuery("");
      setTimeout(() => inputRef.current?.focus(), 30);
    }
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.preventDefault(); onClose(); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(it => it.label.toLowerCase().includes(q) || it.href.toLowerCase().includes(q));
  }, [items, query]);
  if (!open) return null;
  const go = (href: string) => { onClose(); window.location.href = href; };
  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="Command palette">
      <div className="card" style={{ width: "min(560px, 92vw)", maxHeight: "70vh", overflow: "auto" }} onClick={e => e.stopPropagation()}>
        <div className="row" style={{ marginBottom: 10 }}>
          <strong>Go to…</strong>
          <div className="spacer" />
          <span className="muted small">Esc to close</span>
        </div>
        <input ref={inputRef} value={query} onChange={e => setQuery(e.target.value)} placeholder="Type a page name…" style={{ width: "100%" }}
          onKeyDown={e => { if (e.key === "Enter" && filtered.length > 0) { e.preventDefault(); go(filtered[0].href); } }} />
        <div className="stack" style={{ gap: 4, marginTop: 10 }}>
          {filtered.length === 0 ? <p className="muted small">No matching pages.</p> : filtered.map(it => (
            <button key={it.href} type="button" className="btn btn-ghost" style={{ justifyContent: "space-between", width: "100%" }} onClick={() => go(it.href)}>
              <span>{it.label}</span><span className="mono small">{it.href}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
