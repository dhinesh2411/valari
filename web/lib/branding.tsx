"use client";

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api } from "./api";
import type { Branding } from "./types";

const DEFAULT_BRANDING: Branding = { org_name: "Valari", has_logo: false };

interface BrandingState {
  branding: Branding;
  refresh: () => void;
}

const BrandingContext = createContext<BrandingState | null>(null);

export function BrandingProvider({ children }: { children: React.ReactNode }) {
  const [branding, setBranding] = useState<Branding>(DEFAULT_BRANDING);
  const [tick, setTick] = useState(0);
  const refresh = useCallback(() => setTick(t => t + 1), []);

  useEffect(() => {
    let alive = true;
    api<Branding>("/api/branding")
      .then(b => {
        if (!alive || !b) return;
        setBranding({ ...DEFAULT_BRANDING, ...b, org_name: b.org_name || DEFAULT_BRANDING.org_name });
      })
      .catch(() => {});
    return () => { alive = false; };
  }, [tick]);

  useEffect(() => {
    if (typeof document === "undefined") return;
    const name = branding.org_name || DEFAULT_BRANDING.org_name;
    document.title = name === "Valari" ? "Valari" : `${name} — Security Console`;
    let link = document.querySelector<HTMLLinkElement>("link[rel~='icon']");
    if (branding.has_logo && branding.logo_url) {
      if (!link) {
        link = document.createElement("link");
        link.rel = "icon";
        link.dataset.valariBrand = "1";
        document.head.appendChild(link);
      }
      link.href = branding.logo_url;
    } else if (link && link.dataset.valariBrand === "1") {
      link.remove();
    }
  }, [branding]);

  const value = useMemo(() => ({ branding, refresh }), [branding, refresh]);
  return <BrandingContext.Provider value={value}>{children}</BrandingContext.Provider>;
}

export function useBranding(): BrandingState {
  const ctx = useContext(BrandingContext);
  if (!ctx) throw new Error("useBranding must be used inside BrandingProvider");
  return ctx;
}
