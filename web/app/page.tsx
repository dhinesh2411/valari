"use client";

import { useEffect } from "react";
import { useBranding } from "@/lib/branding";

export default function Home() {
  const { branding } = useBranding();
  const orgName = branding.org_name || "Valari";
  useEffect(() => { window.location.replace("/engagements"); }, []);
  return (
    <div className="empty">
      {branding.has_logo && branding.logo_url
        ? <img className="login-logo" src={branding.logo_url} alt={`${orgName} logo`} style={{ margin: "0 auto 12px" }} />
        : <div className="empty-mark">H</div>}
      <h3>{orgName}</h3>
      <p className="muted">Opening the console… <a href="/engagements">continue</a></p>
    </div>
  );
}
