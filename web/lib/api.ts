"use client";

export const TOKEN_KEY = "valari_token";

export class ApiError extends Error {
  status: number;
  code?: string;
  details?: unknown;
  constructor(message: string, status: number, code?: string, details?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function getToken(): string {
  if (typeof window === "undefined") return "";
  return sessionStorage.getItem(TOKEN_KEY) || "";
}
export function setStoredToken(token: string) {
  if (typeof window === "undefined") return;
  if (token) sessionStorage.setItem(TOKEN_KEY, token);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    ...(init.body ? { "content-type": "application/json" } : {}),
    ...(token ? { authorization: "Bearer " + token } : {}),
    ...((init.headers as Record<string, string>) || {}),
  };
  const res = await fetch(path, { ...init, headers });
  if (res.status === 401) {
    if (typeof window !== "undefined") window.dispatchEvent(new Event("valari:unauthorized"));
  }
  const text = await res.text();
  let body: unknown = null;
  if (text) {
    try { body = JSON.parse(text); } catch { body = null; }
  }
  if (!res.ok) {
    const error = (body as { error?: { code?: string; message?: string; details?: unknown } } | null)?.error;
    throw new ApiError(error?.message || text || `HTTP ${res.status}`, res.status, error?.code, error?.details);
  }
  return body as T;
}

export async function apiText(path: string): Promise<string> {
  const token = getToken();
  const res = await fetch(path, { headers: token ? { authorization: "Bearer " + token } : {} });
  if (!res.ok) throw new ApiError(`HTTP ${res.status}`, res.status);
  return res.text();
}

export async function apiForm<T>(path: string, form: FormData, method = "POST"): Promise<T> {
  const token = getToken();
  const res = await fetch(path, {
    method,
    body: form,
    headers: token ? { authorization: "Bearer " + token } : {},
  });
  if (res.status === 401) {
    if (typeof window !== "undefined") window.dispatchEvent(new Event("valari:unauthorized"));
  }
  const text = await res.text();
  let body: unknown = null;
  if (text) {
    try { body = JSON.parse(text); } catch { body = null; }
  }
  if (!res.ok) {
    const error = (body as { error?: { code?: string; message?: string; details?: unknown } } | null)?.error;
    throw new ApiError(error?.message || text || `HTTP ${res.status}`, res.status, error?.code, error?.details);
  }
  return body as T;
}

// Fetch an authenticated document (e.g. HTML report) and open it in a new tab
// via a blob URL. Reports are protected by the bearer-token middleware, so a
// bare window.open(path) would receive 401.
export async function openFile(path: string) {
  const win = typeof window !== "undefined" ? window.open("", "_blank") : null;
  try {
    const token = getToken();
    const res = await fetch(path, { headers: token ? { authorization: "Bearer " + token } : {} });
    if (!res.ok) throw new ApiError(`open HTTP ${res.status}`, res.status);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    if (win) {
      try { win.opener = null; } catch {}
      win.location.replace(url);
    } else if (typeof window !== "undefined") {
      window.location.href = url;
    }
    window.setTimeout(() => URL.revokeObjectURL(url), 5 * 60 * 1000);
  } catch (e) {
    if (win) win.close();
    if (typeof window !== "undefined") window.alert(errMessage(e));
  }
}

export async function downloadFile(path: string, filename: string) {
  const token = getToken();
  const res = await fetch(path, { headers: token ? { authorization: "Bearer " + token } : {} });
  if (!res.ok) throw new ApiError(`download HTTP ${res.status}`, res.status);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

export function sseUrl(path: string, lastEventId = 0): string {
  const token = getToken();
  const sep = path.includes("?") ? "&" : "?";
  const resume = lastEventId > 0 ? "&last_event_id=" + encodeURIComponent(String(lastEventId)) : "";
  return path + sep + "access_token=" + encodeURIComponent(token) + resume;
}

export function errMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}

export function jsonInit(method: string, body: unknown): RequestInit {
  return { method, body: JSON.stringify(body) };
}
