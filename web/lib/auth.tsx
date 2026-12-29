"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, setStoredToken, TOKEN_KEY } from "./api";

interface AuthState {
  token: string;
  user: string;
  role: string;
  ready: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
}
const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [token, setToken] = useState("");
  const [user, setUser] = useState("");
  const [role, setRole] = useState("");
  const [ready, setReady] = useState(false);

  const logout = useCallback(() => {
    setStoredToken("");
    sessionStorage.removeItem("valari_role");
    sessionStorage.removeItem("valari_user");
    setToken("");
    setUser("");
    setRole("");
  }, []);

  useEffect(() => {
    let t = sessionStorage.getItem(TOKEN_KEY) || "";
    if (!t && location.hash.startsWith("#token=")) {
      t = decodeURIComponent(location.hash.slice("#token=".length));
      if (t) {
        setStoredToken(t);
        history.replaceState(null, "", location.pathname + location.search);
      }
    }
    setToken(t);
    const cachedRole = sessionStorage.getItem("valari_role") || "";
    const cachedUser = sessionStorage.getItem("valari_user") || "";
    if (cachedRole) setRole(cachedRole);
    if (cachedUser) setUser(cachedUser);
    if (t && (!cachedRole || !cachedUser)) {
      api<{ role?: string; user?: string }>("/api/me").then(me => {
        if (me.role) { sessionStorage.setItem("valari_role", me.role); setRole(me.role); }
        if (me.user) { sessionStorage.setItem("valari_user", me.user); setUser(me.user); }
      }).catch(() => {});
    }
    setReady(true);
    const onUnauthorized = () => logout();
    window.addEventListener("valari:unauthorized", onUnauthorized);
    return () => window.removeEventListener("valari:unauthorized", onUnauthorized);
  }, [logout]);

  const login = useCallback(async (username: string, password: string) => {
    const out = await api<{ token: string; role?: string; user?: string }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    setStoredToken(out.token);
    const r = out.role || "admin";
    sessionStorage.setItem("valari_role", r);
    if (out.user) sessionStorage.setItem("valari_user", out.user);
    setToken(out.token);
    setRole(r);
    setUser(out.user || "");
  }, []);

  const value = useMemo(() => ({ token, user, role, ready, login, logout }), [token, user, role, ready, login, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth outside AuthProvider");
  return ctx;
}
