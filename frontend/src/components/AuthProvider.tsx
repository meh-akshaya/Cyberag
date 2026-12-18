"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { api, clearStoredTokens, getStoredTokens, setStoredTokens } from "@/lib/api";
import type { User } from "@/lib/types";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, fullName: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const { accessToken } = getStoredTokens();
    if (!accessToken) {
      setLoading(false);
      return;
    }
    api
      .me()
      .then((profile) => setUser(profile))
      .catch(() => {
        clearStoredTokens();
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  const login = async (email: string, password: string) => {
    const res = await api.login(email, password);
    setStoredTokens(res.access_token, res.refresh_token);
    setUser(res.user);
  };

  const register = async (email: string, fullName: string, password: string) => {
    const res = await api.register(email, fullName, password);
    setStoredTokens(res.access_token, res.refresh_token);
    setUser(res.user);
  };

  const logout = async () => {
    const { refreshToken } = getStoredTokens();
    try {
      await api.logout(refreshToken);
    } catch {
      // ignore network failures during logout
    } finally {
      clearStoredTokens();
      setUser(null);
    }
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
