import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { ApiError, sentinelApi, setApiCredentialProvider } from "../api/client";
import type { PrincipalInfo } from "../types/api";

interface AuthContextValue {
  bearerToken: string;
  apiKey: string;
  principal: PrincipalInfo | null;
  authError: string | null;
  authenticating: boolean;
  authenticate: (bearerToken: string, apiKey?: string) => Promise<void>;
  signOut: () => void;
  hasPermission: (permission: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  // Store credentials strictly in memory — never in localStorage
  const [bearerToken, setBearerToken] = useState<string>("");
  const [apiKey, setApiKey] = useState<string>("");
  const [principal, setPrincipal] = useState<PrincipalInfo | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authenticating, setAuthenticating] = useState<boolean>(false);

  useEffect(() => {
    setApiCredentialProvider(() => ({ bearerToken, apiKey }));
  }, [bearerToken, apiKey]);

  const authenticate = useCallback(async (nextToken: string, nextApiKey = "") => {
    const trimmed = nextToken.trim();
    const trimmedKey = nextApiKey.trim();
    if (!trimmed) {
      setBearerToken("");
      setApiKey(trimmedKey);
      setPrincipal(null);
      setAuthError("Bearer token required for governance and recovery verification endpoints.");
      return;
    }
    setAuthenticating(true);
    setAuthError(null);
    try {
      // Authoritatively resolve identity & permissions from server-side backend
      const verified = await sentinelApi.getPrincipal(trimmed);
      setBearerToken(trimmed);
      setApiKey(trimmedKey);
      setPrincipal(verified);
      setAuthError(null);
    } catch (err) {
      setBearerToken("");
      setPrincipal(null);
      setApiKey(trimmedKey);
      if (err instanceof ApiError) {
        setAuthError(err.detail);
      } else {
        setAuthError("Failed to verify credential with backend");
      }
    } finally {
      setAuthenticating(false);
    }
  }, []);

  const signOut = useCallback(() => {
    setBearerToken("");
    setApiKey("");
    setPrincipal(null);
    setAuthError(null);
  }, []);

  const hasPermission = useCallback(
    (permission: string) => {
      if (!principal) {
        return false;
      }
      return principal.permissions.includes(permission);
    },
    [principal],
  );

  return (
    <AuthContext.Provider
      value={{
        bearerToken,
        apiKey,
        principal,
        authError,
        authenticating,
        authenticate,
        signOut,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
