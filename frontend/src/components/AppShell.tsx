import { useState, type FormEvent, type ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Bot,
  HeartPulse,
  LayoutDashboard,
  Network,
  Shield,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { sentinelApi } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { StatusBadge } from "./StatusBadge";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/incidents", label: "Incidents", icon: AlertTriangle },
  { to: "/investigations", label: "Investigations", icon: Bot },
  { to: "/remediations", label: "Remediations", icon: Wrench },
  { to: "/recovery", label: "Recovery", icon: ShieldCheck },
  { to: "/services", label: "Services & Topology", icon: Network },
  { to: "/telemetry", label: "Telemetry", icon: Activity },
  { to: "/platform", label: "Platform Health", icon: HeartPulse },
];

export function AppShell({ children }: { children: ReactNode }) {
  const { principal, authError, authenticating, authenticate, signOut } = useAuth();
  const [tokenInput, setTokenInput] = useState("");
  const [apiKeyInput, setApiKeyInput] = useState("");

  const healthQuery = useQuery({
    queryKey: ["core-health"],
    queryFn: ({ signal }) => sentinelApi.getHealth(signal),
    refetchInterval: 30_000,
    retry: 1,
  });

  const handleAuthSubmit = async (e: FormEvent) => {
    e.preventDefault();
    await authenticate(tokenInput, apiKeyInput);
    setTokenInput("");
  };

  return (
    <div className="layout-bento">
      <header className="topbar-bento" aria-label="Primary Navigation">
        <div className="brand-row">
          <div className="brand-pill-icon" aria-hidden="true">
            <Shield size={18} />
          </div>
          <div>
            <p className="brand-title">SentinelOps</p>
            <p className="brand-sub">Autonomous SRE Control Plane</p>
          </div>
        </div>

        <nav className="nav-bento">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
            >
              <Icon size={15} />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="topbar-controls">
          <StatusBadge
            value={healthQuery.data ? `API ${healthQuery.data.status}` : healthQuery.isError ? "UNAVAILABLE" : "PENDING"}
          />
          {healthQuery.data && (
            <span className="small muted">
              {healthQuery.data.environment} • v{healthQuery.data.version}
            </span>
          )}

          <form className="auth-bar" onSubmit={(e) => void handleAuthSubmit(e)} aria-label="Operator Session">
            {principal ? (
              <>
                <StatusBadge value={`ROLE: ${principal.role}`} />
                <span className="small mono">{principal.actor_id}</span>
                <button type="button" className="btn" onClick={signOut}>
                  Sign Out
                </button>
              </>
            ) : (
              <>
                <input
                  type="password"
                  className="input"
                  placeholder="Bearer Token (RBAC)"
                  aria-label="Bearer Token"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                />
                <input
                  type="password"
                  className="input"
                  placeholder="Optional X-API-Key"
                  aria-label="Optional X-API-Key"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                />
                <button type="submit" className="btn btn-primary" disabled={authenticating}>
                  {authenticating ? "Verifying..." : "Verify Session"}
                </button>
              </>
            )}
            {authError && (
              <span className="small" style={{ color: "#ffa1bd" }} role="status">
                {authError}
              </span>
            )}
          </form>
        </div>
      </header>

      <main className="content">{children}</main>
    </div>
  );
}
