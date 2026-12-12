import { useEffect, useState } from "react";

interface HealthPayload {
  status: "ok" | "degraded";
  service: string;
  version: string;
  environment: string;
  timestamp: string;
}

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8000";

export default function App() {
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();

    fetch(`${API_BASE_URL}/health`, { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        return (await res.json()) as HealthPayload;
      })
      .then((data) => {
        setHealth(data);
        setError(null);
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Backend unreachable");
      });

    return () => controller.abort();
  }, []);

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <p className="eyebrow">PHASE 00 FOUNDATION</p>
          <h1>SentinelOps Command Center</h1>
          <p className="subtitle">Autonomous SRE Incident Commander</p>
        </div>
        <span className={`badge ${health ? "ok" : "warn"}`}>
          {health ? `API ${health.status.toUpperCase()}` : "API OFFLINE"}
        </span>
      </header>

      <section className="grid">
        <article className="card">
          <h2>Control Plane Health</h2>
          {health ? (
            <dl className="kv">
              <dt>Service</dt>
              <dd>{health.service}</dd>
              <dt>Version</dt>
              <dd>{health.version}</dd>
              <dt>Environment</dt>
              <dd>{health.environment}</dd>
              <dt>Checked (UTC)</dt>
              <dd>{health.timestamp}</dd>
            </dl>
          ) : (
            <p className="muted">
              Waiting for backend at <code>{API_BASE_URL}/health</code>
              {error ? ` (${error})` : "..."}
            </p>
          )}
        </article>

        <article className="card">
          <h2>Core Reliability Pipeline</h2>
          <ol className="pipeline">
            <li>Deterministic Detection &amp; Correlation</li>
            <li>Agentic Investigation (LangGraph + Llama 3.2 3B)</li>
            <li>Policy-Gated Remediation &amp; Human Approval</li>
            <li>Independent Recovery Verification</li>
          </ol>
        </article>
      </section>
    </main>
  );
}
