import { useCallback, useEffect, useMemo, useState } from "react";

const API_BASE = import.meta.env.VITE_DEFENDER_API_URL ?? "http://localhost:9000";
const POLL_INTERVAL_MS = 10000;

export default function App() {
  const [agents, setAgents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [pendingAction, setPendingAction] = useState(null);

  const fetchStatus = useCallback(async () => {
    try {
      const response = await fetch(`${API_BASE}/agents/status`);
      if (!response.ok) {
        throw new Error(`Failed to fetch agents (status ${response.status})`);
      }
      const data = await response.json();
      setAgents(data?.agents ?? []);
      setAlerts(data?.recent_alerts ?? []);
      setError(null);
    } catch (err) {
      setError(err.message ?? "Unable to load agent status.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStatus();
    const intervalId = setInterval(fetchStatus, POLL_INTERVAL_MS);
    return () => clearInterval(intervalId);
  }, [fetchStatus]);

  const handleAgentAction = useCallback(
    async (agentName, action) => {
      setPendingAction(`${agentName}:${action}`);
      try {
        const response = await fetch(`${API_BASE}/agents/${agentName}/${action}`, {
          method: "POST",
        });
        if (!response.ok) {
          const message = await response.text();
          throw new Error(message || `Failed to ${action} agent ${agentName}`);
        }
        await fetchStatus();
      } catch (err) {
        setError(err.message ?? `Unable to ${action} agent ${agentName}.`);
      } finally {
        setPendingAction(null);
      }
    },
    [fetchStatus]
  );

  const isEmpty = useMemo(() => !loading && agents.length === 0, [agents.length, loading]);

  return (
    <div className="app">
      <header>
        <h1>Multi-Agent AI Defender</h1>
        <p>Monitoring and orchestrating defensive AI agents.</p>
      </header>
      {error && <div className="notification error">{error}</div>}
      <main>
        <section>
          <h2>Agent Status</h2>
          {loading && <p className="muted">Loading agents…</p>}
          {isEmpty && <p className="muted">No agents registered.</p>}
          {!loading && agents.length > 0 && (
            <ul>
              {agents.map((agent) => {
                const state = agent.state ?? "unknown";
                const isPending =
                  pendingAction?.startsWith(`${agent.name}:`) ?? false;
                const heartbeatDisplay = (() => {
                  if (!agent.last_heartbeat) return "—";
                  const parsed = new Date(agent.last_heartbeat);
                  return Number.isNaN(parsed.valueOf())
                    ? agent.last_heartbeat
                    : parsed.toLocaleString();
                })();
                return (
                  <li key={agent.name} className="agent-row">
                    <div className="agent-header">
                      <span className="agent-name">{agent.name}</span>
                      <span
                        className={`agent-status agent-status-${state.toLowerCase()}`}
                      >
                        {state}
                      </span>
                    </div>
                    <div className="agent-meta">
                      <span>Last heartbeat: {heartbeatDisplay}</span>
                      <span>
                        Health: {(agent.health && agent.health.status) || state}
                      </span>
                    </div>
                    <div className="agent-actions">
                      <button
                        className="button button-start"
                        onClick={() => handleAgentAction(agent.name, "start")}
                        disabled={state === "running" || isPending}
                      >
                        {isPending && pendingAction.endsWith("start")
                          ? "Starting..."
                          : "Start"}
                      </button>
                      <button
                        className="button button-stop"
                        onClick={() => handleAgentAction(agent.name, "stop")}
                        disabled={state === "stopped" || isPending}
                      >
                        {isPending && pendingAction.endsWith("stop")
                          ? "Stopping..."
                          : "Stop"}
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
        <section>
          <h2>Recent Alerts</h2>
          {alerts.length === 0 ? (
            <p className="muted">No recent alerts.</p>
          ) : (
            <ul>
              {alerts.map((alert) => (
                <li key={alert.id}>
                  <span className="alert-summary">{alert.summary}</span>
                  <time className="alert-timestamp">{alert.timestamp}</time>
                </li>
              ))}
            </ul>
          )}
        </section>
      </main>
    </div>
  );
}
