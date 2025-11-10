import { useCallback, useEffect, useState } from "react";

const API_BASE = import.meta.env.VITE_DEFENDER_API_URL ?? "http://localhost:9000";

export default function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filters, setFilters] = useState({
    agent: "",
    severity: "",
    acknowledged: null,
    page: 1,
    pageSize: 50,
  });
  const [pagination, setPagination] = useState({});
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [forensics, setForensics] = useState(null);
  const [acknowledging, setAcknowledging] = useState(null);

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (filters.agent) params.append("agent", filters.agent);
      if (filters.severity) params.append("severity", filters.severity);
      if (filters.acknowledged !== null) params.append("acknowledged", filters.acknowledged);
      params.append("page", filters.page);
      params.append("page_size", filters.pageSize);

      const response = await fetch(`${API_BASE}/alerts?${params}`);
      if (!response.ok) {
        throw new Error(`Failed to fetch alerts (status ${response.status})`);
      }
      const data = await response.json();
      setAlerts(data.alerts ?? []);
      setPagination(data.pagination ?? {});
      setError(null);
    } catch (err) {
      setError(err.message ?? "Unable to load alerts.");
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  const handleAcknowledge = async (alertId) => {
    setAcknowledging(alertId);
    try {
      const response = await fetch(`${API_BASE}/alerts/${alertId}/acknowledge`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ admin_user_id: "admin" }),
      });
      if (!response.ok) {
        throw new Error("Failed to acknowledge alert");
      }
      await fetchAlerts();
      if (selectedAlert?.id === alertId) {
        setSelectedAlert(null);
        setForensics(null);
      }
    } catch (err) {
      setError(err.message ?? "Unable to acknowledge alert.");
    } finally {
      setAcknowledging(null);
    }
  };

  const handleViewForensics = async (alertId) => {
    try {
      const response = await fetch(`${API_BASE}/alerts/${alertId}/forensics`);
      if (!response.ok) {
        throw new Error("Failed to load forensics");
      }
      const data = await response.json();
      setForensics(data);
      setSelectedAlert(alerts.find((a) => a.id === alertId));
    } catch (err) {
      setError(err.message ?? "Unable to load forensics.");
    }
  };

  const handleExport = () => {
    const params = new URLSearchParams();
    if (filters.agent) params.append("agent", filters.agent);
    if (filters.severity) params.append("severity", filters.severity);
    if (filters.acknowledged !== null) params.append("acknowledged", filters.acknowledged);

    window.open(`${API_BASE}/alerts/export?${params}`, "_blank");
  };

  const severityColors = {
    high: "#dc2626",
    medium: "#f59e0b",
    low: "#3b82f6",
  };

  return (
    <div className="alerts-container">
      <header>
        <h1>Security Alerts</h1>
        <div className="header-actions">
          <button className="button button-export" onClick={handleExport}>
            Export CSV
          </button>
        </div>
      </header>

      {error && <div className="notification error">{error}</div>}

      <div className="filters">
        <select
          value={filters.agent}
          onChange={(e) => setFilters({ ...filters, agent: e.target.value, page: 1 })}
        >
          <option value="">All Agents</option>
          <option value="waf_agent">WAF Agent</option>
          <option value="auth_guard_agent">Auth Guard</option>
          <option value="ratelimit_agent">Rate Limiter</option>
          <option value="dbguard_agent">DB Guard</option>
          <option value="anomaly_detector_agent">Anomaly Detector</option>
          <option value="aiattack_detector_agent">AI Attack Detector</option>
        </select>

        <select
          value={filters.severity}
          onChange={(e) => setFilters({ ...filters, severity: e.target.value, page: 1 })}
        >
          <option value="">All Severities</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          value={filters.acknowledged === null ? "" : filters.acknowledged ? "true" : "false"}
          onChange={(e) =>
            setFilters({
              ...filters,
              acknowledged: e.target.value === "" ? null : e.target.value === "true",
              page: 1,
            })
          }
        >
          <option value="">All</option>
          <option value="false">Unacknowledged</option>
          <option value="true">Acknowledged</option>
        </select>
      </div>

      {loading && <p className="muted">Loading alerts...</p>}

      {!loading && alerts.length === 0 && <p className="muted">No alerts found.</p>}

      {!loading && alerts.length > 0 && (
        <>
          <div className="alerts-table-container">
            <table className="alerts-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Agent</th>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>IP</th>
                  <th>Path</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((alert) => (
                  <tr key={alert.id} className={alert.acknowledged ? "acknowledged" : ""}>
                    <td>{new Date(alert.timestamp).toLocaleString()}</td>
                    <td>{alert.agent}</td>
                    <td>{alert.rule}</td>
                    <td>
                      <span
                        className="severity-badge"
                        style={{ backgroundColor: severityColors[alert.severity] || "#gray" }}
                      >
                        {alert.severity}
                      </span>
                    </td>
                    <td>{alert.source_ip || "—"}</td>
                    <td>{alert.path || "—"}</td>
                    <td>
                      {alert.acknowledged ? (
                        <span className="status-acknowledged">Acknowledged</span>
                      ) : (
                        <span className="status-new">New</span>
                      )}
                    </td>
                    <td>
                      <div className="action-buttons">
                        <button
                          className="button button-small"
                          onClick={() => handleViewForensics(alert.id)}
                        >
                          View
                        </button>
                        {!alert.acknowledged && (
                          <button
                            className="button button-small button-acknowledge"
                            onClick={() => handleAcknowledge(alert.id)}
                            disabled={acknowledging === alert.id}
                          >
                            {acknowledging === alert.id ? "..." : "Ack"}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {pagination.total_pages > 1 && (
            <div className="pagination">
              <button
                className="button"
                onClick={() => setFilters({ ...filters, page: filters.page - 1 })}
                disabled={filters.page === 1}
              >
                Previous
              </button>
              <span>
                Page {pagination.page} of {pagination.total_pages} ({pagination.total_count} total)
              </span>
              <button
                className="button"
                onClick={() => setFilters({ ...filters, page: filters.page + 1 })}
                disabled={filters.page >= pagination.total_pages}
              >
                Next
              </button>
            </div>
          )}
        </>
      )}

      {selectedAlert && forensics && (
        <div className="modal-overlay" onClick={() => { setSelectedAlert(null); setForensics(null); }}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Alert Forensics</h2>
              <button className="button-close" onClick={() => { setSelectedAlert(null); setForensics(null); }}>
                ×
              </button>
            </div>
            <div className="forensics-content">
              <div className="forensics-section">
                <h3>Alert Details</h3>
                <dl>
                  <dt>ID:</dt>
                  <dd>{selectedAlert.id}</dd>
                  <dt>Agent:</dt>
                  <dd>{selectedAlert.agent}</dd>
                  <dt>Rule:</dt>
                  <dd>{selectedAlert.rule}</dd>
                  <dt>Severity:</dt>
                  <dd>{selectedAlert.severity}</dd>
                  <dt>Source IP:</dt>
                  <dd>{selectedAlert.source_ip || "—"}</dd>
                  <dt>Path:</dt>
                  <dd>{selectedAlert.path || "—"}</dd>
                  <dt>Timestamp:</dt>
                  <dd>{new Date(selectedAlert.timestamp).toLocaleString()}</dd>
                </dl>
              </div>

              {forensics.raw_payload && (
                <div className="forensics-section">
                  <h3>Raw Payload</h3>
                  <pre className="payload-display">{forensics.raw_payload}</pre>
                </div>
              )}

              {forensics.headers && Object.keys(forensics.headers).length > 0 && (
                <div className="forensics-section">
                  <h3>Headers</h3>
                  <dl>
                    {Object.entries(forensics.headers).map(([key, value]) => (
                      <div key={key}>
                        <dt>{key}:</dt>
                        <dd>{value}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              )}

              {forensics.related_alerts && forensics.related_alerts.length > 0 && (
                <div className="forensics-section">
                  <h3>Related Alerts ({forensics.related_alerts.length})</h3>
                  <ul>
                    {forensics.related_alerts.map((alert) => (
                      <li key={alert.id}>
                        {alert.rule} - {new Date(alert.timestamp).toLocaleString()}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {forensics.linked_transactions && forensics.linked_transactions.length > 0 && (
                <div className="forensics-section">
                  <h3>Linked Transactions</h3>
                  <ul>
                    {forensics.linked_transactions.map((tx, idx) => (
                      <li key={idx}>{JSON.stringify(tx)}</li>
                    ))}
                  </ul>
                </div>
              )}

              {!selectedAlert.acknowledged && (
                <div className="modal-actions">
                  <button
                    className="button button-acknowledge"
                    onClick={() => handleAcknowledge(selectedAlert.id)}
                    disabled={acknowledging === selectedAlert.id}
                  >
                    {acknowledging === selectedAlert.id ? "Acknowledging..." : "Acknowledge Alert"}
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

