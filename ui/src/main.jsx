import React, { useState } from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import Alerts from "./Alerts";
import "./styles.css";

function Root() {
  const [view, setView] = useState("agents");

  return (
    <div>
      <nav className="main-nav">
        <button
          className={view === "agents" ? "nav-active" : ""}
          onClick={() => setView("agents")}
        >
          Agents
        </button>
        <button
          className={view === "alerts" ? "nav-active" : ""}
          onClick={() => setView("alerts")}
        >
          Alerts
        </button>
      </nav>
      {view === "agents" && <App />}
      {view === "alerts" && <Alerts />}
    </div>
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>
);


