import { useEffect, useState } from "react";
import "./App.css";

const MODES = ["Burst only", "Entropy only", "Extension only", "Combined"];

const GOALS = [
  ["Detection speed", "How many files were encrypted before the alert fired."],
  ["False positives", "Normal activity: editing files, copying many files, creating zip archives."],
  ["Signal comparison", "Each signal alone versus the combined approach."],
];

// Turn one result into text + colour.
// For attacks, an alert is good. For normal activity, an alert is a false alarm.
function cell(row, mode) {
  const r = row[mode];
  if (!r) return { text: "-", cls: "" };
  if (row.kind === "attack")
    return r.alerted
      ? { text: `Caught (${r.files} files)`, cls: "ok" }
      : { text: "Missed", cls: "bad" };
  return r.alerted
    ? { text: "False alarm", cls: "bad" }
    : { text: "No alert", cls: "ok" };
}

export default function App() {
  const [data, setData] = useState({ status: "safe", alerts: [], raw: [] });
  const [results, setResults] = useState([]);
  const [error, setError] = useState(false);
  const [tab, setTab] = useState("alerts");

  useEffect(() => {
    const load = () =>
      fetch("/api/alerts")
        .then((r) => r.json())
        .then((d) => { setData(d); setError(false); })
        .catch(() => setError(true));
    load();
    const id = setInterval(load, 2000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    fetch("/api/results").then((r) => r.json()).then(setResults).catch(() => {});
  }, []);

  const isAlert = data.status === "alert";

  return (
    <div className="page">
      <header>
        <h1>Ransomware Early-Warning Monitor</h1>
        <span className={`badge ${isAlert ? "red" : "green"}`}>
          {isAlert ? "🔴 ALERT" : "🟢 SAFE"}
        </span>
      </header>
      {error && <p className="warn">Cannot reach backend. Is app.py running?</p>}

      <nav>
        {["alerts", "logs", "evaluation"].map((t) => (
          <button key={t} className={tab === t ? "on" : ""} onClick={() => setTab(t)}>
            {t[0].toUpperCase() + t.slice(1)}
          </button>
        ))}
      </nav>

      {tab === "alerts" && (
        <table>
          <thead><tr><th>Time</th><th>Score</th><th>Signals</th><th>Files affected</th></tr></thead>
          <tbody>
            {data.alerts.length === 0 && <tr><td colSpan="4">No alerts yet.</td></tr>}
            {data.alerts.map((a, i) => (
              <tr key={i}>
                <td>{a.time}</td>
                <td>{a.score}</td>
                <td>{a.signals.map((s) => <span key={s} className="chip">{s}</span>)}</td>
                <td>{a.files}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {tab === "logs" && (
        <pre className="log">{data.raw.length ? data.raw.join("\n") : "Log is empty."}</pre>
      )}

      {tab === "evaluation" && (
        <>
          <h2>Evaluation plan</h2>
          <ul>{GOALS.map(([t, d]) => <li key={t}><b>{t}:</b> {d}</li>)}</ul>

          <h2>Results: each signal alone vs combined</h2>
          {results.length === 0 ? (
            <p className="warn">No results yet. Run python experiments.py, then refresh.</p>
          ) : (
            <table>
              <thead>
                <tr><th>Scenario</th><th>Type</th>{MODES.map((m) => <th key={m}>{m}</th>)}</tr>
              </thead>
              <tbody>
                {results.map((row) => (
                  <tr key={row.scenario}>
                    <td>{row.scenario}</td>
                    <td>{row.kind === "attack" ? "Attack" : "Normal"}</td>
                    {MODES.map((m) => {
                      const c = cell(row, m);
                      return <td key={m} className={c.cls}>{c.text}</td>;
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="note">
            Green = correct behaviour (attack caught, or no alert on normal activity).
            Red = missed attack or false alarm.
          </p>
        </>
      )}
    </div>
  );
}