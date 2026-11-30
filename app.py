import os
from datetime import datetime
from flask import Flask, jsonify
import json

LOG_FILE = os.path.join("logs", "alerts.log")
RESULTS_FILE = os.path.join("experiments", "results.json")
app = Flask(__name__)

def read_alerts():
    if not os.path.exists(LOG_FILE):
        return [], []
    alerts, raw = [], []
    with open(LOG_FILE) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            raw.append(line)
            p = [x.strip() for x in line.split("|")]
            if len(p) < 5:
                continue
            alerts.append({
                "time": p[0],
                "score": p[2].split("=")[1],
                "signals": p[3].split("=")[1].split(","),
                "files": int(p[4].split("=")[1]),
            })
    return alerts[::-1], raw[::-1]      # newest first

@app.route("/api/alerts")
def alerts():
    a, raw = read_alerts()
    status = "safe"
    if a:
        age = (datetime.now() - datetime.strptime(a[0]["time"], "%Y-%m-%d %H:%M:%S")).total_seconds()
        if age < 30:
            status = "alert"
    return jsonify({"status": status, "alerts": a, "raw": raw})


@app.route("/api/results")
def results():
    if not os.path.exists(RESULTS_FILE):
        return jsonify([])
    with open(RESULTS_FILE) as f:
        return jsonify(json.load(f))

if __name__ == "__main__":
    app.run(port=5000)