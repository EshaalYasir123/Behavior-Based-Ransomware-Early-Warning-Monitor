import os
import json
import time
from collections import deque
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from entropy import calculate_entropy

WATCH_FOLDER = "test_folder"
VERBOSE = False          # if this is true then it'll print every modified behaviour. made false to just show alerts and not bombard with info


# --- Experiment controls (set by the runner; defaults = normal behaviour) ---
# reads signal environment var, if not set has the ones below too that it splits on the basis of ,. default is all three and experiments mainly manipulates this
ENABLED = [s.strip() for s in os.environ.get("SIGNALS", "burst,entropy,extension").split(",")]
# specifies where the logs are saved. in this case alerts.log
LOG_FILE = os.environ.get("LOG_FILE", os.path.join("logs", "alerts.log"))
RESULT_FILE = os.environ.get("RESULT_FILE")      # no default path here and if none (meaning experiments has not been run yet) then nothing is done yet

# Signal 1: burst - in the last 5s 10 files have to be modded
WINDOW_SECONDS = 5
BURST_LIMIT = 10

# Signal 2: entropy - new entropy has to be min7 
HIGH_ENTROPY = 7.0
ENTROPY_RISE = 2.0

# Signal 3: extension - with the sus extensions
SUSPICIOUS_EXTENSIONS = {".locked", ".encrypted", ".crypt", ".enc", ".crypto"}

# Scoring - if the events happened int he last 30s with at least the following # of files affected then generate an alert. alerts have 10s cooldowns bw each other too
SIGNAL_WINDOW = 30
MIN_FILES = {"burst": 1, "entropy": 3, "extension": 3}
ALERT_SCORE = 1 if len(ENABLED) == 1 else 2      # a lone signal alerts by itself and if multiple signals then 2 (combo)
ALERT_COOLDOWN = 10


def base_path(path):
    """Treat file.txt and file.txt.locked as the same file."""
    return path[: -len(".locked")] if path.endswith(".locked") else path


class MonitorHandler(FileSystemEventHandler):
    def __init__(self):
        self.recent = deque()
        self.last_entropy = {}
        self.hits = {name: deque() for name in MIN_FILES if name in ENABLED}
        self.affected = set()         # files that triggered an enabled signal
        self.touched = set()          # every unique file seen changing
        self.last_alert_time = 0
        self.result_written = False
        for path in (LOG_FILE, RESULT_FILE):
            if path:
                os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    # ---------- Scoring ----------
    def record_hit(self, signal, path, show=True):
        if signal not in ENABLED:
            return
        self.hits[signal].append((time.time(), base_path(path)))
        self.affected.add(base_path(path))
        if show:
            print(f"[SIGNAL: {signal}] {os.path.basename(path)}")
        self.evaluate()

    def active_signals(self):
        now = time.time()
        active = []
        for name, queue in self.hits.items():
            while queue and queue[0][0] < now - SIGNAL_WINDOW:
                queue.popleft()
            if len({f for _, f in queue}) >= MIN_FILES[name]:
                active.append(name)
        return active

    def evaluate(self):
        active = self.active_signals()
        now = time.time()
        if len(active) >= ALERT_SCORE and now - self.last_alert_time > ALERT_COOLDOWN:
            self.last_alert_time = now
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            line = (f"{stamp} | ALERT | score={len(active)}/{len(ENABLED)} | "
                    f"signals={','.join(active)} | files affected so far={len(self.touched)}")
            print(f"\n!!! {line} !!!\n")
            with open(LOG_FILE, "a") as f:
                f.write(line + "\n")
            self.write_result(stamp, active)

    def write_result(self, stamp, active):
        """Save only the FIRST alert of a run, for the experiment runner."""
        if RESULT_FILE and not self.result_written:
            self.result_written = True
            with open(RESULT_FILE, "w") as f:
                json.dump({"mode": ",".join(ENABLED), "time": stamp,
                           "signals": active, "files_affected": len(self.touched)}, f)

    # ---------- Signal 1: burst ----------
    def count_recent_files(self, path):
        now = time.time()
        self.recent.append((now, base_path(path)))
        while self.recent and self.recent[0][0] < now - WINDOW_SECONDS:
            self.recent.popleft()
        return len({p for _, p in self.recent})

    # ---------- Signal 2: entropy ----------
    def check_entropy(self, path):
        if not os.path.exists(path) and os.path.exists(path + ".locked"):
            path = path + ".locked"
        try:
            new = calculate_entropy(path)
        except (FileNotFoundError, PermissionError):
            return
        key = base_path(path)
        old = self.last_entropy.get(key, 0.0)
        self.last_entropy[key] = new
        if new >= HIGH_ENTROPY and new - old >= ENTROPY_RISE:
            self.record_hit("entropy", path)

    def on_modified(self, event):
        if event.is_directory:
            return
        self.touched.add(base_path(event.src_path))
        count = self.count_recent_files(event.src_path)
        if VERBOSE:
            print(f"[MODIFIED] {event.src_path} | unique files in last {WINDOW_SECONDS}s: {count}")
        if count > BURST_LIMIT:
            self.record_hit("burst", event.src_path, show=False)
        self.check_entropy(event.src_path)

    # ---------- Signal 3: extension ----------
    def on_moved(self, event):
        if event.is_directory:
            return
        self.touched.add(base_path(event.dest_path))
        new_ext = os.path.splitext(event.dest_path)[1].lower()
        if new_ext in SUSPICIOUS_EXTENSIONS:
            self.record_hit("extension", event.dest_path)


if __name__ == "__main__":
    observer = Observer()
    observer.schedule(MonitorHandler(), WATCH_FOLDER, recursive=False)
    observer.start()
    print(f"Watching '{WATCH_FOLDER}' | signals: {','.join(ENABLED)} | alert at score {ALERT_SCORE}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()