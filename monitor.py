import os
import time
from collections import deque
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from entropy import calculate_entropy

WATCH_FOLDER = "test_folder"
LOG_FILE = os.path.join("logs", "alerts.log")
VERBOSE = False          # True = also print every [MODIFIED] event

# Signal 1: burst
WINDOW_SECONDS = 5
BURST_LIMIT = 10

# Signal 2: entropy
HIGH_ENTROPY = 7.0
ENTROPY_RISE = 2.0

# Signal 3: extension
SUSPICIOUS_EXTENSIONS = {".locked", ".encrypted", ".crypt", ".enc", ".crypto"}

# Scoring
SIGNAL_WINDOW = 30                                         # a signal stays active this long
MIN_FILES = {"burst": 1, "entropy": 3, "extension": 3}     # hits needed to be active
ALERT_SCORE = 2                                            # score needed for an alert
ALERT_COOLDOWN = 10                                        # seconds between alerts


def base_path(path):
    """Treat file.txt and file.txt.locked as the same file."""
    return path[: -len(".locked")] if path.endswith(".locked") else path


class MonitorHandler(FileSystemEventHandler):

    def __init__(self):
        self.recent = deque()                                  # for the burst window
        self.last_entropy = {}                                 # file -> previous entropy
        self.hits = {name: deque() for name in MIN_FILES}      # signal -> (time, file)
        self.affected = set()                                  # files hit by entropy/extension
        self.last_alert_time = 0
        os.makedirs("logs", exist_ok=True)

    # ---------- Scoring ----------
    def record_hit(self, signal, path, show=True):
        self.hits[signal].append((time.time(), base_path(path)))
        if signal != "burst":
            self.affected.add(base_path(path))
        if show:
            print(f"[SIGNAL: {signal}] {os.path.basename(path)}")
        self.evaluate()

    def active_signals(self):
        now = time.time()
        active = []
        for name, queue in self.hits.items():
            while queue and queue[0][0] < now - SIGNAL_WINDOW:
                queue.popleft()                                # forget old hits
            if len({f for _, f in queue}) >= MIN_FILES[name]:
                active.append(name)
        return active

    def evaluate(self):
        active = self.active_signals()
        now = time.time()
        if len(active) >= ALERT_SCORE and now - self.last_alert_time > ALERT_COOLDOWN:
            self.last_alert_time = now
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            line = (f"{stamp} | ALERT | score={len(active)}/3 | "
                    f"signals={','.join(active)} | files affected so far={len(self.affected)}")
            print(f"\n!!! {line} !!!\n")
            with open(LOG_FILE, "a") as f:
                f.write(line + "\n")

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
            path = path + ".locked"                            # file already renamed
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
        new_ext = os.path.splitext(event.dest_path)[1].lower()
        if new_ext in SUSPICIOUS_EXTENSIONS:
            self.record_hit("extension", event.dest_path)


if __name__ == "__main__":
    observer = Observer()
    observer.schedule(MonitorHandler(), WATCH_FOLDER, recursive=False)
    observer.start()
    print(f"Watching '{WATCH_FOLDER}'... press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()