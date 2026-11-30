import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from make_test_files import make_test_files

FOLDER = "test_folder"
OUT = "experiments"
RESULT_TMP = os.path.join(OUT, "_run.json")
PY = sys.executable

MODES = {
    "Burst only": "burst",
    "Entropy only": "entropy",
    "Extension only": "extension",
    "Combined": "burst,entropy,extension",
}

# ---------- Scenarios ----------
def attack(delay):
    def run(done):
        p = subprocess.Popen([PY, "simulator.py", "encrypt", str(delay)],
                             stdout=subprocess.DEVNULL)
        while p.poll() is None and not done():     # stop early once alert fired
            time.sleep(0.2)
        if p.poll() is None:
            p.terminate()
        p.wait()
    return run

def edit_files(done):
    for name in sorted(os.listdir(FOLDER))[:3]:
        with open(os.path.join(FOLDER, name), "a") as f:
            f.write("one more line\n")
        time.sleep(1)

def copy_files(done):
    names = sorted(os.listdir(FOLDER))
    for i, name in enumerate(names):
        shutil.copy(os.path.join(FOLDER, name), os.path.join(FOLDER, f"copy_{i}_{name}"))
        time.sleep(0.01)

def make_zips(done):
    # each zip holds a 200 KB random file, standing in for photos/video
    for k in range(5):
        blob = os.path.join(FOLDER, f"photo_{k}.tmp")
        with open(blob, "wb") as f:
            f.write(os.urandom(200_000))
        with zipfile.ZipFile(os.path.join(FOLDER, f"archive_{k}.zip"), "w", zipfile.ZIP_DEFLATED) as z:
            z.write(blob, f"photo_{k}.jpg")
        os.remove(blob)
        time.sleep(0.5)

SCENARIOS = [
    ("Fast ransomware (0.01s)", "attack", attack(0.01)),
    ("Medium ransomware (0.1s)", "attack", attack(0.1)),
    ("Slow ransomware (0.5s)", "attack", attack(0.5)),
    ("Very slow ransomware (1s)", "attack", attack(1)),
    ("Editing 3 files", "normal", edit_files),
    ("Copying 50 files", "normal", copy_files),
    ("Creating 5 zip archives", "normal", make_zips),
]

# ---------- Runner ----------
def reset():
    for _ in range(5):
        try:
            if os.path.exists(FOLDER):
                shutil.rmtree(FOLDER)
            break
        except PermissionError:
            time.sleep(1)
    make_test_files()

def run_one(tag, scenario_fn, signals):
    reset()
    if os.path.exists(RESULT_TMP):
        os.remove(RESULT_TMP)
    env = {**os.environ, "SIGNALS": signals, "RESULT_FILE": RESULT_TMP,
           "LOG_FILE": os.path.join(OUT, "logs", tag + ".log")}
    mon = subprocess.Popen([PY, "monitor.py"], env=env, stdout=subprocess.DEVNULL)
    time.sleep(2)                                   # let the monitor start
    scenario_fn(lambda: os.path.exists(RESULT_TMP))
    time.sleep(3)                                   # let late events arrive
    mon.terminate()
    mon.wait()
    if os.path.exists(RESULT_TMP):
        with open(RESULT_TMP) as f:
            return {"alerted": True, "files": json.load(f)["files_affected"]}
    return {"alerted": False, "files": None}

if __name__ == "__main__":
    os.makedirs(os.path.join(OUT, "logs"), exist_ok=True)
    results = []
    for scenario, kind, fn in SCENARIOS:
        row = {"scenario": scenario, "kind": kind}
        for label, signals in MODES.items():
            tag = f"{scenario}-{label}".replace(" ", "_").replace("(", "").replace(")", "")
            r = run_one(tag, fn, signals)
            row[label] = r
            print(f"{scenario:28} {label:15} -> {r}")
        results.append(row)
    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    shutil.rmtree(FOLDER, ignore_errors=True)
    make_test_files()
    print("\nSaved experiments/results.json")