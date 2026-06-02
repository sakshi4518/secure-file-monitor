import time
import os
import hashlib
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# ─── CONFIG ───────────────────────────────────────────
MONITORED_DIR = os.path.expanduser("~/secure_file_monitor/monitored_zone")
SENSITIVE_DIR = os.path.expanduser("~/secure_file_monitor/sensitive_zone")
LOG_FILE      = os.path.expanduser("~/secure_file_monitor/logs/file_events.log")

SENSITIVE_FILES = ["secret.txt", "employees.csv"]
# ──────────────────────────────────────────────────────

def get_hash(filepath):
    """Calculate SHA256 hash of a file."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            sha256.update(f.read())
        return sha256.hexdigest()
    except Exception:
        return "N/A"

def log_event(message):
    """Write event to log file and print to console."""
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")

def get_process_info():
    """Try to get the current active process name."""
    try:
        return psutil.Process(os.getpid()).name()
    except Exception:
        return "Unknown"

class FileMonitorHandler(FileSystemEventHandler):

    def on_modified(self, event):
        if not event.is_directory:
            fname = os.path.basename(event.src_path)
            fhash = get_hash(event.src_path)
            msg = f"[MODIFIED] {event.src_path} | Hash: {fhash}"
            if fname in SENSITIVE_FILES:
                msg = f"[ALERT] Sensitive file MODIFIED: {event.src_path} | Hash: {fhash}"
            log_event(msg)

    def on_created(self, event):
        if not event.is_directory:
            fname = os.path.basename(event.src_path)
            fhash = get_hash(event.src_path)
            msg = f"[CREATED] {event.src_path} | Hash: {fhash}"
            if fname in SENSITIVE_FILES:
                msg = f"[ALERT] Sensitive file CREATED: {event.src_path} | Hash: {fhash}"
            log_event(msg)

    def on_deleted(self, event):
        if not event.is_directory:
            fname = os.path.basename(event.src_path)
            msg = f"[DELETED] {event.src_path}"
            if fname in SENSITIVE_FILES:
                msg = f"[ALERT] Sensitive file DELETED: {event.src_path}"
            log_event(msg)

    def on_moved(self, event):
        if not event.is_directory:
            fname = os.path.basename(event.src_path)
            msg = f"[MOVED] {event.src_path} → {event.dest_path}"
            if fname in SENSITIVE_FILES:
                msg = f"[ALERT] Sensitive file MOVED: {event.src_path} → {event.dest_path}"
            log_event(msg)

# ─── MAIN ─────────────────────────────────────────────
if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    log_event("[START] File monitoring started.")
    log_event(f"[INFO] Watching: {MONITORED_DIR}")
    log_event(f"[INFO] Sensitive zone: {SENSITIVE_DIR}")

    event_handler = FileMonitorHandler()
    observer = Observer()
    observer.schedule(event_handler, MONITORED_DIR, recursive=True)
    observer.schedule(event_handler, SENSITIVE_DIR, recursive=True)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        log_event("[STOP] Monitoring stopped by user.")
    observer.join()

