
import os
import time
import shutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# ─── CONFIG ───────────────────────────────────────────
SENSITIVE_FILES   = ["secret.txt", "employees.csv"]
ALLOWED_PATHS     = [
    os.path.expanduser("~/secure_file_monitor/sensitive_zone"),
    os.path.expanduser("~/secure_file_monitor/monitored_zone"),
]
UNAUTHORIZED_DIRS = [
    os.path.expanduser("~/Desktop"),
    os.path.expanduser("~/Downloads"),
    "/tmp",
]
LOG_FILE = os.path.expanduser("~/secure_file_monitor/logs/movement_alerts.log")
WATCH_DIR = os.path.expanduser("~/secure_file_monitor")
# ──────────────────────────────────────────────────────

def log_alert(message):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")

def is_unauthorized(path):
    """Check if destination is an unauthorized location."""
    for bad_dir in UNAUTHORIZED_DIRS:
        if path.startswith(bad_dir):
            return True
    return False

class MovementHandler(FileSystemEventHandler):

    def on_moved(self, event):
        if event.is_directory:
            return
        fname = os.path.basename(event.src_path)
        dest  = event.dest_path

        if fname in SENSITIVE_FILES:
            if is_unauthorized(dest):
                log_alert(f"[CRITICAL] Unauthorized move detected!")
                log_alert(f"  File      : {fname}")
                log_alert(f"  From      : {event.src_path}")
                log_alert(f"  To        : {dest}")
                log_alert(f"  STATUS    : POLICY VIOLATION")
            else:
                log_alert(f"[INFO] Sensitive file moved to allowed path: {dest}")

    def on_created(self, event):
        if event.is_directory:
            return
        fname = os.path.basename(event.src_path)
        dest  = event.src_path

        if fname in SENSITIVE_FILES and is_unauthorized(dest):
            log_alert(f"[CRITICAL] Sensitive file appeared in unauthorized location!")
            log_alert(f"  File   : {fname}")
            log_alert(f"  Location: {dest}")

# ─── MAIN ─────────────────────────────────────────────
if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    log_alert("[START] Movement detector started.")
    log_alert(f"[INFO] Watching: {WATCH_DIR}")
    log_alert(f"[INFO] Sensitive files: {SENSITIVE_FILES}")
    log_alert(f"[INFO] Unauthorized zones: {UNAUTHORIZED_DIRS}")

    event_handler = MovementHandler()
    observer = Observer()
    observer.schedule(event_handler, WATCH_DIR, recursive=True)

    
    for unauth_dir in UNAUTHORIZED_DIRS:
        if os.path.exists(unauth_dir):
            observer.schedule(event_handler, unauth_dir, recursive=False)
            log_alert(f"[INFO] Also watching unauthorized zone: {unauth_dir}")

    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        log_alert("[STOP] Movement detector stopped.")   
   
    observer.join()
