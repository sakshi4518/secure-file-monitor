import hashlib
import os
import time

LOG_FILE = os.path.expanduser("~/secure_file_monitor/logs/integrity_log.txt")

def get_hash(filepath):
    """Calculate SHA256 hash of a file."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            sha256.update(f.read())
        return sha256.hexdigest()
    except FileNotFoundError:
        return None

def log_result(message):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")

def check_integrity(filepath, original_hash):
    """Compare current file hash against original."""
    current_hash = get_hash(filepath)
    if current_hash is None:
        log_result(f"[ERROR] File not found: {filepath}")
        return
    if current_hash == original_hash:
        log_result(f"[OK] Integrity verified: {filepath}")
    else:
        log_result(f"[TAMPERED] Hash mismatch detected: {filepath}")
        log_result(f"  Expected : {original_hash}")
        log_result(f"  Got      : {current_hash}")

# ─── MAIN ─────────────────────────────────────────────
if __name__ == "__main__":
    target = os.path.expanduser("~/secure_file_monitor/sensitive_zone/secret.txt")

    print("\n--- Integrity Check Tool ---\n")

    # Step 1: Capture original hash
    original = get_hash(target)
    log_result(f"[BASELINE] Hash captured for: {target}")
    log_result(f"[BASELINE] Hash: {original}")

    # Step 2: Simulate tampering
    input("\nNow tamper with the file, then press ENTER to check integrity...\n")

    # Step 3: Check integrity
    check_integrity(target, original)
