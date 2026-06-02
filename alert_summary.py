
import os
from collections import Counter

# ─── CONFIG ───────────────────────────────────────────
LOGS = {
    "File Monitor"        : os.path.expanduser("~/secure_file_monitor/logs/file_events.log"),
    "Integrity Checker"   : os.path.expanduser("~/secure_file_monitor/logs/integrity_log.txt"),
    "Movement Detector"   : os.path.expanduser("~/secure_file_monitor/logs/movement_alerts.log"),
}
REPORT_FILE = os.path.expanduser("~/secure_file_monitor/reports/alert_summary.txt")
# ──────────────────────────────────────────────────────

KEYWORDS = ["ALERT", "CRITICAL", "TAMPERED", "MODIFIED", "DELETED", "MOVED", "CREATED"]

def parse_log(filepath):
    """Read log file and return list of lines."""
    try:
        with open(filepath, "r") as f:
            return f.readlines()
    except FileNotFoundError:
        return []

def count_events(lines):
    """Count occurrences of each keyword in lines."""
    counts = Counter()
    for line in lines:
        for kw in KEYWORDS:
            if f"[{kw}]" in line:
                counts[kw] += 1
    return counts

def print_section(title):
    print(f"\n{'='*55}")
    print(f"  {title}")
    print(f"{'='*55}")

def generate_summary():
    os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)
    output = []

    header = """
╔══════════════════════════════════════════════════════╗
║       SECURE FILE MONITOR — ALERT SUMMARY            ║
╚══════════════════════════════════════════════════════╝
"""
    print(header)
    output.append(header)

    total_alerts    = 0
    total_critical  = 0
    total_tampered  = 0

    for source, filepath in LOGS.items():
        lines = parse_log(filepath)
        counts = count_events(lines)

        section = f"\n[ {source} ] — {filepath}"
        print_section(source)
        output.append(section + "\n")

        if not lines:
            msg = "  No logs found.\n"
            print(msg)
            output.append(msg)
            continue

        print(f"  Total log entries : {len(lines)}")
        output.append(f"  Total log entries : {len(lines)}\n")

        for kw in KEYWORDS:
            if counts[kw] > 0:
                line = f"  [{kw}] events    : {counts[kw]}"
                print(line)
                output.append(line + "\n")

        # Collect critical lines
        critical_lines = [l.strip() for l in lines if any(f"[{k}]" in l for k in ["ALERT", "CRITICAL", "TAMPERED"])]
        if critical_lines:
            print(f"\n  ⚠ High Priority Events:")
            output.append(f"\n  High Priority Events:\n")
            for cl in critical_lines[:5]:  # show max 5
                print(f"    → {cl}")
                output.append(f"    → {cl}\n")

        total_alerts   += counts["ALERT"] + counts["CRITICAL"]
        total_critical += counts["CRITICAL"]
        total_tampered += counts["TAMPERED"]

    # Final summary
    final = f"""
{'='*55}
  OVERALL SUMMARY
{'='*55}
  Total Alerts & Critical Events : {total_alerts}
  Total Critical (Unauthorized)  : {total_critical}
  Total Tampered Files Detected  : {total_tampered}
{'='*55}
"""
    print(final)
    output.append(final)

    # Save to file
    with open(REPORT_FILE, "w") as f:
        f.writelines(output)

    print(f"\n  Report saved to: {REPORT_FILE}\n")

# ─── MAIN ─────────────────────────────────────────────
if __name__ == "__main__":
    generate_summary()


