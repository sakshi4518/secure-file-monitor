
# Secure File Transfer Monitoring System

A Python-based file monitoring toolkit built on Kali Linux for detecting unauthorized file transfers, integrity violations, and suspicious file movements.

## Tools Included

| Script | Purpose |
|--------|---------|
| monitor.py | Real-time file event monitoring |
| integrity_check.py | SHA256 hash tamper detection |
| movement_detector.py | Unauthorized movement alerts |
| alert_summary.py | Unified alert log viewer |
| generate_report.py | Audit report generator |

## How to Run

```bash
# Monitor file events
python3 monitor.py

# Check file integrity
python3 integrity_check.py

# Detect unauthorized movements
python3 movement_detector.py

# Generate alert summary
python3 alert_summary.py

# Generate final audit report
python3 generate_report.py
```

## Project Structure
secure_file_monitor/
├── monitor.py
├── integrity_check.py
├── movement_detector.py
├── alert_summary.py
├── generate_report.py
├── logs/
│   ├── file_events.log
│   ├── integrity_log.txt
│   └── movement_alerts.log
├── reports/
│   ├── alert_summary.txt
│   └── audit_report.md
├── sensitive_zone/
└── monitored_zone/

## Skills Demonstrated
- File system monitoring
- SHA256 integrity verification
- Data Loss Prevention (DLP)
- Unauthorized access detection
- Audit logging & reporting

## Tools & Libraries
- Python 3
- watchdog
- hashlib
- psutil
