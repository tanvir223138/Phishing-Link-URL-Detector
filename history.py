# history.py
import os
import json
from datetime import datetime

HISTORY_FILE = "history.json"

def save_history(url, risk=None, score=None, scan_type=None):
    """Append URL with current timestamp, risk, score, and which scan type produced it."""
    entry = {
        "url": url,
        "timestamp": datetime.now().isoformat(),
        "risk": risk,
        "score": score,
        "scan_type": scan_type
    }
    # Read existing entries, append, write back
    entries = load_history()
    entries.append(entry)
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)

def load_history():
    """Return list of {url, timestamp}."""
    if not os.path.exists(HISTORY_FILE):
        return []
    with open(HISTORY_FILE, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return []

def clear_history():
    """Delete all history."""
    if os.path.exists(HISTORY_FILE):
        os.remove(HISTORY_FILE)