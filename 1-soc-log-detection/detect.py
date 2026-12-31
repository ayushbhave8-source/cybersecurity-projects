"""Alert on brute-force logons (4625 = failed, 4624 = success)."""
import csv, sys
from collections import defaultdict
from datetime import datetime, timedelta

def detect(events, threshold=5, window=timedelta(minutes=5)):
    failures, alerts, flagged = defaultdict(list), [], set()
    for e in sorted(events, key=lambda e: e["time"]):
        t, ip = datetime.fromisoformat(e["time"]), e["ip"]
        failures[ip] = [x for x in failures[ip] if t - x <= window]
        if str(e["event_id"]) == "4625":
            failures[ip].append(t)
            if len(failures[ip]) == threshold:
                alerts.append(("MEDIUM", "Brute force", ip, e["user"], e["time"]))
                flagged.add(ip)
        elif str(e["event_id"]) == "4624" and ip in flagged and len(failures[ip]) >= threshold:
            alerts.append(("HIGH", "Success after brute force", ip, e["user"], e["time"]))
    return alerts

if __name__ == "__main__":
    with open(sys.argv[1] if len(sys.argv) > 1 else "logs.csv") as f:
        for a in detect(csv.DictReader(f)):
            print(" | ".join(a))
