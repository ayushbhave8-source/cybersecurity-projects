"""Create sample Windows logon events (synthetic data)."""
import csv, random
from datetime import datetime, timedelta

random.seed(7)
start = datetime(2026, 1, 1, 9, 0)
rows = [(start + timedelta(minutes=i), 4624 if random.random() > .1 else 4625,
         random.choice(["asha", "ravi", "neha"]), f"192.168.1.{random.randint(10, 20)}")
        for i in range(100)]
# Simulated brute force: 8 failures, then a success
rows += [(start + timedelta(minutes=30, seconds=10 * i), 4625, "admin", "203.0.113.50") for i in range(8)]
rows.append((start + timedelta(minutes=32), 4624, "admin", "203.0.113.50"))

with open("logs.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["time", "event_id", "user", "ip"])
    w.writerows((t.isoformat(), e, u, ip) for t, e, u, ip in sorted(rows))
