#!/usr/bin/env python3
"""Build Investigation's evidence files from the identity provider's sign-in log.

Usage: python3 make_investigation_csvs.py <repo root>

Writes data/users.csv (the directory: role, usual country, registered devices) and
data/auth_events.csv (30 days of authentication events across systems). Both are
derived from data/login_history.csv, so every agent sees one consistent world:
the devices and countries in the directory match the devices and countries in the
sign-in log. Output is byte-for-byte reproducible. All data is synthetic.
"""
import csv
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

repo = Path(sys.argv[1])
SNAPSHOT = datetime(2026, 9, 17, 3, 0, tzinfo=timezone.utc)   # when the feeds were exported
ROLES = [("Financial Analyst", "Finance"), ("Site Reliability Engineer", "Platform"),
         ("Account Executive", "Sales"), ("HR Partner", "People"),
         ("Software Engineer", "Engineering"), ("Support Specialist", "Support")]
SYSTEMS = ["vpn", "email", "erp"]
VPN_EGRESS = "192.0.2.10"                    # the corporate VPN's shared exit address: a graph hub (Ch 8)
ADMINS = {"userid131"}                       # protected accounts: Remediation may never touch them (Ch 8)

rows = list(csv.DictReader(open(repo / "data" / "login_history.csv", newline="")))
by_user = defaultdict(list)
for r in rows:
    by_user[r["user_id"]].append(r)

def when(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

users, events = [], []
rng = random.Random(20260917)
for n, user_id in enumerate(sorted(by_user)):
    mine = by_user[user_id]
    managed = [r for r in mine if r["device_managed"] == "true" and r["new_device"] == "false"]
    devices = sorted({r["device_id"] for r in managed})
    if managed:
        usual = Counter(r["country_code"] for r in managed).most_common(1)[0][0]
        home_ip = Counter(r["source_ip"] for r in managed).most_common(1)[0][0]
    else:                                              # only seen under attack: the directory still knows them
        devices = [f"laptop-0{user_id[-3:]}"]
        usual = ["US", "GB", "IN", "ZA"][n % 4]
        home_ip = f"192.0.2.{100 + n}"
    role, dept = ROLES[n % len(ROLES)]
    if user_id in ADMINS:
        role, dept = "IT Administrator", "IT"
    users.append({"user_id": user_id, "role": role, "department": dept, "usual_country": usual,
                  "devices": ";".join(devices), "account_type": "admin" if user_id in ADMINS else "user"})

    for r in mine:                                     # the portal sign-ins themselves
        events.append({"user_id": user_id, "days_ago": (SNAPSHOT - when(r["timestamp"])).days,
                       "system": "corporate_portal", "device_id": r["device_id"],
                       "result": "SUCCESS" if r["outcome"] == "SUCCESS" else "FAIL",
                       "country": r["country_code"], "source_ip": r["source_ip"]})
    if devices:                                        # routine work on registered devices
        for _ in range(rng.randint(4, 8)):
            system = rng.choice(SYSTEMS)
            events.append({"user_id": user_id, "days_ago": rng.randint(0, 29),
                           "system": system, "device_id": rng.choice(devices),
                           "result": "SUCCESS", "country": usual,
                           "source_ip": VPN_EGRESS if system == "vpn" else home_ip})

events.sort(key=lambda e: (e["user_id"], -e["days_ago"], e["system"], e["device_id"]))
for i, e in enumerate(events, start=1):
    e["event_id"] = f"EV-{i:04d}"

def write(path: Path, header: list[str], records: list[dict]) -> None:
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=header, lineterminator="\n")
        w.writeheader()
        w.writerows(records)

write(repo / "data" / "users.csv", ["user_id", "role", "department", "usual_country", "devices", "account_type"], users)
write(repo / "data" / "auth_events.csv",
      ["event_id", "user_id", "days_ago", "system", "device_id", "result", "country", "source_ip"], events)
print(f"users.csv: {len(users)} users | auth_events.csv: {len(events)} events")
