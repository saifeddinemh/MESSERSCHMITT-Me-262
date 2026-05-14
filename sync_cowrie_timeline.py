#!/usr/bin/env python3

import json
import sqlite3
import datetime
from pathlib import Path

DB = "/home/saifeddine/titan-soc/titan.db"
COWRIE = Path("/home/saifeddine/cowrie/var/log/cowrie/cowrie.json")

def stage_for(eventid, cmd):
    cmd = (cmd or "").lower()

    if eventid == "cowrie.session.connect":
        return "Reconnaissance"

    if eventid == "cowrie.login.failed":
        return "Credential Access"

    if eventid == "cowrie.login.success":
        return "Initial Access"

    if eventid == "cowrie.command.input":
        if any(x in cmd for x in ["wget", "curl", "chmod", "tftp", "ftp", "scp"]):
            return "Malware Delivery"
        if any(x in cmd for x in ["nc", "netcat", "/dev/tcp", "bash -i", "python -c", "python3 -c"]):
            return "Command and Control"
        return "Execution"

    if eventid == "cowrie.session.closed":
        return "Session Closed"

    return None

conn = sqlite3.connect(DB)
c = conn.cursor()

c.execute("""
CREATE TABLE IF NOT EXISTS attack_timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time TEXT,
    src_ip TEXT,
    stage TEXT,
    event TEXT,
    severity TEXT
)
""")

c.execute("""
CREATE TABLE IF NOT EXISTS timeline_seen (
    event_hash TEXT PRIMARY KEY
)
""")

inserted = 0

for line in COWRIE.read_text(errors="ignore").splitlines()[-1000:]:
    try:
        d = json.loads(line)
    except Exception:
        continue

    eventid = d.get("eventid", "")
    cmd = d.get("input", "")
    src_ip = d.get("src_ip", "unknown")
    ts = d.get("timestamp", datetime.datetime.now().isoformat())
    session = d.get("session", "")

    stage = stage_for(eventid, cmd)
    if not stage:
        continue

    event = f"{eventid} {cmd}".strip()
    event_hash = f"{ts}|{src_ip}|{session}|{eventid}|{cmd}"

    try:
        c.execute("INSERT INTO timeline_seen(event_hash) VALUES(?)", (event_hash,))
    except sqlite3.IntegrityError:
        continue

    sev = "CRITICAL" if stage in ["Malware Delivery", "Command and Control"] else "HIGH"

    c.execute("""
    INSERT INTO attack_timeline(time, src_ip, stage, event, severity)
    VALUES (?, ?, ?, ?, ?)
    """, (ts, src_ip, stage, event, sev))

    inserted += 1

conn.commit()
conn.close()

print(f"[OK] inserted timeline events: {inserted}")
