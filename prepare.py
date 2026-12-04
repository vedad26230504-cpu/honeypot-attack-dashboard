"""The sorter: reads raw Cowrie recordings once and files the useful parts into a small SQLite database.

Two kinds of input:
  - the CyberLab dataset: one .json.gz per day, a JSON list of {session_id: [events]}
  - our own Cowrie recordings: one JSON event per line (cowrie.json, cowrie.json.YYYY-MM-DD)
"""
import glob
import gzip
import json
import os
import sqlite3
import sys
from datetime import datetime

DB = "honeypot.db"

SCHEMA = """
CREATE TABLE visits    (source TEXT, session TEXT, attacker TEXT, time TEXT, country TEXT, city TEXT,
                        lat REAL, lon REAL, client TEXT, seconds REAL);
CREATE TABLE logins    (source TEXT, session TEXT, time TEXT, username TEXT, password TEXT, success INTEGER);
CREATE TABLE commands  (source TEXT, session TEXT, time TEXT, command TEXT);
CREATE TABLE downloads (source TEXT, session TEXT, time TEXT, how TEXT, name TEXT, url TEXT, sha256 TEXT);
"""


def clean(value):
    # the CyberLab files write missing values as the text "None"
    return None if value in (None, "None", "") else value


def file_events(events, source, rows):
    """Sort one visit's events into the four drawers."""
    visit = {}
    for e in events:
        kind, sid, t = e["eventid"], e["session_id"], e["timestamp"]
        if kind == "cowrie.session.connect":
            geo = e.get("geolocation_data") or {}
            # CyberLab replaced attacker IPs with a scrambled ID; our own log has the real (local) IP
            visit.update(session=sid, attacker=clean(e.get("src_ip_identifier")) or clean(e.get("src_ip")),
                         time=t, country=geo.get("country_name"), city=geo.get("city_name"),
                         lat=geo.get("latitude"), lon=geo.get("longitude"))
        elif kind == "cowrie.client.version":
            visit["client"] = clean(e.get("ssh_client_version")) or clean(e.get("version"))
        elif kind == "cowrie.session.closed":
            visit["seconds"] = clean(e.get("duration"))
            visit["closed"] = t
        elif kind in ("cowrie.login.success", "cowrie.login.failed"):
            rows["logins"].append((source, sid, t, clean(e.get("username")), clean(e.get("password")),
                                   int(kind.endswith("success"))))
        elif kind == "cowrie.command.input":
            # our log stores it in "input", CyberLab only in "message" as "CMD: ..."
            cmd = clean(e.get("input")) or (e.get("message") or "").removeprefix("CMD: ")
            rows["commands"].append((source, sid, t, cmd))
        elif kind in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            # three ways a file can arrive: fetched from a link (wget/curl), pushed in directly (SFTP/SCP),
            # or written by a command like  echo "1" > /tmp/x  (Cowrie saves that as a "download" too)
            if kind.endswith("upload"):
                how, name = "uploaded", clean(e.get("filename"))
            elif clean(e.get("url")):
                how, name = "link", e["url"].rstrip("/").rsplit("/", 1)[-1]
            else:
                how, name = "written", clean(e.get("destfile"))
            rows["downloads"].append((source, sid, t, how, name, clean(e.get("url")), clean(e.get("shasum"))))
    if visit.get("session"):
        secs = visit.get("seconds")
        if secs is None and visit.get("closed"):
            # newer Cowrie versions don't log the duration: work it out from knock time to leaving time
            secs = (datetime.fromisoformat(visit["closed"]) - datetime.fromisoformat(visit["time"])).total_seconds()
        rows["visits"].append((source, visit["session"], visit.get("attacker"), visit["time"],
                               visit.get("country"), visit.get("city"), visit.get("lat"), visit.get("lon"),
                               visit.get("client"), float(secs) if secs is not None else None))


def save(db, rows):
    for table, items in rows.items():
        if items:
            marks = ",".join("?" * len(items[0]))
            db.executemany(f"INSERT INTO {table} VALUES ({marks})", items)
        items.clear()
    db.commit()


def read_cyberlab(db, folder):
    rows = {"visits": [], "logins": [], "commands": [], "downloads": []}
    for path in sorted(glob.glob(os.path.join(folder, "*.json.gz"))):
        with gzip.open(path) as f:
            day = json.load(f)
        for block in day:
            for events in block.values():
                file_events(events, "cyberlab", rows)
        del day
        save(db, rows)
        print(f"  sorted {os.path.basename(path)}")


def read_own(db, folder):
    rows = {"visits": [], "logins": [], "commands": [], "downloads": []}
    by_session = {}
    for path in sorted(glob.glob(os.path.join(folder, "cowrie.json*"))):
        with open(path) as f:
            for line in f:
                if line.strip():
                    e = json.loads(line)
                    by_session.setdefault(e["session"], []).append({**e, "session_id": e["session"]})
    for events in by_session.values():
        file_events(events, "my honeypot", rows)
    save(db, rows)
    print(f"  sorted {len(by_session)} visit(s) from my own honeypot")


if __name__ == "__main__":
    cyberlab = sys.argv[1] if len(sys.argv) > 1 else "data/cyberlab"
    own = sys.argv[2] if len(sys.argv) > 2 else "my_recording/cowrie"
    if os.path.exists(DB):
        os.remove(DB)   # always rebuild from scratch, so running it twice never doubles the numbers
    db = sqlite3.connect(DB)
    db.executescript(SCHEMA)
    read_own(db, own)
    read_cyberlab(db, cyberlab)
    for table in ("visits", "logins", "commands", "downloads"):
        db.execute(f"CREATE INDEX idx_{table} ON {table}(source, session)")
        print(f"{table:<10} {db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]:>10,} rows")
    db.commit()
