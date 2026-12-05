"""The fingerprint checker: asks VirusTotal + MalwareBazaar about every real file attackers brought in.

Only the SHA-256 fingerprint is sent, never a file. Answers are kept in intel.db, a separate file from
honeypot.db, so rebuilding the drawers never throws away lookups we already paid for out of the
VirusTotal free limit (4 per minute, 500 per day).
"""
import json
import sqlite3
import time
from datetime import datetime, timezone

from intel import load_keys, mb_lookup, vt_lookup

VT_PAUSE = 16   # seconds between VirusTotal questions: 60 / 4 = 15, plus a little margin

SCHEMA = """CREATE TABLE IF NOT EXISTS intel (
    sha256 TEXT PRIMARY KEY, checked TEXT, vt TEXT, mb TEXT, failed INTEGER)"""


def files_to_check(db):
    # "written" files are the robots' own notes (echo "1" > /tmp/x), not malware: skip them
    return db.execute("""
        SELECT sha256, GROUP_CONCAT(DISTINCT name), COUNT(*) AS times
        FROM downloads WHERE how != 'written' AND sha256 IS NOT NULL
        GROUP BY sha256 ORDER BY times DESC""").fetchall()


def main():
    keys = load_keys()
    db = sqlite3.connect("honeypot.db")
    cache = sqlite3.connect("intel.db")
    cache.execute(SCHEMA)

    todo = []
    for sha, names, times in files_to_check(db):
        row = cache.execute("SELECT failed FROM intel WHERE sha256 = ?", (sha,)).fetchone()
        if row is None or row[0]:   # never asked, or the last try failed -> ask (again)
            todo.append((sha, names, times))
    print(f"{len(todo)} file(s) to look up, about {len(todo) * VT_PAUSE // 60 + 1} minute(s)")

    failures = 0
    for i, (sha, names, times) in enumerate(todo, 1):
        vt = vt_lookup(sha, keys.get("VT_API_KEY"))
        mb = mb_lookup(sha, keys.get("MB_API_KEY"))
        failed = int("error" in vt or "error" in mb)
        failures += failed
        cache.execute("INSERT OR REPLACE INTO intel VALUES (?, ?, ?, ?, ?)",
                      (sha, datetime.now(timezone.utc).isoformat(timespec="seconds"),
                       json.dumps(vt), json.dumps(mb), failed))
        cache.commit()

        if "error" in vt:
            verdict = f"VT LOOKUP FAILED: {vt['error']}"
        elif vt["found"]:
            verdict = f"VT {vt['malicious']}/{vt['total']} {vt['family'] or ''}"
        else:
            verdict = "VT never seen"
        mb_text = f"MB FAILED: {mb['error']}" if "error" in mb else \
                  f"MB {mb['family'] or 'known'}" if mb["found"] else "MB not known"
        print(f"[{i}/{len(todo)}] {names[:30]:<30} x{times:<5} {verdict} | {mb_text}")

        if "error" in vt and "rate limit" in vt["error"]:
            print("Stopping: VirusTotal daily/minute limit reached. Run again later; finished ones are kept.")
            break
        if i < len(todo):
            time.sleep(VT_PAUSE)

    if failures:
        print(f"\n!! {failures} lookup(s) FAILED - they are marked as failed, not clean. Run again to retry them.")


if __name__ == "__main__":
    main()
