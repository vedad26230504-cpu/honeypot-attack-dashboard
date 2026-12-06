"""The summary maker: prints the notice board instead of shipping the whole filing cabinet.

Reads the big honeypot.db (~400 MB, stays on my laptop) + intel.db and saves only what the dashboard shows
into summary.db (a few MB), which is small enough for GitHub and free hosting.
"""
import json
import os
import sqlite3

import pandas as pd

CHOICES = {"Both": ("cyberlab", "my honeypot"), "University data": ("cyberlab",), "My honeypot": ("my honeypot",)}
REPLAY_VISITS = 40   # example visits kept for the replay


def run(db, sql, sources, *params):
    marks = ",".join("?" * len(sources))
    repeated = sources * sql.count("{SOURCES}")
    return pd.read_sql_query(sql.replace("{SOURCES}", marks), db, params=(*repeated, *params))


def lookup(db, sha):
    """VirusTotal answer for one fingerprint, as dashboard text."""
    if not os.path.exists("intel.db"):
        return "not checked yet", "", ""
    hit = db.execute("SELECT vt FROM lookups.intel WHERE sha256 = ?", (sha,)).fetchone()
    if not hit:
        return "not checked yet", "", ""
    vt = json.loads(hit[0])
    link = f"https://www.virustotal.com/gui/file/{sha}"
    if "error" in vt:
        return f"LOOKUP FAILED: {vt['error']}", "", link
    if not vt["found"]:
        return "never seen by VirusTotal", "", link
    return f"{vt['malicious']} / {vt['total']} say malicious", vt["family"] or "", link


def build(db, choice, src):
    tables = {}
    tables["numbers"] = run(db, """
        SELECT (SELECT COUNT(*) FROM visits WHERE source IN ({SOURCES})) AS visits,
               (SELECT COUNT(DISTINCT attacker) FROM visits WHERE source IN ({SOURCES})) AS attackers,
               (SELECT COUNT(*) FROM logins WHERE source IN ({SOURCES})) AS tries,
               (SELECT COUNT(*) FROM logins WHERE source IN ({SOURCES}) AND success = 1) AS got_in,
               (SELECT COUNT(*) FROM commands WHERE source IN ({SOURCES})) AS commands""", src)
    tables["places"] = run(db, """
        SELECT ROUND(lat, 1) AS lat, ROUND(lon, 1) AS lon, COALESCE(city, '?') AS city, country, COUNT(*) AS visits
        FROM visits WHERE source IN ({SOURCES}) AND lat IS NOT NULL GROUP BY 1, 2, 3, 4""", src)
    tables["countries"] = run(db, """
        SELECT COALESCE(country, 'Unknown') AS country, COUNT(*) AS visits FROM visits
        WHERE source IN ({SOURCES}) GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", src)
    tables["logins"] = run(db, """
        SELECT COALESCE(username, '') || ' / ' || COALESCE(password, '(key)') AS login, COUNT(*) AS tries
        FROM logins WHERE source IN ({SOURCES}) GROUP BY username, password ORDER BY tries DESC LIMIT 15""", src)
    tables["hours"] = run(db, """
        SELECT CAST(SUBSTR(time, 12, 2) AS INTEGER) AS hour, COUNT(*) AS visits
        FROM visits WHERE source IN ({SOURCES}) GROUP BY 1 ORDER BY 1""", src)
    tables["commands"] = run(db, """
        SELECT command, COUNT(*) AS times, COUNT(DISTINCT session) AS visits FROM commands
        WHERE source IN ({SOURCES}) AND command != '' GROUP BY command ORDER BY times DESC LIMIT 20""", src)

    files = run(db, """
        SELECT name, how, COUNT(*) AS times, sha256 FROM downloads
        WHERE source IN ({SOURCES}) AND how != 'written' AND sha256 IS NOT NULL
        GROUP BY sha256 ORDER BY times DESC""", src)
    rows = []
    for f in files.itertuples():
        vt_text, family, link = lookup(db, f.sha256)
        rows.append({"File": f.name, "How it arrived": f.how, "Times": f.times, "VirusTotal": vt_text,
                     "Family": family, "Fingerprint": f.sha256, "Report": link})
    tables["files"] = pd.DataFrame(rows, columns=["File", "How it arrived", "Times", "VirusTotal", "Family",
                                                  "Fingerprint", "Report"])

    for t in tables.values():
        t.insert(0, "choice", choice)
    return tables


def replay(db):
    """A handful of example visits: my own, plus university visits that brought in each kind of real file."""
    picks = pd.read_sql_query("SELECT source, session FROM visits WHERE source = 'my honeypot'", db)
    real = pd.read_sql_query("""
        SELECT 'cyberlab' AS source, MIN(session) AS session FROM downloads
        WHERE source = 'cyberlab' AND how != 'written' AND sha256 IS NOT NULL
        GROUP BY sha256 ORDER BY COUNT(*) DESC LIMIT ?""", db, params=(REPLAY_VISITS,))
    picks = pd.concat([picks, real]).drop_duplicates()

    visits, steps = [], []
    for p in picks.itertuples():
        v = pd.read_sql_query("""SELECT source, session, time,
                                        COALESCE(country, CASE source WHEN 'my honeypot' THEN 'this laptop'
                                                                       ELSE 'unknown country' END) AS place
                                 FROM visits WHERE source = ? AND session = ?""", db, params=(p.source, p.session))
        if v.empty:
            continue
        visits.append(v)
        steps.append(pd.read_sql_query("""
            SELECT ? AS source, ? AS session, time, 'login ' || CASE success WHEN 1 THEN 'OK' ELSE 'refused' END AS what,
                   COALESCE(username, '') || ' / ' || COALESCE(password, '(key)') AS detail
              FROM logins WHERE source = ? AND session = ?
            UNION ALL SELECT ?, ?, time, 'typed', command FROM commands WHERE source = ? AND session = ?
            UNION ALL SELECT ?, ?, time, 'file ' || how, COALESCE(name, '') || '  ' || COALESCE(sha256, '')
              FROM downloads WHERE source = ? AND session = ?
            ORDER BY time""", db, params=(p.source, p.session) * 6))
    visits, steps = pd.concat(visits), pd.concat(steps)
    counts = steps[steps["what"] == "typed"].groupby(["source", "session"]).size().rename("cmds")
    visits = visits.join(counts, on=["source", "session"]).fillna({"cmds": 0})
    return visits, steps


if __name__ == "__main__":
    db = sqlite3.connect("honeypot.db")
    if os.path.exists("intel.db"):
        db.execute("ATTACH DATABASE 'intel.db' AS lookups")
    out_tables = {}
    for choice, src in CHOICES.items():
        for name, table in build(db, choice, src).items():
            out_tables.setdefault(name, []).append(table)
    out_tables["replay_visits"], out_tables["replay_steps"] = (lambda v, s: ([v], [s]))(*replay(db))

    if os.path.exists("summary.db"):
        os.remove("summary.db")
    out = sqlite3.connect("summary.db")
    for name, parts in out_tables.items():
        pd.concat(parts).to_sql(name, out, index=False)
        print(f"{name:<14} {sum(len(p) for p in parts):>6} rows")
    out.execute("VACUUM")
    out.close()
    print(f"summary.db: {os.path.getsize('summary.db') / 1e6:.1f} MB")
