# Honeypot dashboard

A fake SSH server lets attackers in and records everything they do. This project runs one, then turns
**5.5 million real attack events** into a dashboard: where attackers come from, which passwords they guess,
what they type once inside, and which malware they try to install.

![Overview](docs/overview.png)

## What's inside

| Part | File | What it does |
|---|---|---|
| Honeypot | Docker + [Cowrie](https://github.com/cowrie/cowrie) | Fake SSH server that accepts logins and records every keystroke and file |
| Sorter | `prepare.py` | Reads the raw Cowrie logs once and files them into SQLite: visits, logins, commands, files |
| Checker | `check_files.py`, `intel.py` | Looks up every file attackers brought in on VirusTotal + MalwareBazaar (hash only), cached, rate-limit aware |
| Summary | `summarize.py` | Shrinks the 400 MB database to a 0.4 MB `summary.db` holding only what the dashboard shows |
| Dashboard | `app.py` | Streamlit: map, top logins, attack hours, top commands, malware table, visit replay |

## Data

- **University data:** [CyberLab honeynet dataset](https://zenodo.org/records/3687527) (University of Ljubljana,
  CC BY 4.0): ~50 Cowrie honeypots in the EU and US. This project uses one week, 18–24 Nov 2019.
  Attacker IPs are pseudonymised by the dataset authors; country and city are kept.
- **My honeypot:** my own Cowrie in Docker, bound to `127.0.0.1` only, which I attacked myself to test the pipeline.

## Findings (18–24 Nov 2019)

- **742,618 break-in visits** from 10,579 machines, about one per second. 1.6 million wrong passwords.
- **`root / admin` was tried 191,308 times.** Bots try factory defaults for routers and cameras first
  (`admin / aerohive`, `root / ipcam_rt5350`).
- After logging in, one bot ran the **same ~12 scouting commands ~11,700 times** (CPU, memory, `uname`),
  checking whether the machine was worth using for crypto-mining.
- Only **40 distinct real files** were brought in. 18,000+ other "downloads" were the bots' own marker notes
  (`echo "1" > /var/tmp/.systemcache…`), which I filter out.
- **`fbot.x86_64`** (15 variants): flagged by 16–44 of ~75 VirusTotal engines (Mirai/Gafgyt family).
- **`dota.tar.gz`** (14 variants, 6,023 uploads), a crypto-mining kit: **most engines flagged 0–10 of ~74,
  and some variants were never seen by VirusTotal.** The honeypot still caught it from the attackers'
  behaviour (password change → scouting → upload).

![Files](docs/files.png)
![Replay](docs/replay.png)

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/streamlit run app.py          # uses the included summary.db
```

Rebuild everything from raw data:

```bash
# 1. honeypot (optional): reachable only from this machine
docker run -d --name cowrie -p 127.0.0.1:2222:2222 -v cowrie-var:/cowrie/cowrie-git/var cowrie/cowrie:latest
docker cp cowrie:/cowrie/cowrie-git/var/log/cowrie/ my_recording/

# 2. dataset: put cyberlab_2019-11-*.json.gz files from Zenodo into data/cyberlab/
.venv/bin/python prepare.py             # -> honeypot.db (~400 MB, not in git)
.venv/bin/python check_files.py         # needs VT_API_KEY / MB_API_KEY in .env -> intel.db
.venv/bin/python summarize.py           # -> summary.db (0.4 MB)
```

## Safety

- The honeypot only listens on `127.0.0.1`, so nothing outside this laptop can reach it.
- Nothing attackers "ran" ever executed: Cowrie only pretends. Only SHA-256 hashes are sent to VirusTotal.
- Never type a real password into a honeypot: it stores every login in plain text.

## Limitations

- The data is from 2019. Attack styles are similar today, but specific files and IPs are not current.
- A country is where the attacking machine is, not the person behind it.
- The replay shows a sample of visits (mine, plus one per real file), not all 742,000.
