# Copied from my Unboxed project (unboxed-malware-triage/intel.py): asks VirusTotal + MalwareBazaar about a hash.

import os

import requests

VT_URL = "https://www.virustotal.com/api/v3/files/"
MB_URL = "https://mb-api.abuse.ch/api/v1/"
ENV_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")


def load_keys():
    """Read KEY=value lines from .env (kept out of git)."""
    keys = {}
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE) as f:
            for line in f:
                if "=" in line and not line.strip().startswith("#"):
                    name, value = line.split("=", 1)
                    keys[name.strip()] = value.strip()
    # real environment variables win over the file
    for name in ("VT_API_KEY", "MB_API_KEY"):
        if os.environ.get(name):
            keys[name] = os.environ[name]
    return keys


def vt_lookup(sha256, api_key):
    """Ask VirusTotal what ~70 antivirus engines think of this hash. Only the hash is sent."""
    if not api_key:
        return {"error": "No VirusTotal key (VT_API_KEY in .env)"}
    try:
        r = requests.get(VT_URL + sha256, headers={"x-apikey": api_key}, timeout=30)
    except requests.RequestException as e:
        return {"error": f"Could not reach VirusTotal: {e}"}

    if r.status_code == 404:
        return {"found": False}
    if r.status_code == 401:
        return {"error": "VirusTotal rejected the API key"}
    if r.status_code == 429:
        return {"error": "VirusTotal rate limit hit (free key: 4 per minute, 500 per day)"}
    if r.status_code != 200:
        return {"error": f"VirusTotal answered HTTP {r.status_code}"}

    a = r.json()["data"]["attributes"]
    stats = a.get("last_analysis_stats", {})
    family = (a.get("popular_threat_classification") or {}).get("suggested_threat_label")
    return {
        "found": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "total": sum(stats.values()),
        "family": family,
        "name": a.get("meaningful_name"),
        "first_seen": a.get("first_submission_date"),
        "tags": a.get("tags", []),
        "link": f"https://www.virustotal.com/gui/file/{sha256}",
    }


def mb_lookup(sha256, api_key):
    """Ask MalwareBazaar if this exact file is a known malware sample. Only the hash is sent."""
    if not api_key:
        return {"error": "No MalwareBazaar key (MB_API_KEY in .env)"}
    try:
        r = requests.post(MB_URL, data={"query": "get_info", "hash": sha256},
                          headers={"Auth-Key": api_key}, timeout=30)
    except requests.RequestException as e:
        return {"error": f"Could not reach MalwareBazaar: {e}"}

    if r.status_code in (401, 403):
        return {"error": "MalwareBazaar rejected the API key"}
    if r.status_code != 200:
        return {"error": f"MalwareBazaar answered HTTP {r.status_code}"}

    body = r.json()
    status = body.get("query_status")
    if status == "hash_not_found":
        return {"found": False}
    if status != "ok":
        return {"error": f"MalwareBazaar said: {status}"}

    s = body["data"][0]
    return {
        "found": True,
        "family": s.get("signature"),
        "file_type": s.get("file_type"),
        "first_seen": s.get("first_seen"),
        "tags": s.get("tags") or [],
        "link": f"https://bazaar.abuse.ch/sample/{sha256}/",
    }


def lookup_all(sha256):
    keys = load_keys()
    return {
        "virustotal": vt_lookup(sha256, keys.get("VT_API_KEY")),
        "malwarebazaar": mb_lookup(sha256, keys.get("MB_API_KEY")),
    }
