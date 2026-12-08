"""The dashboard (notice board): reads only the small summary.db, so it runs anywhere, including free hosting.

Build summary.db with:  prepare.py -> check_files.py -> summarize.py
"""
import os
import sqlite3

import pandas as pd
import pydeck as pdk
import streamlit as st

st.set_page_config(page_title="Honeypot dashboard", page_icon="🍯", layout="wide")
HERE = os.path.dirname(os.path.abspath(__file__))
SUMMARY = os.path.join(HERE, "summary.db")


@st.cache_data
def table(name, choice=None):
    with sqlite3.connect(SUMMARY) as db:
        if choice is None:
            return pd.read_sql_query(f"SELECT * FROM {name}", db)
        return pd.read_sql_query(f"SELECT * FROM {name} WHERE choice = ?", db, params=(choice,)).drop(columns="choice")


if not os.path.exists(SUMMARY):
    st.error("No summary.db yet. Run  python prepare.py,  python check_files.py,  python summarize.py  first.")
    st.stop()

# ---------- header ----------
st.title("🍯 Honeypot dashboard")
st.caption("Fake SSH servers (Cowrie) that let attackers in and record everything they do. "
           "University data: [CyberLab honeynet dataset](https://zenodo.org/records/3687527), ~50 honeypots, "
           "18–24 Nov 2019, CC BY 4.0. My honeypot: my own Cowrie in Docker, reachable only from my laptop.")
choice = st.radio("Data", ["Both", "University data", "My honeypot"], horizontal=True, label_visibility="collapsed")

# ---------- 1. big numbers ----------
n = table("numbers", choice).iloc[0]
c = st.columns(5)
c[0].metric("Break-in visits", f"{n.visits:,}")
c[1].metric("Different attacking machines", f"{n.attackers:,}")
c[2].metric("Password guesses", f"{n.tries:,}")
c[3].metric("Guesses that got in", f"{n.got_in:,}",
            help="Cowrie accepts most passwords for root on purpose, to lure attackers inside.")
c[4].metric("Commands typed inside", f"{n.commands:,}")

# ---------- 2. map ----------
st.subheader("🗺️ Where the attacks came from")
places = table("places", choice)
if places.empty:
    st.info("No locations: my own honeypot is only reachable from this laptop, which has no map position.")
else:
    places["radius"] = places["visits"].clip(lower=1) ** 0.5 * 4000
    st.pydeck_chart(pdk.Deck(
        map_style=None,
        initial_view_state=pdk.ViewState(latitude=25, longitude=20, zoom=0.8),
        layers=[pdk.Layer("ScatterplotLayer", places, get_position="[lon, lat]", get_radius="radius",
                          radius_min_pixels=2, radius_max_pixels=40, get_fill_color=[230, 80, 60, 150],
                          pickable=True)],
        tooltip={"text": "{city}, {country}\n{visits} visits"}))
    st.bar_chart(table("countries", choice), x="country", y="visits", horizontal=True, sort="-visits", height=320)
    st.caption("A country is where the attacking computer is, not the person: attackers often use "
               "hacked machines in other countries. Attacker IPs in the university data are scrambled for privacy.")

# ---------- 3. passwords + 4. hours ----------
left, right = st.columns(2)
with left:
    st.subheader("🔑 Most-tried logins")
    st.bar_chart(table("logins", choice), x="login", y="tries", horizontal=True, sort="-tries", height=420)
with right:
    st.subheader("🕐 Visits by hour (UTC)")
    st.bar_chart(table("hours", choice), x="hour", y="visits", height=420)

# ---------- 5. commands ----------
st.subheader("⌨️ What attackers typed once inside")
st.dataframe(table("commands", choice), hide_index=True, width="stretch")
st.caption("The same scouting commands (CPU, memory, uname) thousands of times in the same order = one "
           "automated bot checking whether the machine is worth using for crypto-mining.")

# ---------- 6. files ----------
st.subheader("🦠 Files attackers brought in")
files = table("files", choice)
files["Fingerprint"] = files["Fingerprint"].str[:16] + "…"
st.dataframe(files, hide_index=True, width="stretch",
             column_config={"Report": st.column_config.LinkColumn(display_text="open")})
st.caption("Only the fingerprint (SHA-256) was sent to VirusTotal, never a file. 0 / 74 does not mean safe: "
           "dota.tar.gz is a zipped crypto-mining kit that most engines miss, and every small change gives it a "
           "new fingerprint. 'Written' files (the bots' own marker notes) are hidden.")

# ---------- 7. replay ----------
st.subheader("🎥 Replay a visit")
visits = table("replay_visits")
wanted = {"Both": ("cyberlab", "my honeypot"), "University data": ("cyberlab",), "My honeypot": ("my honeypot",)}
visits = visits[visits["source"].isin(wanted[choice])].sort_values(["source", "time"], ascending=[False, True])
if visits.empty:
    st.info("No visits to replay for this selection.")
else:
    labels = [f"{r.source} · {r.time[:19].replace('T', ' ')} · {r.place} · {int(r.cmds)} commands"
              for r in visits.itertuples()]
    pick = st.selectbox("Visit", range(len(labels)), format_func=lambda i: labels[i])
    chosen = visits.iloc[pick]
    steps = table("replay_steps")
    steps = steps[(steps["source"] == chosen["source"]) & (steps["session"] == chosen["session"])]
    steps = steps[["time", "what", "detail"]].assign(time=steps["time"].str[11:19])
    st.dataframe(steps, hide_index=True, width="stretch", height=420)
    st.caption("A sample of visits: my own, plus one university visit for each real file. Times in UTC. "
               "Nothing here ever really ran: the honeypot only pretends.")
