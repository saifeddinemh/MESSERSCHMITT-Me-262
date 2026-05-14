#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════╗
# ║          TITAN SOC — DASHBOARD v2.0                  ║
# ║  Real-time Streamlit UI powered by Suricata          ║
# ╚══════════════════════════════════════════════════════╝

import streamlit as st
import pandas as pd
import sqlite3
import json
import subprocess
import datetime
import time
import os
from pathlib import Path
import folium
from streamlit_folium import st_folium
import threading
from streamlit_autorefresh import st_autorefresh
from config import *

# ── Page config ─────────────────────────────────────────
st.set_page_config(
    page_title="TITAN SOC",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ── CSS ─────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@700;900&family=Rajdhani:wght@400;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Rajdhani', sans-serif !important;
    background: #020810 !important;
    color: #c8dff0 !important;
}
.stApp { background: #020810; }

section[data-testid="stSidebar"] {
    background: #030c18 !important;
    border-right: 1px solid #0e2235 !important;
}

.titan-header {
    background: linear-gradient(135deg, #020810, #041428);
    border: 1px solid #00d4ff33;
    border-top: 3px solid #00d4ff;
    border-radius: 8px;
    padding: 20px 32px;
    margin-bottom: 20px;
    position: relative;
    overflow: hidden;
}
.titan-header::after {
    content: '';
    position: absolute;
    top: 0; left: -100%;
    width: 60%;
    height: 2px;
    background: linear-gradient(90deg, transparent, #00d4ff, transparent);
    animation: scan 4s ease-in-out infinite;
}
@keyframes scan { to { left: 150%; } }

.titan-title {
    font-family: 'Orbitron', monospace !important;
    font-size: 26px;
    font-weight: 900;
    color: #00d4ff;
    text-shadow: 0 0 30px #00d4ff66;
    letter-spacing: 6px;
    margin: 0;
}
.titan-sub {
    font-family: 'Share Tech Mono', monospace !important;
    color: #3a8faa;
    font-size: 11px;
    letter-spacing: 3px;
    margin-top: 6px;
}

.kpi-card {
    background: #040f1e;
    border: 1px solid #0e2235;
    border-radius: 8px;
    padding: 16px;
    text-align: center;
    transition: border-color 0.3s;
}
.kpi-card:hover { border-color: #00d4ff44; }
.kpi-val {
    font-family: 'Orbitron', monospace;
    font-size: 32px;
    font-weight: 700;
    color: #00d4ff;
    line-height: 1;
}
.kpi-label {
    font-size: 10px;
    letter-spacing: 2px;
    color: #3a6278;
    text-transform: uppercase;
    margin-top: 6px;
}

.alert-row {
    background: #040f1e;
    border: 1px solid #0e2235;
    border-radius: 6px;
    padding: 10px 14px;
    margin-bottom: 5px;
    transition: background 0.2s;
    font-family: 'Share Tech Mono', monospace;
    font-size: 12px;
}
.alert-row:hover { background: #081525; }

.badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 3px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1px;
    font-family: 'Share Tech Mono', monospace;
}
.badge-CRITICAL { background:#ff2d5522; color:#ff2d55; border:1px solid #ff2d5555; }
.badge-HIGH     { background:#ff6b3522; color:#ff6b35; border:1px solid #ff6b3555; }
.badge-MEDIUM   { background:#ffd60a22; color:#ffd60a; border:1px solid #ffd60a55; }
.badge-LOW      { background:#00ff8822; color:#00ff88; border:1px solid #00ff8855; }
.badge-INFO     { background:#00d4ff22; color:#00d4ff; border:1px solid #00d4ff55; }

.stButton>button {
    background: transparent !important;
    border: 1px solid #00d4ff55 !important;
    color: #00d4ff !important;
    font-family: 'Rajdhani', sans-serif !important;
    font-weight: 600 !important;
    letter-spacing: 1px !important;
    border-radius: 4px !important;
    transition: all 0.2s !important;
}
.stButton>button:hover {
    background: #00d4ff15 !important;
    border-color: #00d4ff !important;
}

.stTabs [data-baseweb="tab"] {
    background: #040f1e;
    border: 1px solid #0e2235;
    border-radius: 4px;
    color: #3a6278;
    font-family: 'Rajdhani', sans-serif;
    font-weight: 600;
}
.stTabs [aria-selected="true"] {
    background: #00d4ff15 !important;
    border-color: #00d4ff55 !important;
    color: #00d4ff !important;
}

.suricata-status {
    background: #040f1e;
    border: 1px solid #00ff8844;
    border-radius: 6px;
    padding: 10px 14px;
    font-family: 'Share Tech Mono', monospace;
    font-size: 12px;
    color: #00ff88;
    margin-bottom: 12px;
}

hr { border-color: #0e2235 !important; }
</style>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════
#   DB HELPERS
# ══════════════════════════════════════════
def get_db():
    return sqlite3.connect(DB_PATH)


def run_query(sql):
    conn = get_db()
    try:
        df = pd.read_sql_query(sql, conn)
    except Exception:
        df = pd.DataFrame()
    conn.close()
    return df


def dashboard_ban_ip(ip):
    try:
        subprocess.run(["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], check=False)
        return True, f"{ip} banned"
    except Exception as e:
        return False, str(e)


def dashboard_unban_ip(ip):
    try:
        subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=False)
        return True, f"{ip} unbanned"
    except Exception as e:
        return False, str(e)


def dashboard_banned_ips():
    try:
        out = subprocess.check_output(["sudo", "iptables", "-L", "INPUT", "-n"], text=True)
        ips = []
        for line in out.splitlines():
            if "DROP" in line:
                parts = line.split()
                if len(parts) >= 4:
                    ips.append(parts[3])
        return sorted(set(ips))
    except Exception:
        return []


def get_alerts(limit=200, severity=None, search=None) -> pd.DataFrame:
    conn = get_db()
    q    = "SELECT * FROM alerts WHERE 1=1"
    p    = []
    if severity:
        q += f" AND severity IN ({','.join(['?']*len(severity))})"; p += severity
    if search:
        q += " AND (src_ip LIKE ? OR signature LIKE ? OR category LIKE ?)"; p += [f"%{search}%"]*3
    q += f" ORDER BY id DESC LIMIT {limit}"
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def get_hosts() -> pd.DataFrame:
    conn = get_db()
    try:
        df = pd.read_sql_query(
            "SELECT * FROM hosts ORDER BY score DESC, alert_count DESC",
            conn
        )
    except Exception:
        df = pd.DataFrame()
    conn.close()
    return df


def get_kpis() -> dict:
    conn = get_db()
    c    = conn.cursor()
    def q(sql): c.execute(sql); return c.fetchone()[0]
    kpis = {
        "total":    q("SELECT COUNT(*) FROM alerts"),
        "critical": q("SELECT COUNT(*) FROM alerts WHERE severity='CRITICAL'"),
        "high":     q("SELECT COUNT(*) FROM alerts WHERE severity='HIGH'"),
        "hosts":    q("SELECT COUNT(DISTINCT src_ip) FROM alerts"),
        "banned":   q("SELECT COUNT(*) FROM hosts WHERE is_banned=1"),
    }
    # Last 10 minutes
    ten_ago = (datetime.datetime.now() - datetime.timedelta(minutes=10)).isoformat()
    c.execute("SELECT COUNT(*) FROM alerts WHERE time > ?", (ten_ago,))
    kpis["last10"] = c.fetchone()[0]
    conn.close()
    return kpis


def get_top_attackers(n=10) -> pd.DataFrame:
    conn = get_db()
    df   = pd.read_sql_query(f"""
        SELECT src_ip, COUNT(*) as count,
               MAX(score) as max_score,
               severity,
               GROUP_CONCAT(DISTINCT category) as categories
        FROM alerts
        GROUP BY src_ip
        ORDER BY count DESC
        LIMIT {n}
    """, conn)
    conn.close()
    return df


def get_category_counts() -> pd.DataFrame:
    conn = get_db()
    df   = pd.read_sql_query("""
        SELECT category, COUNT(*) as count, AVG(score) as avg_score
        FROM alerts GROUP BY category ORDER BY count DESC
    """, conn)
    conn.close()
    return df


def get_timeline() -> pd.DataFrame:
    conn = get_db()
    df   = pd.read_sql_query("""
        SELECT SUBSTR(time,1,16) as minute,
               COUNT(*) as count,
               MAX(score) as peak_score
        FROM alerts
        GROUP BY minute
        ORDER BY minute DESC
        LIMIT 60
    """, conn)
    conn.close()
    return df


def get_network_map() -> pd.DataFrame:
    conn = get_db()
    try:
        df = pd.read_sql_query("SELECT * FROM network_map ORDER BY last_seen DESC", conn)
    except Exception:
        df = pd.DataFrame()
    conn.close()
    return df


# ══════════════════════════════════════════
#   ACTIONS
# ══════════════════════════════════════════
def ban_ip(ip: str) -> str:
    try:
        r = subprocess.run(
            f"sudo ufw insert 1 deny from {ip} to any",
            shell=True, capture_output=True, text=True
        )
        if r.returncode == 0:
            conn = get_db()
            conn.execute("UPDATE hosts SET is_banned=1 WHERE ip=?", (ip,))
            conn.commit(); conn.close()
            return f"✅ {ip} banned via UFW"
        return f"⚠ {r.stderr or 'UFW error'}"
    except Exception as e:
        return f"❌ {e}"


def check_suricata() -> dict:
    try:
        r = subprocess.run("ps aux | grep suricata | grep -v grep",
                           shell=True, capture_output=True, text=True)
        running = bool(r.stdout.strip())
        eve_size = os.path.getsize(SURICATA_EVE) if os.path.exists(SURICATA_EVE) else 0
        return {"running": running, "eve_size": eve_size}
    except Exception:
        return {"running": False, "eve_size": 0}


def restart_engine():
    """Restart the engine.py process"""
    subprocess.Popen(
        ["python3", "/home/saifeddine/titan-soc/engine.py"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


# ══════════════════════════════════════════
#   AUTH
# ══════════════════════════════════════════
if "auth" not in st.session_state:
    st.session_state["auth"] = False

if not st.session_state["auth"]:
    st.markdown("""
    <div style="max-width:380px;margin:80px auto;background:#040f1e;
    border:1px solid #00d4ff33;border-top:3px solid #00d4ff;
    border-radius:10px;padding:40px;text-align:center">
    <div style="font-family:Orbitron,monospace;font-size:22px;
    font-weight:900;color:#00d4ff;letter-spacing:5px">🛡 TITAN SOC</div>
    <div style="font-family:Share Tech Mono,monospace;color:#3a6278;
    font-size:10px;letter-spacing:3px;margin-top:8px">
    SURICATA-POWERED SIEM v2.0</div>
    </div>
    """, unsafe_allow_html=True)

    col = st.columns([1, 2, 1])[1]
    with col:
        with st.form("login"):
            u = st.text_input("Username")
            p = st.text_input("Password", type="password")
            if st.form_submit_button("🔐 LOGIN", use_container_width=True):
                if u == SOC_USER and p == SOC_PASS:
                    st.session_state["auth"] = True
                    st.rerun()
                else:
                    st.error("❌ Invalid credentials")
    st.stop()


# ══════════════════════════════════════════
#   AUTO REFRESH — REAL LIVE MODE
# ══════════════════════════════════════════
with st.sidebar:
    st.markdown("### ⚡ LIVE MONITORING")
    live_refresh = st.checkbox("⚡ Enable Live Refresh", value=True)
    refresh_sec = st.slider("Refresh Interval (seconds)", 1, 30, 2, 1)
    st.markdown(f"""
    <div style="background:#040f1e;border:1px solid #00d4ff33;
    border-radius:6px;padding:10px;margin-top:8px;font-size:11px;
    color:#7ba3be;font-family:monospace">
    ⚡ LIVE MODE<br>
    Refresh every: <span style="color:#00d4ff;font-weight:bold">{refresh_sec}s</span>
    </div>
    """, unsafe_allow_html=True)

if live_refresh:
    st_autorefresh(interval=refresh_sec * 1000, key="titan_live_refresh")


# ══════════════════════════════════════════
#   SIDEBAR
# ══════════════════════════════════════════
with st.sidebar:
    st.markdown("### ⚙ CONTROLS")
    st.markdown("---")

    search_q   = st.text_input("🔍 Search", placeholder="IP / Signature / Category")
    sev_filter = st.multiselect("Severity",
                    ["CRITICAL","HIGH","MEDIUM","LOW"],
                    default=["CRITICAL","HIGH","MEDIUM","LOW"])

    st.markdown("---")
    st.markdown("**🔥 Quick Actions**")
    ban_input = st.text_input("Ban IP", placeholder="x.x.x.x")
    if st.button("🔥 BAN IP", use_container_width=True) and ban_input:
        st.warning(ban_ip(ban_input))

    st.markdown("---")
    suri_status = check_suricata()
    status_color = "#00ff88" if suri_status["running"] else "#ff2d55"
    status_text  = "RUNNING" if suri_status["running"] else "STOPPED"
    st.markdown(f"""
    <div style="background:#040f1e;border:1px solid {status_color}44;
    border-radius:6px;padding:10px;font-family:monospace;font-size:11px">
    <span style="color:{status_color}">● Suricata {status_text}</span><br>
    <span style="color:#3a6278">eve.json: {suri_status['eve_size']//1024}KB</span>
    </div>""", unsafe_allow_html=True)

    st.markdown("---")
    if st.button("🚪 LOGOUT", use_container_width=True):
        st.session_state["auth"] = False
        st.rerun()


# ══════════════════════════════════════════
#   HEADER
# ══════════════════════════════════════════
now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
st.markdown(f"""
<div class="titan-header">
  <div class="titan-title">🛡 TITAN SOC</div>
  <div class="titan-sub">
    SURICATA IDS • REAL-TIME SIEM • MITRE ATT&CK •
    NETWORK: {HOME_NET} • {now}
  </div>
</div>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════
#   KPIs
# ══════════════════════════════════════════
kpis = get_kpis()

cols = st.columns(6)
kpi_data = [
    ("TOTAL ALERTS", kpis["total"],    "#00d4ff"),
    ("CRITICAL",     kpis["critical"], "#ff2d55"),
    ("HIGH",         kpis["high"],     "#ff6b35"),
    ("UNIQUE HOSTS", kpis["hosts"],    "#bf5af2"),
    ("LAST 10 MIN",  kpis["last10"],   "#ffd60a"),
    ("BANNED",       kpis["banned"],   "#30d158"),
]
for col, (label, val, color) in zip(cols, kpi_data):
    col.markdown(f"""
    <div class="kpi-card">
      <div class="kpi-val" style="color:{color}">{val}</div>
      <div class="kpi-label">{label}</div>
    </div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)



# ══════════════════════════════════════════
#   TABS
# ══════════════════════════════════════════
tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
    "🚨 ALERTS",
    "📊 ANALYTICS",
    "🎯 HOSTS",
    "🗺 NETWORK",
    "⚙ SYSTEM",
    "🍯 HONEYPOT",
    "📌 INCIDENTS"
])


# ── TAB 1: ALERTS ─────────────────────────
with tab1:
    df = get_alerts(limit=200, severity=sev_filter or None, search=search_q or None)

    st.markdown(f"**{len(df)} alert(s) loaded**")

    if df.empty:
        st.info("No alerts yet. Suricata is watching the network...")
    else:
        for _, row in df.head(50).iterrows():
            sev   = row.get("severity", "LOW")
            color = SEV_COLOR.get(sev, "#3a6278")
            icon  = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}.get(sev,"⚪")

            st.markdown(f"""
            <div class="alert-row" style="border-left:3px solid {color}">
              {icon}
              <span style="color:{color};font-weight:700">[{sev}]</span>
              <span style="color:#00d4ff"> {row.get('src_ip','?')} </span>
              <span style="color:#3a6278">→</span>
              <span style="color:#7ba3be"> {row.get('dst_ip','?')} </span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#ffd60a">{row.get('category','?')}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#bf5af2">{row.get('mitre_id','?')}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#c8dff0">{str(row.get('signature',''))[:70]}</span>
              <span style="color:#3a6278;float:right">{str(row.get('time',''))[:16]}</span>
            </div>""", unsafe_allow_html=True)

            # Expand for details
            with st.expander(f"Details — {row.get('src_ip','?')} | {row.get('signature','')[:50]}"):
                c1, c2 = st.columns(2)
                with c1:
                    st.markdown(f"""
                    **Source:**    `{row.get('src_ip','?')}:{row.get('src_port','?')}`
                    **Dest:**      `{row.get('dst_ip','?')}:{row.get('dst_port','?')}`
                    **Protocol:**  `{row.get('proto','?')}`
                    **Score:**     `{row.get('score','?')}/100`
                    **MITRE:**     `{row.get('mitre_id','?')} — {row.get('mitre_tactic','?')}`
                    """)
                with c2:
                    if st.button(f"🔥 Ban {row.get('src_ip','?')}", key=f"ban_{row.get('id')}"):
                        st.warning(ban_ip(row.get('src_ip','')))
                    st.markdown(f"""
                    [VirusTotal](https://virustotal.com/gui/ip-address/{row.get('src_ip','')})
                    | [AbuseIPDB](https://abuseipdb.com/check/{row.get('src_ip','')})
                    | [Shodan](https://shodan.io/host/{row.get('src_ip','')})
                    """)


# ── TAB 2: ANALYTICS ──────────────────────
with tab2:
    import plotly.express as px
    import plotly.graph_objects as go

    PLOT_STYLE = dict(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(4,15,30,0.9)',
        font=dict(family='Rajdhani', color='#7ba3be', size=12),
        margin=dict(l=10, r=10, t=40, b=10)
    )

    cat_df = get_category_counts()
    tl_df  = get_timeline()
    att_df = get_top_attackers()

    if not cat_df.empty:
        c1, c2 = st.columns(2)

        with c1:
            fig = go.Figure(go.Bar(
                x=cat_df["count"], y=cat_df["category"],
                orientation='h',
                marker=dict(color=cat_df["count"],
                            colorscale=[[0,"#0e2235"],[0.5,"#00aacc"],[1,"#00d4ff"]]),
                text=cat_df["count"], textposition='outside',
                textfont=dict(color='#00d4ff')
            ))
            fig.update_layout(**PLOT_STYLE,
                title=dict(text="Attack Categories", font=dict(color='#00d4ff', size=14)),
                xaxis=dict(showgrid=False), yaxis=dict(showgrid=False))
            st.plotly_chart(fig, use_container_width=True)

        with c2:
            sev_counts = get_alerts(limit=9999)[["severity"]].value_counts().reset_index()
            sev_counts.columns = ["severity", "count"]
            color_map = {"CRITICAL":"#ff2d55","HIGH":"#ff6b35","MEDIUM":"#ffd60a","LOW":"#00ff88"}
            fig2 = go.Figure(go.Pie(
                labels=sev_counts["severity"],
                values=sev_counts["count"],
                hole=0.6,
                marker=dict(
                    colors=[color_map.get(s,"#3a6278") for s in sev_counts["severity"]],
                    line=dict(color='#020810', width=2)
                )
            ))
            fig2.update_layout(**PLOT_STYLE,
                title=dict(text="Severity Distribution", font=dict(color='#00d4ff', size=14)))
            st.plotly_chart(fig2, use_container_width=True)

    if not tl_df.empty:
        tl_df = tl_df.sort_values("minute")
        fig3 = go.Figure(go.Scatter(
            x=tl_df["minute"], y=tl_df["count"],
            mode='lines+markers',
            line=dict(color='#00d4ff', width=2),
            fill='tozeroy',
            fillcolor='rgba(0,212,255,0.05)',
            marker=dict(color='#00d4ff', size=5)
        ))
        fig3.update_layout(**PLOT_STYLE,
            title=dict(text="Alert Timeline", font=dict(color='#00d4ff', size=14)),
            xaxis=dict(showgrid=False, color='#3a6278'),
            yaxis=dict(gridcolor='#0e2235', color='#3a6278'))
        st.plotly_chart(fig3, use_container_width=True)

    # MITRE Coverage
    st.markdown("**🎯 MITRE ATT&CK Coverage**")
    alerts_df = get_alerts(limit=9999)
    if not alerts_df.empty and "mitre_tactic" in alerts_df.columns:
        mitre_counts = alerts_df.groupby(["mitre_tactic","mitre_id"]).size().reset_index(name="count")
        for _, row in mitre_counts.iterrows():
            st.markdown(f"""
            <div class="alert-row">
              <span style="color:#bf5af2;font-weight:700">{row['mitre_id']}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#c8dff0">{row['mitre_tactic']}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#ffd60a">{row['count']} events</span>
            </div>""", unsafe_allow_html=True)


# ── TAB 3: HOSTS ──────────────────────────
with tab3:
    hosts_df = get_hosts()
    att_df   = get_top_attackers(20)

    st.markdown("**🔥 Top Threat Actors**")
    if not att_df.empty:
        for _, row in att_df.iterrows():
            score = row.get("max_score", 0)
            sev   = "CRITICAL" if score>=85 else "HIGH" if score>=65 else "MEDIUM" if score>=40 else "LOW"
            color = SEV_COLOR.get(sev, "#3a6278")
            st.markdown(f"""
            <div class="alert-row" style="border-left:3px solid {color}">
              <span style="color:#00d4ff;font-weight:700">{row['src_ip']}</span>
              <span style="color:#3a6278"> | </span>
              <span class="badge badge-{sev}">{sev}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#ff6b35">{row['count']} alerts</span>
              <span style="color:#3a6278"> | Score: </span>
              <span style="color:{color}">{score}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#7ba3be;font-size:11px">{row.get('categories','')[:60]}</span>
            </div>""", unsafe_allow_html=True)

            col1, col2 = st.columns([4,1])
            with col2:
                if st.button(f"🔥 Ban", key=f"hban_{row['src_ip']}"):
                    st.warning(ban_ip(row['src_ip']))

    st.markdown("---")
    st.markdown("**📋 All Hosts**")
    if not hosts_df.empty:
        st.dataframe(
            hosts_df[["ip","alert_count","score","severity","top_category","last_seen","is_banned"]],
            use_container_width=True, hide_index=True
        )


# ── TAB 4: NETWORK MAP ────────────────────
with tab4:
    st.markdown("**🗺 Network Discovery — 192.168.10.0/24**")

    if st.button("🔍 Scan Network Now", use_container_width=False):
        with st.spinner("Scanning..."):
            subprocess.Popen(
                ["python3", "-c",
                 "import sys; sys.path.insert(0,'/home/saifeddine/titan-soc'); "
                 "from engine import run_network_scan; run_network_scan()"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            time.sleep(8)
        st.rerun()

    net_df = get_network_map()

    # Known devices in our topology
    known = {
        "192.168.10.1":  ("R1 Gateway",  "🔀", "#00d4ff"),
        "192.168.10.50": ("kali-SoC ★",  "🛡", "#00ff88"),
    }

    # Draw topology
    st.markdown("""
    <div style="background:#040f1e;border:1px solid #0e2235;
    border-radius:8px;padding:20px;margin-bottom:16px">
    <div style="text-align:center;margin-bottom:16px">
      <div style="display:inline-block;background:#041428;border:2px solid #00d4ff55;
      border-radius:8px;padding:10px 20px">
        <div style="font-size:24px">🌐</div>
        <div style="font-family:monospace;color:#00d4ff;font-size:11px">INTERNET</div>
      </div>
      <div style="color:#0e2235;font-size:20px">│</div>
      <div style="display:inline-block;background:#041428;border:2px solid #00d4ff;
      border-radius:8px;padding:10px 20px">
        <div style="font-size:24px">🔀</div>
        <div style="font-family:monospace;color:#00d4ff;font-size:11px">R1 — 192.168.10.1</div>
      </div>
      <div style="color:#0e2235;font-size:20px">│</div>
      <div style="display:inline-block;background:#041428;border:2px solid #30d15855;
      border-radius:8px;padding:10px 20px">
        <div style="font-size:24px">🔌</div>
        <div style="font-family:monospace;color:#30d158;font-size:11px">SWITCH — VLAN10</div>
      </div>
    </div>
    </div>
    """, unsafe_allow_html=True)

    if not net_df.empty:
        cols = st.columns(min(len(net_df), 5))
        for i, (_, row) in enumerate(net_df.iterrows()):
            ip   = row["ip"]
            name, icon, color = known.get(ip, ("Host", "🖥", "#7ba3be"))
            with cols[i % 5]:
                st.markdown(f"""
                <div style="background:#040f1e;border:1px solid {color}55;
                border-top:2px solid {color};border-radius:8px;
                padding:12px;text-align:center;margin-bottom:8px">
                  <div style="font-size:24px">{icon}</div>
                  <div style="font-family:monospace;color:{color};font-size:11px;font-weight:700">{ip}</div>
                  <div style="color:#7ba3be;font-size:10px;margin-top:4px">{name}</div>
                  <div style="color:#3a6278;font-size:10px">{str(row.get('last_seen',''))[:16]}</div>
                </div>""", unsafe_allow_html=True)
    else:
        st.info("Click 'Scan Network' to discover devices on 192.168.10.0/24")


# ── TAB 5: SYSTEM ─────────────────────────
with tab5:
    st.markdown("**⚙ System Status**")

    c1, c2 = st.columns(2)

    with c1:
        st.markdown("**Suricata Status**")
        suri = check_suricata()
        if suri["running"]:
            st.success("✅ Suricata is RUNNING on eth1")
        else:
            st.error("❌ Suricata is NOT running")
            if st.button("▶ Start Suricata"):
                subprocess.Popen([
                    "sudo", "suricata",
                    "-c", "/etc/suricata/suricata.yaml",
                    "--af-packet=eth1", "-D",
                    "--pidfile", "/var/run/suricata.pid"
                ])
                st.rerun()

        st.markdown("**Last 10 Suricata Log Lines**")
        try:
            log = subprocess.check_output(
                f"sudo tail -10 {SURICATA_LOG}",
                shell=True, stderr=subprocess.DEVNULL
            ).decode(errors="ignore")
            st.code(log, language="bash")
        except Exception:
            st.info("Cannot read Suricata log")

    with c2:
        st.markdown("**Firewall (UFW) Rules**")
        try:
            ufw = subprocess.check_output(
                "sudo ufw status numbered",
                shell=True, stderr=subprocess.DEVNULL
            ).decode()
            st.code(ufw, language="bash")
        except Exception:
            st.info("UFW not available")

        st.markdown("**System Resources**")
        try:
            mem = subprocess.check_output("free -h", shell=True).decode()
            disk = subprocess.check_output("df -h /", shell=True).decode()
            st.code(f"{mem}\n{disk}", language="bash")
        except Exception:
            pass

    st.markdown("---")
    st.markdown("**🔧 Engine Control**")
    if st.button("🔄 Restart Engine (engine.py)"):
        restart_engine()
        st.success("Engine restarted!")

    st.markdown("**📋 DB Stats**")
    conn = get_db()
    for table in ["alerts","hosts","network_map","stats"]:
        try:
            c = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            st.markdown(f"- `{table}`: **{c}** rows")
        except Exception:
            pass
    conn.close()


# ── FOOTER ────────────────────────────────
st.markdown("---")
st.markdown(f"""
<div style="text-align:center;font-family:monospace;font-size:10px;color:#1a3a5c">
🛡 TITAN SOC v2.0 | Suricata 8.0.4 | SQLite SIEM | {HOME_NET} | {now}
</div>""", unsafe_allow_html=True)



with tab6:

    st.markdown("## 🍯 Honeypot Intelligence")

    honeypot_df = run_query("""
        SELECT
            time,
            src_ip,
            category,
            severity,
            score,
            signature
        FROM alerts
        WHERE signature LIKE '%Cowrie%'
        ORDER BY id DESC
        LIMIT 200
    """)

    if honeypot_df.empty:

        st.warning("No Honeypot activity detected")

    else:

        st.metric(
            "Total Honeypot Events",
            len(honeypot_df)
        )

        col1, col2 = st.columns(2)

        with col1:

            st.markdown("### 🎯 Top Attacker IPs")

            top_ips = (
                honeypot_df["src_ip"]
                .value_counts()
                .reset_index()
            )

            top_ips.columns = ["IP", "Events"]

            st.dataframe(
                top_ips,
                use_container_width=True
            )

        with col2:

            st.markdown("### ⚠ Activity Types")

            cat_df = (
                honeypot_df["category"]
                .value_counts()
                .reset_index()
            )

            cat_df.columns = ["Type", "Count"]

            st.dataframe(
                cat_df,
                use_container_width=True
            )

        st.markdown("### 🧾 Honeypot Events")

        st.dataframe(
            honeypot_df,
            use_container_width=True,
            height=500
        )

        st.markdown("### ☠ Malware Activity")

        malware_df = honeypot_df[
            honeypot_df["category"] == "Malware Activity"
        ]

        if malware_df.empty:

            st.info("No malware commands detected")

        else:

            st.dataframe(
                malware_df,
                use_container_width=True
            )


# ── TAB 7: INCIDENTS ──────────────────────
with tab7:
    st.markdown("## 📌 Incident Response Center")

    incidents_df = run_query("""
        SELECT
            id,
            time,
            src_ip,
            title,
            severity,
            status,
            events,
            pcap_file,
            last_seen
        FROM incidents
        ORDER BY id DESC
        LIMIT 200
    """)

    if incidents_df.empty:
        st.warning("No incidents created yet")
    else:
        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Incidents", len(incidents_df))
        c2.metric("Open", int((incidents_df["status"] == "OPEN").sum()))
        c3.metric("Critical", int((incidents_df["severity"] == "CRITICAL").sum()))
        c4.metric("With PCAP", int(incidents_df["pcap_file"].fillna("").astype(str).str.len().gt(0).sum()))

        st.markdown("### 🚨 Latest Incidents")

        for _, row in incidents_df.head(20).iterrows():
            sev = str(row.get("severity", "LOW"))
            color = {
                "CRITICAL": "#ff2d55",
                "HIGH": "#ff6b35",
                "MEDIUM": "#ffd60a",
                "LOW": "#00ff88"
            }.get(sev, "#00d4ff")

            st.markdown(f"""
            <div class="alert-row" style="border-left:3px solid {color}">
              <span style="color:{color};font-weight:700">[{sev}]</span>
              <span style="color:#00d4ff"> Incident #{row.get('id')}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#ffd60a">{row.get('title')}</span>
              <span style="color:#3a6278"> | Source: </span>
              <span style="color:#7ba3be">{row.get('src_ip')}</span>
              <span style="color:#3a6278"> | Events: </span>
              <span style="color:#bf5af2">{row.get('events')}</span>
              <span style="color:#3a6278"> | Status: </span>
              <span style="color:#00ff88">{row.get('status')}</span>
              <span style="color:#3a6278;float:right">{str(row.get('last_seen'))[:19]}</span>
            </div>
            """, unsafe_allow_html=True)

            pcap = str(row.get("pcap_file") or "")
            if pcap:
                st.code(pcap, language="bash")

                try:
                    pcap_path = Path(pcap)

                    if pcap_path.exists():
                        with open(pcap_path, "rb") as f:
                            st.download_button(
                                label=f"📥 Download PCAP #{row.get('id')}",
                                data=f,
                                file_name=pcap_path.name,
                                mime="application/vnd.tcpdump.pcap",
                                key=f"pcap_dl_{row.get('id')}"
                            )
                except Exception as e:
                    st.error(str(e))

        st.markdown("### 📋 Incident Table")
        st.dataframe(
            incidents_df,
            use_container_width=True,
            hide_index=True
        )


# ── INCIDENT GEO MAP ──────────────────────
with tab7:
    st.markdown("---")
    st.markdown("## 🌍 LIVE ATTACK MAP")

    geo_df = run_query("""
        SELECT
            src_ip,
            COUNT(*) as events,
            MAX(severity) as severity,
            MAX(last_seen) as last_seen
        FROM incidents
        GROUP BY src_ip
        ORDER BY events DESC
        LIMIT 100
    """)

    if geo_df.empty:
        st.info("No attacker locations yet")
    else:
        # Lab/default map center
        m = folium.Map(
            location=[36.8065, 10.1815],
            zoom_start=5,
            tiles="CartoDB dark_matter"
        )

        for _, row in geo_df.iterrows():
            ip = str(row.get("src_ip", "unknown"))
            events = int(row.get("events", 0))

            # Local/private lab attackers are shown as LAB SOURCE
            if ip.startswith("127."):
                lat, lon = 36.8065, 10.1815
                label = "LOCALHOST LAB"
                color = "red"
            elif ip.startswith("192.168."):
                lat, lon = 36.8065, 10.1815
                label = "INTERNAL LAB"
                color = "orange"
            else:
                # Unknown public IP fallback
                lat, lon = 36.8065, 10.1815
                label = "PUBLIC/UNKNOWN"
                color = "blue"

            popup = f"""
            <b>Source:</b> {ip}<br>
            <b>Type:</b> {label}<br>
            <b>Events:</b> {events}<br>
            <b>Last Seen:</b> {row.get('last_seen','')}
            """

            folium.CircleMarker(
                location=[lat, lon],
                radius=8 + min(events, 20),
                popup=popup,
                color=color,
                fill=True,
                fill_opacity=0.7
            ).add_to(m)

        st_folium(m, width=1200, height=500)

        st.markdown("### 🌐 Geo Source Table")
        st.dataframe(
            geo_df,
            use_container_width=True,
            hide_index=True
        )


# ── ACTIVE RESPONSE PANEL ─────────────────
with tab7:
    st.markdown("---")
    st.markdown("## 🚫 Active Response Panel")

    c1, c2 = st.columns(2)

    with c1:
        st.markdown("### 🔥 Ban IP")
        ban_target = st.text_input("IP to ban", key="response_ban_ip")

        if st.button("🚫 BAN IP", key="response_ban_btn", use_container_width=True):
            if ban_target:
                ok, msg = dashboard_ban_ip(ban_target.strip())
                if ok:
                    st.success(msg)
                else:
                    st.error(msg)

    with c2:
        st.markdown("### ✅ Unban IP")
        unban_target = st.text_input("IP to unban", key="response_unban_ip")

        if st.button("✅ UNBAN IP", key="response_unban_btn", use_container_width=True):
            if unban_target:
                ok, msg = dashboard_unban_ip(unban_target.strip())
                if ok:
                    st.success(msg)
                else:
                    st.error(msg)

    st.markdown("### 📋 Currently Banned IPs")

    banned = dashboard_banned_ips()

    if not banned:
        st.info("No banned IPs")
    else:
        banned_df = pd.DataFrame({"banned_ip": banned})
        st.dataframe(banned_df, use_container_width=True, hide_index=True)


# ── AI ATTACK CHAIN VIEW ─────────────────
with tab7:
    st.markdown("---")
    st.markdown("## 🧠 AI Attack Chain Correlation")

    chain_df = run_query("""
        SELECT
            id,
            time,
            src_ip,
            chain,
            severity,
            confidence,
            mitre_sequence,
            last_seen
        FROM attack_chains
        ORDER BY id DESC
        LIMIT 100
    """)

    if chain_df.empty:
        st.info("No correlated attack chains yet")
    else:
        for _, row in chain_df.head(10).iterrows():
            sev = str(row.get("severity", "MEDIUM"))
            color = {
                "CRITICAL": "#ff2d55",
                "HIGH": "#ff6b35",
                "MEDIUM": "#ffd60a",
                "LOW": "#00ff88"
            }.get(sev, "#00d4ff")

            st.markdown(f"""
            <div class="alert-row" style="border-left:4px solid {color}">
              <span style="color:{color};font-weight:700">[{sev}]</span>
              <span style="color:#00d4ff"> {row.get('src_ip')}</span>
              <span style="color:#3a6278"> | Confidence: </span>
              <span style="color:#ffd60a;font-weight:700">{row.get('confidence')}%</span>
              <span style="color:#3a6278;float:right">{str(row.get('last_seen'))[:19]}</span>
              <br>
              <span style="color:#c8dff0;font-size:13px">{row.get('chain')}</span>
              <br>
              <span style="color:#bf5af2;font-size:12px">{row.get('mitre_sequence')}</span>
            </div>
            """, unsafe_allow_html=True)

        st.markdown("### 📋 Attack Chain Table")
        st.dataframe(chain_df, use_container_width=True, hide_index=True)


# ── ATTACK TIMELINE VIEW ─────────────────
with tab7:
    st.markdown("---")
    st.markdown("## ⏱ Attack Timeline")

    timeline_df = run_query("""
        SELECT
            time,
            src_ip,
            stage,
            event,
            severity
        FROM attack_timeline
        ORDER BY id DESC
        LIMIT 200
    """)

    if timeline_df.empty:
        st.info("No timeline events yet")
    else:
        for _, row in timeline_df.head(30).iterrows():
            sev = str(row.get("severity", "HIGH"))
            color = {
                "CRITICAL": "#ff2d55",
                "HIGH": "#ff6b35",
                "MEDIUM": "#ffd60a",
                "LOW": "#00ff88"
            }.get(sev, "#00d4ff")

            st.markdown(f"""
            <div class="alert-row" style="border-left:4px solid {color}">
              <span style="color:{color};font-weight:700">[{sev}]</span>
              <span style="color:#00d4ff"> {row.get('src_ip')}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#ffd60a">{row.get('stage')}</span>
              <span style="color:#3a6278"> | </span>
              <span style="color:#c8dff0">{row.get('event')}</span>
              <span style="color:#3a6278;float:right">{str(row.get('time'))[:19]}</span>
            </div>
            """, unsafe_allow_html=True)

        st.markdown("### 📋 Timeline Table")
        st.dataframe(
            timeline_df,
            use_container_width=True,
            hide_index=True
        )
