#!/usr/bin/env python3

import json
import sqlite3
import os
import time
import threading
import subprocess
import datetime
import hashlib
import requests
import ipaddress
from collections import defaultdict
from config import *
from ipwhois import IPWhois
COWRIE_LOG = "/home/saifeddine/cowrie/var/log/cowrie/cowrie.json"

FAILED_LOGINS = defaultdict(list)

AUTO_BAN_THRESHOLD = 5
AUTO_BAN_WINDOW = 60


try:
    from ai_predictor import load_model as ai_load, predict as ai_predict
    AI_READY = ai_load()
except Exception as e:
    print(f"[AI] Not available: {e}")
    AI_READY = False


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        proto TEXT,
        category TEXT,
        severity TEXT,
        score INTEGER,
        signature TEXT,
        mitre_id TEXT,
        mitre_tactic TEXT,
        raw TEXT,
        hash TEXT UNIQUE
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS hosts (
        ip TEXT PRIMARY KEY,
        first_seen TEXT,
        last_seen TEXT,
        alert_count INTEGER DEFAULT 0,
        score INTEGER DEFAULT 0,
        severity TEXT DEFAULT "LOW",
        top_category TEXT,
        is_banned INTEGER DEFAULT 0
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS stats (
        time TEXT,
        total_alerts INTEGER,
        critical_n INTEGER,
        high_n INTEGER,
        top_src TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS network_map (
        ip TEXT PRIMARY KEY,
        mac TEXT,
        hostname TEXT,
        first_seen TEXT,
        last_seen TEXT,
        open_ports TEXT,
        role TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time TEXT,
        src_ip TEXT,
        title TEXT,
        severity TEXT,
        status TEXT DEFAULT 'OPEN',
        events INTEGER DEFAULT 1,
        pcap_file TEXT,
        last_seen TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS attack_chains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time TEXT,
        src_ip TEXT,
        chain TEXT,
        severity TEXT,
        confidence INTEGER,
        mitre_sequence TEXT,
        last_seen TEXT
    )
    """)

    conn.commit()
    conn.close()
    print("[DB] Database initialized")


def score_to_severity(score):
    if score >= CRITICAL_SCORE:
        return "CRITICAL"
    if score >= HIGH_SCORE:
        return "HIGH"
    if score >= MEDIUM_SCORE:
        return "MEDIUM"
    return "LOW"


def classify_alert(signature, category, proto="", dst_port=0):
    sig = (signature or "").upper()
    cat = (category or "").upper()

    if "HONEYPOT" in sig or "COWRIE" in sig or cat == "HONEYPOT":
        return "SSH Brute Force"
    if "ICMP PING DETECTED" in sig:
        return "ICMP Sweep"
    if dst_port == 23 or "TELNET" in sig:
        return "Telnet Exposure"
    if any(k in sig for k in ["SSH", "BRUTE", "AUTH FAIL", "LOGIN"]):
        return "SSH Brute Force"
    if any(k in sig for k in ["SCAN", "NMAP", "MASSCAN", "SWEEP"]):
        return "Port Scan"
    if any(k in sig for k in ["SQL", "UNION", "SELECT", "INJECTION"]):
        return "SQL Injection"
    if any(k in sig for k in ["WEB", "HTTP", "XSS", "CSRF", "NIKTO", "DIRBUST", "PHISHING"]):
        return "Web Attack"
    if any(k in sig for k in ["MALWARE", "TROJAN", "BACKDOOR", "RAT", "BOTNET", "C2"]):
        return "Malware"
    if any(k in sig for k in ["DNS", "TUNNEL", "DGA"]):
        return "DNS Anomaly"
    if any(k in sig for k in ["EXPLOIT", "CVE", "SHELLCODE", "OVERFLOW"]):
        return "Exploit"
    if "POLICY" in cat:
        return "Policy Violation"
    if any(k in cat for k in ["ANOMALY", "SUSPICIOUS", "UNUSUAL"]):
        return "Network Anomaly"

    return "Unknown"


def compute_score(category, severity_num, dst_port, proto):
    base = {
        "SSH Brute Force":   75,
        "Port Scan":         60,
        "SQL Injection":     80,
        "Web Attack":        65,
        "Malware":           90,
        "DNS Anomaly":       50,
        "Exploit":           85,
        "Policy Violation":  40,
        "Network Anomaly":   45,
        "ICMP Sweep":        35,
        "Telnet Exposure":   70,
        "Unknown":           30,
    }.get(category, 30)

    base += {"1": 20, "2": 10, "3": 5, "4": 0}.get(str(severity_num), 0)

    danger_ports = {
        22: 10, 23: 20, 2222: 15, 3389: 15, 445: 15,
        1433: 15, 3306: 10, 6379: 20, 27017: 20
    }
    base += danger_ports.get(int(dst_port or 0), 0)

    base = min(base, 100)
    return base, score_to_severity(base)


def merge_ai_score(event, rule_score, rule_severity):
    if not AI_READY:
        return rule_score, rule_severity, None

    try:
        ai = ai_predict(event)
        ai_score = int(ai.get("ai_score", rule_score))
        final_score = int((rule_score * 0.65) + (ai_score * 0.35))
        final_score = max(rule_score, final_score)
        final_score = min(final_score, 100)
        return final_score, score_to_severity(final_score), ai
    except Exception as e:
        return rule_score, rule_severity, {"error": str(e)}


def should_ignore_event(src_ip, dst_ip, signature, proto):
    sig = signature or ""

    if not src_ip or src_ip.startswith("fe80") or src_ip == "0.0.0.0":
        return True

    # Ignore TITAN SOC own traffic
    if src_ip in [SOC_IP, "192.168.10.50", "192.168.20.50", "127.0.0.1"] and "Cowrie" not in sig:
        return True

    if sig == "SURICATA Ethertype unknown":
        return True

    if sig == "Suspicious DNS Query":
        return True

    return False


def send_telegram(src_ip, category, score, severity, signature):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return

    msg = (
        f"*TITAN SOC ALERT*\n"
        f"IP: `{src_ip}`\n"
        f"Type: `{category}`\n"
        f"Score: `{score}/100` - {severity}\n"
        f"`{signature[:120]}`"
    )

    try:
        requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": msg, "parse_mode": "Markdown"},
            timeout=5
        )
    except Exception:
        pass


def update_host(src_ip, timestamp, score, severity, category):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
    INSERT INTO hosts (ip, first_seen, last_seen, alert_count, score, severity, top_category)
    VALUES (?, ?, ?, 1, ?, ?, ?)
    ON CONFLICT(ip) DO UPDATE SET
        last_seen = excluded.last_seen,
        alert_count = alert_count + 1,
        score = MAX(score, excluded.score),
        severity = excluded.severity,
        top_category = excluded.top_category
    """, (src_ip, timestamp, timestamp, score, severity, category))
    conn.commit()
    conn.close()




def start_pcap_capture(ip, reason):
    try:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_ip = ip.replace(".", "_")
        pcap_dir = "/home/saifeddine/titan-soc/pcaps"
        os.makedirs(pcap_dir, exist_ok=True)
        pcap_file = f"{pcap_dir}/attack_{safe_ip}_{ts}.pcap"

        subprocess.Popen(
            [
                "sudo", "timeout", "30",
                "tcpdump", "-i", MONITOR_IFACE,
                "host", ip,
                "-w", pcap_file
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        print(f"[PCAP] Capturing {ip} -> {pcap_file}")
        return pcap_file

    except Exception as e:
        print(f"[PCAP] Error: {e}")
        return ""


def create_or_update_incident(src_ip, title, severity, pcap_file=""):
    try:
        now = datetime.datetime.now().isoformat()
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute("""
        SELECT id, events FROM incidents
        WHERE src_ip=? AND title=? AND status='OPEN'
        ORDER BY id DESC LIMIT 1
        """, (src_ip, title))

        row = c.fetchone()

        if row:
            incident_id, events = row
            c.execute("""
            UPDATE incidents
            SET events=?, severity=?, last_seen=?, pcap_file=COALESCE(NULLIF(?, ''), pcap_file)
            WHERE id=?
            """, (events + 1, severity, now, pcap_file, incident_id))
            print(f"[INCIDENT] Updated #{incident_id} {src_ip} {title}")
        else:
            c.execute("""
            INSERT INTO incidents (time, src_ip, title, severity, status, events, pcap_file, last_seen)
            VALUES (?, ?, ?, ?, 'OPEN', 1, ?, ?)
            """, (now, src_ip, title, severity, pcap_file, now))
            print(f"[INCIDENT] Created {src_ip} {title}")

        conn.commit()
        conn.close()

    except Exception as e:
        print(f"[INCIDENT] Error: {e}")




def get_banned_ips():
    try:
        result = subprocess.check_output(
            ["sudo", "iptables", "-L", "INPUT", "-n"],
            text=True
        )

        banned = []

        for line in result.splitlines():
            if "DROP" in line:
                parts = line.split()
                if len(parts) >= 4:
                    banned.append(parts[3])

        return list(set(banned))

    except Exception as e:
        print(f"[BAN] list error: {e}")
        return []


def unban_ip(ip):

    try:

        subprocess.run(
            [
                "sudo", "iptables",
                "-D", "INPUT",
                "-s", ip,
                "-j", "DROP"
            ],
            check=False
        )

        print(f"[UNBAN] {ip}")

    except Exception as e:
        print(f"[UNBAN] error: {e}")



def auto_ban_ip(ip):

    try:

        protected = [
            SOC_IP,
            GATEWAY_IP,
            "127.0.0.1"
        ]

        if ip in protected:
            return

        print(f"[AUTO-BAN] Blocking {ip}")

        subprocess.run(
            [
                "sudo",
                "iptables",
                "-A",
                "INPUT",
                "-s",
                ip,
                "-j",
                "DROP"
            ],
            timeout=5
        )

        conn = sqlite3.connect(DB_PATH)

        conn.execute(
            "UPDATE hosts SET is_banned=1 WHERE ip=?",
            (ip,)
        )

        conn.commit()
        conn.close()

    except Exception as e:

        print(f"[AUTO-BAN] Error: {e}")


def detect_bruteforce(ip):

    now = time.time()

    FAILED_LOGINS[ip].append(now)

    FAILED_LOGINS[ip] = [
        t for t in FAILED_LOGINS[ip]
        if now - t <= AUTO_BAN_WINDOW
    ]

    attempts = len(FAILED_LOGINS[ip])

    if attempts >= AUTO_BAN_THRESHOLD:

        print(
            f"[BRUTEFORCE] {ip} "
            f"failed logins={attempts}"
        )

        pcap = start_pcap_capture(ip, "SSH brute force")
        create_or_update_incident(
            ip,
            "SSH Brute Force Against Honeypot",
            "CRITICAL",
            pcap
        )

        auto_ban_ip(ip)

        FAILED_LOGINS[ip] = []

THREAT_CACHE = {}

def enrich_ip(ip):

    if ip in THREAT_CACHE:
        return THREAT_CACHE[ip]

    result = {
        "country": "Unknown",
        "asn": "Unknown",
        "org": "Unknown"
    }

    try:

        if ip.startswith("192.") or ip.startswith("127."):
            return result

        obj = IPWhois(ip)
        data = obj.lookup_rdap()

        result["country"] = data.get("asn_country_code", "Unknown")

        result["asn"] = str(data.get("asn", "Unknown"))

        result["org"] = data.get("network", {}).get(
            "name",
            "Unknown"
        )

    except Exception:
        pass

    THREAT_CACHE[ip] = result

    return result


def attack_stage(category, signature):
    sig = (signature or "").upper()
    cat = (category or "").upper()

    if "PORT SCAN" in cat or "SCAN" in sig or "NMAP" in sig:
        return "Reconnaissance"

    if "SSH BRUTE FORCE" in cat or "FAILED LOGIN" in sig or "BRUTE" in sig:
        return "Credential Access"

    if "INITIAL ACCESS" in cat or "SUCCESSFUL LOGIN" in sig or "LOGIN.SUCCESS" in sig:
        return "Initial Access"

    if "COMMAND EXECUTION" in cat or "COMMAND:" in sig:
        return "Execution"

    if "MALWARE" in cat or "WGET" in sig or "CURL" in sig or "CHMOD" in sig:
        return "Malware Delivery"

    if "REVERSE SHELL" in sig or "NC -E" in sig or "/BIN/BASH" in sig:
        return "Command and Control"

    return None


def correlate_attack_chain(src_ip, category, signature, severity):
    try:
        stage = attack_stage(category, signature)

        if not stage:
            return

        log_attack_timeline(
            src_ip,
            stage,
            f"{eventid} {cmd}".strip(),
            "CRITICAL"
        )


        now = datetime.datetime.now().isoformat()

        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute("""
        SELECT chain
        FROM attack_chains
        WHERE src_ip=?
        ORDER BY id DESC
        LIMIT 1
        """, (src_ip,))

        row = c.fetchone()

        if row and row[0]:
            stages = [x.strip() for x in row[0].split(" -> ") if x.strip()]
        else:
            stages = []

        if stage not in stages:
            stages.append(stage)

        chain = " -> ".join(stages)

        score_map = {
            "Reconnaissance": 15,
            "Credential Access": 25,
            "Initial Access": 30,
            "Execution": 35,
            "Malware Delivery": 45,
            "Command and Control": 50,
        }

        confidence = min(sum(score_map.get(s, 10) for s in stages), 100)

        mitre_map = {
            "Reconnaissance": "T1046",
            "Credential Access": "T1110",
            "Initial Access": "T1190",
            "Execution": "T1059",
            "Malware Delivery": "T1105",
            "Command and Control": "T1071",
        }

        mitre_sequence = " -> ".join([mitre_map.get(s, "T0000") for s in stages])

        final_sev = "CRITICAL" if confidence >= 75 else "HIGH" if confidence >= 50 else "MEDIUM"

        if row:
            c.execute("""
            UPDATE attack_chains
            SET chain=?, severity=?, confidence=?, mitre_sequence=?, last_seen=?
            WHERE id=(SELECT id FROM attack_chains WHERE src_ip=? ORDER BY id DESC LIMIT 1)
            """, (chain, final_sev, confidence, mitre_sequence, now, src_ip))
        else:
            c.execute("""
            INSERT INTO attack_chains (time, src_ip, chain, severity, confidence, mitre_sequence, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (now, src_ip, chain, final_sev, confidence, mitre_sequence, now))

        conn.commit()
        conn.close()

        print(f"[CORRELATION] {src_ip} | {confidence}% | {chain}")

        if confidence >= 75:
            create_or_update_incident(
                src_ip,
                "AI Correlated Multi-Stage Attack Chain",
                "CRITICAL",
                ""
            )

    except Exception as e:
        print(f"[CORRELATION] Error: {e}")



def process_event(event):
    if event.get("event_type") != "alert":
        return

    alert = event.get("alert", {})
    signature = alert.get("signature", "")
    category = alert.get("category", "")
    sev_num = alert.get("severity", 3)

    src_ip = event.get("src_ip", "")
    dst_ip = event.get("dest_ip", "")
    src_port = int(event.get("src_port", 0) or 0)
    dst_port = int(event.get("dest_port", 0) or 0)
    proto = event.get("proto", "")
    timestamp = event.get("timestamp", datetime.datetime.now().isoformat())

    if should_ignore_event(src_ip, dst_ip, signature, proto):
        return

    our_category = classify_alert(signature, category, proto, dst_port)
    rule_score, rule_severity = compute_score(our_category, sev_num, dst_port, proto)
    score, severity, ai_data = merge_ai_score(event, rule_score, rule_severity)
    mitre = MITRE.get(our_category, MITRE["Unknown"])
    intel = enrich_ip(src_ip)
    raw_obj = event.copy()
    raw_obj["threat_intel"] = intel
    if ai_data:
        raw_obj["titan_ai"] = ai_data

    raw_str = f"{src_ip}|{dst_ip}|{signature}|{timestamp}|{src_port}|{dst_port}"
    evt_hash = hashlib.md5(raw_str.encode()).hexdigest()

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    try:
        c.execute("""
        INSERT INTO alerts (
            time, src_ip, dst_ip, src_port, dst_port, proto,
            category, severity, score, signature, mitre_id,
            mitre_tactic, raw, hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp, src_ip, dst_ip, src_port, dst_port, proto,
            our_category, severity, score, signature,
            mitre["id"], mitre["tactic"],
            json.dumps(raw_obj)[:1500], evt_hash
        ))

        conn.commit()
        update_host(src_ip, timestamp, score, severity, our_category)

        correlate_attack_chain(src_ip, our_category, signature, severity)

        print(
            f"[ALERT] {severity:8} | {score:3}/100 | "
            f"{src_ip:15} -> {dst_ip:15} | {our_category} | {signature[:80]}"
        )

        if severity in ("CRITICAL", "HIGH"):
            send_telegram(src_ip, our_category, score, severity, signature)

    except sqlite3.IntegrityError:
        pass
    finally:
        conn.close()


class EveTailer:
    def __init__(self, filepath):
        self.filepath = filepath
        self.running = False
        self._thread = None

    def _tail(self):
        print(f"[EVE] Watching {self.filepath}")

        while not os.path.exists(self.filepath):
            print(f"[EVE] Waiting for {self.filepath}")
            time.sleep(3)

        with open(self.filepath, "r") as f:
            f.seek(0, 2)

            while self.running:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue

                line = line.strip()
                if not line:
                    continue

                try:
                    process_event(json.loads(line))
                except json.JSONDecodeError:
                    pass
                except Exception as e:
                    print(f"[EVE] Error: {e}")

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._tail, daemon=True)
        self._thread.start()
        print("[EVE] Tailer started")

    def stop(self):
        self.running = False


def cowrie_to_titan_alert(data):

    eventid = data.get("eventid", "")
    src_ip = data.get("src_ip", "unknown")
    src_port = int(data.get("src_port", 0) or 0)

    username = data.get("username", "")
    password = data.get("password", "")

    input_cmd = data.get("input", "").lower()

    session = data.get("session", "")

    severity = 3
    category = "HONEYPOT"
    readable = eventid

    ignored = [
        "cowrie.client.kex",
        "cowrie.client.var",
        "cowrie.client.size",
        "cowrie.client.fingerprint"
    ]

    if eventid in ignored:
        return None

    if eventid == "cowrie.login.failed":

        detect_bruteforce(src_ip)

        severity = 1
        category = "SSH Brute Force"

        readable = (
            f"Failed login "
            f"user={username} "
            f"pass={password}"
        )

    elif eventid == "cowrie.login.success":

        severity = 1
        category = "Initial Access"

        readable = (
            f"Successful login "
            f"user={username} "
            f"pass={password}"
        )

    elif eventid == "cowrie.command.input":

        severity = 2
        category = "Command Execution"

        readable = f"Command: {input_cmd}"

        dangerous = [
            "wget",
            "curl",
            "chmod",
            "nc ",
            "netcat",
            "python -c",
            "python3 -c",
            "bash -i",
            "/dev/tcp/",
            "scp ",
            "tftp ",
            "ftp ",
            "powershell",
            "ncat",
            "perl -e",
            "rm -rf",
            "nohup"
        ]

        if any(x in input_cmd for x in dangerous):

            severity = 1
            category = "Malware Activity"

            pcap = start_pcap_capture(src_ip, "Malware command")
            create_or_update_incident(
                src_ip,
                "Malware Command Executed In Honeypot",
                "CRITICAL",
                pcap
            )

        else:

            recon = [
                "whoami",
                "uname",
                "id",
                "ifconfig",
                "ip a",
                "netstat",
                "ps aux",
                "pwd"
            ]

            if any(x in input_cmd for x in recon):

                severity = 2
                category = "Recon Activity"

    elif eventid == "cowrie.session.connect":

        severity = 3
        category = "Connection"

        readable = f"Session opened {session}"

    elif eventid == "cowrie.session.closed":

        severity = 4
        category = "Connection"

        readable = f"Session closed {session}"

    else:

        category = "HONEYPOT"

    return {
        "event_type": "alert",
        "src_ip": src_ip,
        "dest_ip": SOC_IP,
        "src_port": src_port,
        "dest_port": 2222,
        "proto": "TCP",
        "timestamp": data.get(
            "timestamp",
            datetime.datetime.now().isoformat()
        ),
        "alert": {
            "signature": f"Cowrie: {readable}",
            "category": category,
            "severity": severity
        },
        "cowrie": data
    }

def watch_cowrie():

    print(f"[COWRIE] Watching {COWRIE_LOG}")

    while not os.path.exists(COWRIE_LOG):

        print(f"[COWRIE] Waiting for {COWRIE_LOG}")
        time.sleep(5)

    with open(COWRIE_LOG, "r") as f:

        f.seek(0, 2)

        while True:

            line = f.readline()

            if not line:
                time.sleep(0.5)
                continue

            try:

                data = json.loads(line)

                eventid = data.get("eventid", "")

                interesting = (
                    eventid.startswith("cowrie.login")
                    or eventid == "cowrie.command.input"
                    or eventid == "cowrie.session.connect"
                    or eventid == "cowrie.session.closed"
                )

                if not interesting:
                    continue

                fake_event = cowrie_to_titan_alert(data)

                if fake_event:
                    process_event(fake_event)

                print(
                    f"[HONEYPOT] "
                    f"{data.get('src_ip','?')} | "
                    f"{eventid} | "
                    f"user={data.get('username','')} "
                    f"pass={data.get('password','')} "
                    f"cmd={data.get('input','')}"
                )

                correlate_cowrie_event(data)

                try:
                    src_ip = data.get("src_ip", "unknown")
                    eventid = data.get("eventid", "")
                    cmd = data.get("input", "").lower()
                    stage = None

                    if eventid == "cowrie.session.connect":
                        stage = "Reconnaissance"
                    elif eventid == "cowrie.login.failed":
                        stage = "Credential Access"
                    elif eventid == "cowrie.login.success":
                        stage = "Initial Access"
                    elif eventid == "cowrie.command.input":
                        if any(x in cmd for x in ["wget", "curl", "chmod", "tftp", "ftp", "scp"]):
                            stage = "Malware Delivery"
                        else:
                            stage = "Execution"

                    if stage:
                        log_attack_timeline(
                            src_ip,
                            stage,
                            f"{eventid} {cmd}".strip(),
                            "CRITICAL"
                        )
                except Exception as e:
                    print(f"[TIMELINE ERROR] {e}")

            except Exception as e:

                print(f"[COWRIE] Error: {e}")






def log_attack_timeline(src_ip, stage, event, severity="MEDIUM"):
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        now = datetime.datetime.now().isoformat()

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
        INSERT INTO attack_timeline
        (time, src_ip, stage, event, severity)
        VALUES (?, ?, ?, ?, ?)
        """, (now, src_ip, stage, event, severity))

        conn.commit()
        conn.close()

        print(f"[TIMELINE] {src_ip} | {stage} | {event}")

    except Exception as e:
        print(f"[TIMELINE ERROR] {e}")


def correlate_cowrie_event(data):
    try:
        src_ip = data.get("src_ip", "unknown")
        eventid = data.get("eventid", "")
        cmd = data.get("input", "").lower()
        now = datetime.datetime.now().isoformat()

        stage = None

        if eventid == "cowrie.session.connect":
            stage = "Reconnaissance"
        elif eventid == "cowrie.login.failed":
            stage = "Credential Access"
        elif eventid == "cowrie.login.success":
            stage = "Initial Access"
        elif eventid == "cowrie.command.input":
            if any(x in cmd for x in ["wget", "curl", "chmod", "tftp", "ftp", "scp"]):
                stage = "Malware Delivery"
            elif any(x in cmd for x in ["nc", "netcat", "/dev/tcp", "bash -i", "python -c", "python3 -c"]):
                stage = "Command and Control"
            else:
                stage = "Execution"

        if not stage:
            return

        log_attack_timeline(
            src_ip,
            stage,
            f"{eventid} {cmd}".strip(),
            "CRITICAL"
        )


        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute("""
        CREATE TABLE IF NOT EXISTS attack_chains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            src_ip TEXT,
            chain TEXT,
            severity TEXT,
            confidence INTEGER,
            mitre_sequence TEXT,
            last_seen TEXT
        )
        """)

        c.execute("""
        SELECT id, chain
        FROM attack_chains
        WHERE src_ip=?
        ORDER BY id DESC
        LIMIT 1
        """, (src_ip,))

        row = c.fetchone()

        if row:
            chain_id, old_chain = row
            stages = [x.strip() for x in old_chain.split(" -> ") if x.strip()]
        else:
            chain_id = None
            stages = []

        if stage not in stages:
            stages.append(stage)

        chain = " -> ".join(stages)

        score_map = {
            "Reconnaissance": 15,
            "Credential Access": 25,
            "Initial Access": 30,
            "Execution": 35,
            "Malware Delivery": 45,
            "Command and Control": 50,
        }

        confidence = min(sum(score_map.get(s, 10) for s in stages), 100)
        severity = "CRITICAL" if confidence >= 75 else "HIGH" if confidence >= 50 else "MEDIUM"

        mitre_map = {
            "Reconnaissance": "T1046",
            "Credential Access": "T1110",
            "Initial Access": "T1190",
            "Execution": "T1059",
            "Malware Delivery": "T1105",
            "Command and Control": "T1071",
        }

        mitre_sequence = " -> ".join([mitre_map.get(s, "T0000") for s in stages])

        if chain_id:
            c.execute("""
            UPDATE attack_chains
            SET chain=?, severity=?, confidence=?, mitre_sequence=?, last_seen=?
            WHERE id=?
            """, (chain, severity, confidence, mitre_sequence, now, chain_id))
        else:
            c.execute("""
            INSERT INTO attack_chains
            (time, src_ip, chain, severity, confidence, mitre_sequence, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (now, src_ip, chain, severity, confidence, mitre_sequence, now))

        conn.commit()
        conn.close()

        print(f"[CORRELATION] {src_ip} | {confidence}% | {chain}")

        if confidence >= 75:
            create_or_update_incident(
                src_ip,
                "AI Correlated Multi-Stage Attack Chain",
                "CRITICAL",
                ""
            )

    except Exception as e:
        print(f"[CORRELATION] Error: {e}")



def load_history(filepath, limit=500):
    if not os.path.exists(filepath):
        print(f"[HISTORY] {filepath} not found")
        return

    print(f"[HISTORY] Loading last {limit} events")
    try:
        result = subprocess.check_output(
            ["tail", "-n", str(limit), filepath],
            stderr=subprocess.DEVNULL
        ).decode(errors="ignore")

        count = 0
        for line in result.splitlines():
            try:
                process_event(json.loads(line))
                count += 1
            except Exception:
                pass

        print(f"[HISTORY] Loaded {count} events")
    except Exception as e:
        print(f"[HISTORY] Error: {e}")


def stats_snapshot():
    while True:
        time.sleep(60)
        try:
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()

            c.execute("SELECT COUNT(*) FROM alerts")
            total = c.fetchone()[0]

            c.execute("SELECT COUNT(*) FROM alerts WHERE severity='CRITICAL'")
            crit = c.fetchone()[0]

            c.execute("SELECT COUNT(*) FROM alerts WHERE severity='HIGH'")
            high = c.fetchone()[0]

            c.execute("SELECT src_ip FROM alerts GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 1")
            row = c.fetchone()
            top = row[0] if row else ""

            c.execute(
                "INSERT INTO stats VALUES (?, ?, ?, ?, ?)",
                (datetime.datetime.now().isoformat(), total, crit, high, top)
            )

            conn.commit()
            conn.close()

            print(f"[STATS] Total:{total} Critical:{crit} High:{high} TopSrc:{top}")
        except Exception as e:
            print(f"[STATS] Error: {e}")


def discover_host(ip):
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "1", ip],
            capture_output=True,
            timeout=3
        )

        if result.returncode == 0:
            conn = sqlite3.connect(DB_PATH)
            now = datetime.datetime.now().isoformat()

            role = "gateway" if ip == GATEWAY_IP else "soc" if ip == SOC_IP else "host"

            conn.execute("""
            INSERT INTO network_map (ip, first_seen, last_seen, role)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen
            """, (ip, now, now, role))

            conn.commit()
            conn.close()
            return True

    except Exception:
        pass

    return False


def run_network_scan():
    print(f"[SCAN] Starting network discovery on {HOME_NET}")

    net = ipaddress.ip_network(HOME_NET, strict=False)
    threads = []
    found = []
    lock = threading.Lock()

    def check(ip):
        if discover_host(ip):
            with lock:
                found.append(ip)
            print(f"[SCAN] Found: {ip}")

    for ip in net.hosts():
        ip = str(ip)

        if ip == SOC_IP:
            continue

        t = threading.Thread(target=check, args=(ip,), daemon=True)
        threads.append(t)
        t.start()

        if len(threads) % 30 == 0:
            for th in threads[-30:]:
                th.join(timeout=2)

    for t in threads:
        t.join(timeout=1)

    print(f"[SCAN] Discovery done. Found {len(found)} hosts: {found}")
    return found


if __name__ == "__main__":
    print("===================================")
    print(" TITAN SOC ENGINE v2.2")
    print(" Suricata + SQLite + AI + Cowrie")
    print("===================================")

    init_db()
    load_history(SURICATA_EVE, limit=500)

    tailer = EveTailer(SURICATA_EVE)
    tailer.start()

    stats_thread = threading.Thread(target=stats_snapshot, daemon=True)
    stats_thread.start()

    cowrie_thread = threading.Thread(target=watch_cowrie, daemon=True)
    cowrie_thread.start()

    run_network_scan()

    print("[ENGINE] Running. Press Ctrl+C to stop")

    try:
        while True:
            time.sleep(10)
    except KeyboardInterrupt:
        print("[ENGINE] Stopping")
        tailer.stop()
