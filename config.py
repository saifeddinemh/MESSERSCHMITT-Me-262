# ╔══════════════════════════════════════╗
# ║        TITAN SOC — CONFIG            ║
# ╚══════════════════════════════════════╝

# ── Network ─────────────────────────────
HOME_NET        = "192.168.10.0/24"
GATEWAY_IP      = "192.168.10.1"
SOC_IP          = "192.168.10.50"
MONITOR_IFACE   = "eth1"

# ── Suricata ─────────────────────────────
SURICATA_EVE    = "/var/log/suricata/eve.json"
SURICATA_FAST   = "/var/log/suricata/fast.log"
SURICATA_LOG    = "/var/log/suricata/suricata.log"

# ── Database ─────────────────────────────
DB_PATH         = "/home/saifeddine/titan-soc/titan.db"

# ── Telegram (اختياري) ───────────────────
TELEGRAM_TOKEN   = ""   # ضع token هنا
TELEGRAM_CHAT_ID = ""   # ضع chat_id هنا

# ── Thresholds ───────────────────────────
CRITICAL_SCORE  = 85
HIGH_SCORE      = 65
MEDIUM_SCORE    = 40

# ── Auth ─────────────────────────────────
SOC_USER        = "admin"
SOC_PASS        = "Titan@2024!"

# ── MITRE Mapping ────────────────────────
MITRE = {
    "SSH Brute Force":      {"id": "T1110", "tactic": "Credential Access"},
    "Port Scan":            {"id": "T1046", "tactic": "Discovery"},
    "SQL Injection":        {"id": "T1190", "tactic": "Initial Access"},
    "Web Attack":           {"id": "T1190", "tactic": "Initial Access"},
    "Malware":              {"id": "T1204", "tactic": "Execution"},
    "DNS Anomaly":          {"id": "T1071", "tactic": "C2"},
    "Exploit":              {"id": "T1203", "tactic": "Execution"},
    "Policy Violation":     {"id": "T1562", "tactic": "Defense Evasion"},
    "Network Anomaly":      {"id": "T1046", "tactic": "Discovery"},
    "Unknown":              {"id": "T0000", "tactic": "Unknown"},
}

# ── Severity Colors ──────────────────────
SEV_COLOR = {
    "CRITICAL": "#ff2d55",
    "HIGH":     "#ff6b35",
    "MEDIUM":   "#ffd60a",
    "LOW":      "#00ff88",
    "INFO":     "#00d4ff",
}
