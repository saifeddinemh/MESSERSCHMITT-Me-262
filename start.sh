#!/bin/bash
# ╔══════════════════════════════════════╗
# ║      TITAN SOC — STARTUP SCRIPT     ║
# ╚══════════════════════════════════════╝

SOC_DIR="/home/saifeddine/titan-soc"
cd "$SOC_DIR"

echo "╔══════════════════════════════════╗"
echo "║    TITAN SOC v2.0 STARTING...   ║"
echo "╚══════════════════════════════════╝"

# 1. تحقق من Suricata
echo "[1/3] Checking Suricata..."
if pgrep -x suricata > /dev/null; then
    echo "  ✅ Suricata already running"
else
    echo "  ▶️  Starting Suricata on eth1..."
    sudo suricata \
        -c /etc/suricata/suricata.yaml \
        --af-packet=eth1 \
        -D \
        --pidfile /var/run/suricata.pid
    sleep 5
    echo "  ✅ Suricata started"
fi

# 2. شغّل الـ engine في الخلفية
echo "[2/3] Starting TITAN Engine..."
pkill -f engine.py 2>/dev/null
sleep 1
nohup python3 "$SOC_DIR/engine.py" \
    > "$SOC_DIR/engine.log" 2>&1 &
echo "  ✅ Engine started (PID: $!)"
sleep 3

# 3. شغّل الـ dashboard
echo "[3/3] Starting Dashboard on port 8501..."
echo ""
echo "  🌐 Open: http://$(hostname -I | awk '{print $1}'):8501"
echo "  🌐 Or:   http://192.168.10.50:8501"
echo ""
streamlit run "$SOC_DIR/dashboard.py" \
    --server.port 8501 \
    --server.address 0.0.0.0 \
    --server.headless true \
    --browser.gatherUsageStats false
