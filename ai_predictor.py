"""
╔══════════════════════════════════════════════════════╗
║   TITAN SOC — AI Predictor                           ║
║   Uses Microsoft GUIDE trained model                 ║
║   to classify Suricata alerts                        ║
╚══════════════════════════════════════════════════════╝
"""

import joblib
import numpy as np
import os
import json
import warnings
warnings.filterwarnings("ignore")
ML_DIR = "/home/saifeddine/titan-soc/ml"

# ══════════════════════════════════════════
#   LOAD MODEL
# ══════════════════════════════════════════
_model           = None
_scaler          = None
_label_encoder   = None
_feature_encoders= None
_feature_names   = None
_model_info      = None

def load_model():
    global _model, _scaler, _label_encoder
    global _feature_encoders, _feature_names, _model_info

    try:
        _model            = joblib.load(os.path.join(ML_DIR, "titan_model.pkl"))
        _scaler           = joblib.load(os.path.join(ML_DIR, "scaler.pkl"))
        _label_encoder    = joblib.load(os.path.join(ML_DIR, "label_encoder.pkl"))
        _feature_encoders = joblib.load(os.path.join(ML_DIR, "feature_encoders.pkl"))
        _feature_names    = joblib.load(os.path.join(ML_DIR, "feature_names.pkl"))

        with open(os.path.join(ML_DIR, "model_info.json")) as f:
            _model_info = json.load(f)

        print(f"[AI] Model loaded ✅")
        print(f"[AI] Accuracy: {_model_info.get('accuracy','?')}%")
        print(f"[AI] Classes: {_model_info.get('classes','?')}")
        return True

    except Exception as e:
        print(f"[AI] Failed to load model: {e}")
        return False


# ══════════════════════════════════════════
#   MAP Suricata → GUIDE features
# ══════════════════════════════════════════
def map_suricata_to_guide(suricata_alert: dict) -> dict:
    """
    Map Suricata eve.json alert fields
    to GUIDE dataset feature names
    """
    alert     = suricata_alert.get("alert", {})
    signature = alert.get("signature", "")
    category  = alert.get("category", "")
    sig_up    = signature.upper()

    # Map Category
    if any(k in sig_up for k in ["SSH","BRUTE","AUTH"]):
        guide_category = "Credential Access"
        mitre          = "T1110"
    elif any(k in sig_up for k in ["SCAN","NMAP","SWEEP"]):
        guide_category = "Discovery"
        mitre          = "T1046"
    elif any(k in sig_up for k in ["SQL","UNION","SELECT"]):
        guide_category = "InitialAccess"
        mitre          = "T1190"
    elif any(k in sig_up for k in ["MALWARE","TROJAN","BACKDOOR"]):
        guide_category = "Execution"
        mitre          = "T1204"
    elif any(k in sig_up for k in ["DNS","TUNNEL"]):
        guide_category = "CommandAndControl"
        mitre          = "T1071"
    elif any(k in sig_up for k in ["EXPLOIT","CVE","OVERFLOW"]):
        guide_category = "Execution"
        mitre          = "T1203"
    elif any(k in sig_up for k in ["STREAM","PACKET","RST","ACK"]):
        guide_category = "Discovery"
        mitre          = "T1046"
    else:
        guide_category = "Impact"
        mitre          = "T1499"

    # SuspicionLevel based on Suricata severity
    sev_num = alert.get("severity", 3)
    suspicion_map = {1: "High", 2: "Medium", 3: "Low", 4: "Informational"}
    suspicion = suspicion_map.get(sev_num, "Low")

    # EntityType
    src_ip = suricata_alert.get("src_ip", "")
    if src_ip:
        entity_type = "Ip"
    else:
        entity_type = "Process"

    return {
        "Category":          guide_category,
        "MitreTechniques":   mitre,
        "AlertTitle":        signature[:50] if signature else "Unknown",
        "EntityType":        entity_type,
        "EvidenceRole":      "Related",
        "SuspicionLevel":    suspicion,
        "LastVerdict":       "UNKNOWN",
        "CountryCode":       "UNKNOWN",
        "OSFamily":          "UNKNOWN",
        "ActionGrouped":     "UNKNOWN",
        "ActionGranular":    "UNKNOWN",
        "ThreatFamily":      "UNKNOWN",
        "ResourceType":      "UNKNOWN",
        "AntispamDirection": "UNKNOWN",
    }


# ══════════════════════════════════════════
#   PREDICT
# ══════════════════════════════════════════
def predict(suricata_alert: dict) -> dict:
    """
    Returns:
    {
        "prediction": "TruePositive" / "FalsePositive" / "BenignPositive",
        "confidence": 0.85,
        "ai_severity": "CRITICAL" / "HIGH" / "MEDIUM" / "LOW",
        "ai_score": 87
    }
    """
    # Default if model not loaded
    if _model is None:
        return {
            "prediction":  "Unknown",
            "confidence":  0.0,
            "ai_severity": "LOW",
            "ai_score":    30
        }

    try:
        # Map features
        features = map_suricata_to_guide(suricata_alert)

        # Encode each feature using saved encoders
        encoded = []
        for feat in _feature_names:
            val = str(features.get(feat, "UNKNOWN"))
            le  = _feature_encoders.get(feat)
            if le:
                # Handle unseen labels
                if val in le.classes_:
                    enc_val = le.transform([val])[0]
                else:
                    enc_val = 0  # UNKNOWN → 0
            else:
                enc_val = 0
            encoded.append(enc_val)

        # Scale
        X = np.array(encoded).reshape(1, -1)
        X_scaled = _scaler.transform(X)

        # Predict
        
try:
    _model.verbose = 0
    _model.n_jobs = 1
except Exception:
    pass

pred_idx   = _model.predict(X_scaled)[0]

        pred_proba = _model.predict_proba(X_scaled)[0]
        confidence = float(np.max(pred_proba))
        prediction = _label_encoder.inverse_transform([pred_idx])[0]

        # Map prediction → severity + score
        sev_map = {
            "TruePositive":   ("CRITICAL", 90),
            "FalsePositive":  ("LOW",      15),
            "BenignPositive": ("MEDIUM",   40),
        }
        ai_severity, base_score = sev_map.get(prediction, ("MEDIUM", 50))

        # Adjust score by confidence
        ai_score = int(base_score * confidence + base_score * (1 - confidence) * 0.5)
        ai_score = max(10, min(100, ai_score))

        return {
            "prediction":  prediction,
            "confidence":  round(confidence, 3),
            "ai_severity": ai_severity,
            "ai_score":    ai_score,
            "proba": {
                cls: round(float(p), 3)
                for cls, p in zip(_label_encoder.classes_, pred_proba)
            }
        }

    except Exception as e:
        return {
            "prediction":  "Error",
            "confidence":  0.0,
            "ai_severity": "LOW",
            "ai_score":    30,
            "error":       str(e)
        }


# ══════════════════════════════════════════
#   TEST
# ══════════════════════════════════════════
if __name__ == "__main__":
    print("╔══════════════════════════════════╗")
    print("║   TITAN AI Predictor — Test      ║")
    print("╚══════════════════════════════════╝")

    if not load_model():
        print("❌ Model not found!")
        exit(1)

    # Test cases
    test_alerts = [
        {
            "name": "SSH Brute Force",
            "alert": {
                "signature": "ET SCAN SSH BruteForce Tool",
                "category": "Attempted Information Leak",
                "severity": 1
            },
            "src_ip": "192.168.10.100",
            "dest_ip": "192.168.10.50"
        },
        {
            "name": "Port Scan",
            "alert": {
                "signature": "SURICATA STREAM Packet with invalid ack",
                "category": "Generic Protocol Command Decode",
                "severity": 3
            },
            "src_ip": "192.168.10.1",
            "dest_ip": "192.168.10.50"
        },
        {
            "name": "SQL Injection",
            "alert": {
                "signature": "ET WEB_SERVER SQL Injection UNION SELECT",
                "category": "Web Application Attack",
                "severity": 1
            },
            "src_ip": "10.0.0.5",
            "dest_ip": "192.168.10.50"
        },
        {
            "name": "Malware C2",
            "alert": {
                "signature": "ET MALWARE Trojan Backdoor Connection",
                "category": "Malware Command and Control",
                "severity": 1
            },
            "src_ip": "185.220.101.45",
            "dest_ip": "192.168.10.50"
        }
    ]

    print()
    for test in test_alerts:
        result = predict(test)
        icon   = {"TruePositive": "🔴", "FalsePositive": "🟢",
                  "BenignPositive": "🟡"}.get(result["prediction"], "⚪")
        print(f"  {icon} [{test['name']:20}]")
        print(f"     Prediction:  {result['prediction']}")
        print(f"     Confidence:  {result['confidence']*100:.1f}%")
        print(f"     AI Severity: {result['ai_severity']}")
        print(f"     AI Score:    {result['ai_score']}/100")
        print(f"     Proba:       {result.get('proba', {})}")
        print()
