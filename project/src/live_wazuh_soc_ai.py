import json
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import joblib
import ollama
import pandas as pd


# =========================
# CONFIG
# =========================

PROJECT_DIR = Path(__file__).resolve().parents[1]

# On Linux endpoint/server:
SURICATA_EVE_PATH = "/var/log/suricata/eve.json"

# For Windows test, change it like this:
# SURICATA_EVE_PATH = r"C:\Users\wisse\Desktop\SOC_AI_PROJECT\eve.json"

WINDOW_SECONDS = 60

MODEL_PATH = PROJECT_DIR / "model" / "isolation_forest_soc_model.pkl"
SCALER_PATH = PROJECT_DIR / "model" / "soc_scaler.pkl"
SCALER_INPUT_FEATURES_PATH = PROJECT_DIR / "meta" / "soc_scaler_input_features.pkl"
MODEL_FEATURES_PATH = PROJECT_DIR / "meta" / "soc_model_features.pkl"
NORMAL_STATE_PATH = PROJECT_DIR / "meta" / "soc_normal_state.pkl"

OLLAMA_MODEL = "llama3.1:8b"

REPORT_DIR = PROJECT_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)


# =========================
# LOAD MODEL FILES
# =========================

model = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)
scaler_input_features = joblib.load(SCALER_INPUT_FEATURES_PATH)
model_features = joblib.load(MODEL_FEATURES_PATH)
normal_state = joblib.load(NORMAL_STATE_PATH)


# =========================
# LIVE FEATURE STORAGE
# =========================

traffic_state = defaultdict(lambda: {
    "http_total_requests": 0,
    "http_unique_dest_ips": set(),
    "http_unique_sites": set(),
    "http_unique_urls": set(),
    "http_unique_user_agents": set(),
    "http_total_bytes": 0,
    "http_errors_404": 0,
    "http_errors_403": 0,
    "http_server_errors": 0,
    "http_post_requests": 0,
    "http_get_requests": 0,

    "dns_total_queries": 0,
    "dns_unique_domains": set(),
    "dns_unique_servers": set(),
})


# =========================
# HELPERS
# =========================

def get_nested(data, path, default=None):
    """
    Safely get nested JSON fields.
    Example: get_nested(event, ["http", "status"])
    """
    current = data

    for key in path:
        if not isinstance(current, dict):
            return default
        current = current.get(key)

    return current if current is not None else default


def safe_filename(value):
    return str(value).replace(":", "_").replace(".", "_").replace("/", "_").replace("\\", "_")


def update_features_from_suricata_event(event):
    """
    Convert raw Suricata event into our live feature counters.
    """

    src_ip = event.get("src_ip")
    dest_ip = event.get("dest_ip")
    event_type = event.get("event_type")

    if not src_ip:
        return

    state = traffic_state[src_ip]

    # HTTP events
    if event_type == "http":
        state["http_total_requests"] += 1

        if dest_ip:
            state["http_unique_dest_ips"].add(dest_ip)

        hostname = get_nested(event, ["http", "hostname"])
        url = get_nested(event, ["http", "url"])
        user_agent = get_nested(event, ["http", "http_user_agent"])
        method = get_nested(event, ["http", "http_method"])
        status = get_nested(event, ["http", "status"])

        if hostname:
            state["http_unique_sites"].add(hostname)

        if url:
            state["http_unique_urls"].add(url)

        if user_agent:
            state["http_unique_user_agents"].add(user_agent)

        if method == "POST":
            state["http_post_requests"] += 1

        if method == "GET":
            state["http_get_requests"] += 1

        try:
            status = int(status)
            if status == 404:
                state["http_errors_404"] += 1
            if status == 403:
                state["http_errors_403"] += 1
            if status >= 500:
                state["http_server_errors"] += 1
        except Exception:
            pass

        # Try to estimate bytes from flow
        bytes_to_server = get_nested(event, ["flow", "bytes_toserver"], 0)
        bytes_to_client = get_nested(event, ["flow", "bytes_toclient"], 0)

        try:
            state["http_total_bytes"] += int(bytes_to_server) + int(bytes_to_client)
        except Exception:
            pass

    # DNS events
    elif event_type == "dns":
        state["dns_total_queries"] += 1

        if dest_ip:
            state["dns_unique_servers"].add(dest_ip)

        domain = get_nested(event, ["dns", "rrname"])
        if domain:
            state["dns_unique_domains"].add(domain)


def build_feature_rows():
    """
    Convert live counters into the same style of dataframe row used by the ML model.
    One row per source IP.
    """

    rows = []
    now = datetime.now().isoformat()

    for src_ip, state in traffic_state.items():
        http_total = state["http_total_requests"]
        dns_total = state["dns_total_queries"]

        http_unique_urls = len(state["http_unique_urls"])
        dns_unique_domains = len(state["dns_unique_domains"])

        row = {
            "_time": now,
            "src_ip": src_ip,

            # In live mode we do not have your original manual suspicious_score,
            # so we start with 0. The ML anomaly score will still be calculated.
            "suspicious_score": 0,

            "http_total_requests": http_total,
            "http_unique_dest_ips": len(state["http_unique_dest_ips"]),
            "http_unique_sites": len(state["http_unique_sites"]),
            "http_unique_urls": http_unique_urls,
            "http_unique_url_rate": http_unique_urls / http_total if http_total > 0 else 0,
            "http_unique_user_agents": len(state["http_unique_user_agents"]),
            "http_total_bytes": state["http_total_bytes"],
            "http_avg_bytes": state["http_total_bytes"] / http_total if http_total > 0 else 0,

            "http_errors_404": state["http_errors_404"],
            "http_404_rate": state["http_errors_404"] / http_total if http_total > 0 else 0,

            "http_errors_403": state["http_errors_403"],
            "http_403_rate": state["http_errors_403"] / http_total if http_total > 0 else 0,

            "http_server_errors": state["http_server_errors"],

            "http_post_requests": state["http_post_requests"],
            "http_post_rate": state["http_post_requests"] / http_total if http_total > 0 else 0,

            "http_get_requests": state["http_get_requests"],

            "dns_total_queries": dns_total,
            "dns_unique_domains": dns_unique_domains,
            "dns_domain_diversity_rate": dns_unique_domains / dns_total if dns_total > 0 else 0,
            "dns_unique_servers": len(state["dns_unique_servers"]),
        }

        rows.append(row)

    return pd.DataFrame(rows)


def reset_window():
    traffic_state.clear()


def prepare_features_for_model(row):
    """
    Same logic as your deployment script:
    raw row -> scaler input -> scaled -> model features.
    """

    row_df = pd.DataFrame([row])

    for col in scaler_input_features:
        if col not in row_df.columns:
            row_df[col] = 0

    X_raw = row_df[scaler_input_features]

    X_scaled = scaler.transform(X_raw)
    X_scaled_df = pd.DataFrame(X_scaled, columns=scaler_input_features)

    for col in model_features:
        if col not in X_scaled_df.columns:
            X_scaled_df[col] = 0

    X_model = X_scaled_df[model_features]

    return X_model


def compare_alert(row):
    abnormal_features = []

    for feature, stats in normal_state.items():
        if feature not in row:
            continue

        try:
            value = float(row[feature])
            mean = float(stats["mean"])
            std = float(stats["std"])
        except Exception:
            continue

        if std == 0:
            continue

        z_score = (value - mean) / std

        if z_score > 2:
            abnormal_features.append(f"{feature} is unusually high")
        elif z_score < -2:
            abnormal_features.append(f"{feature} is unusually low")

    if not abnormal_features:
        abnormal_features.append("The overall traffic pattern was anomalous, but no single feature exceeded the threshold.")

    return abnormal_features


def calculate_risk_level(alert):
    anomaly_score = float(alert.get("anomaly_score", 0))
    suspicious_score = float(alert.get("suspicious_score", 0))

    if anomaly_score < -0.20 or suspicious_score >= 5:
        return "High"
    elif anomaly_score < -0.08 or suspicious_score >= 3:
        return "Medium"
    else:
        return "Low"


def generate_soc_report(alert):
    prompt = f"""
You are a SOC analyst assistant.

Generate a SOC incident report using ONLY the alert data provided.
Do not invent usernames, domains, malware names, hostnames, tools, or timestamps.
If information is missing, write "Not provided".

Alert data:
- Timestamp: {alert.get("_time", "Not provided")}
- Source IP: {alert.get("src_ip", "Not provided")}
- ML prediction: {alert.get("ai_alert", "Not provided")}
- Anomaly score: {alert.get("anomaly_score", "Not provided")}
- Suspicious score: {alert.get("suspicious_score", "Not provided")}
- Risk level: {alert.get("risk_level", "Not provided")}

HTTP indicators:
- HTTP total requests: {alert.get("http_total_requests", "Not provided")}
- HTTP unique destination IPs: {alert.get("http_unique_dest_ips", "Not provided")}
- HTTP unique sites: {alert.get("http_unique_sites", "Not provided")}
- HTTP unique URLs: {alert.get("http_unique_urls", "Not provided")}
- HTTP unique URL rate: {alert.get("http_unique_url_rate", "Not provided")}
- HTTP 404 rate: {alert.get("http_404_rate", "Not provided")}
- HTTP POST rate: {alert.get("http_post_rate", "Not provided")}
- HTTP total bytes: {alert.get("http_total_bytes", "Not provided")}
- HTTP average bytes: {alert.get("http_avg_bytes", "Not provided")}

DNS indicators:
- DNS total queries: {alert.get("dns_total_queries", "Not provided")}
- DNS unique domains: {alert.get("dns_unique_domains", "Not provided")}
- DNS unique servers: {alert.get("dns_unique_servers", "Not provided")}

Abnormal features detected:
{alert.get("abnormal_features", "Not provided")}

Report format:
1. Incident title
2. Executive summary
3. Technical analysis
4. Why the ML model triggered the alert
5. Possible attack hypothesis
6. Risk level
7. Recommended SOC actions
8. Final analyst note
"""

    response = ollama.chat(
        model=OLLAMA_MODEL,
        messages=[
            {
                "role": "system",
                "content": "You are a cybersecurity SOC report generator. You must not invent facts."
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        options={"temperature": 0.2}
    )

    return response["message"]["content"]


def save_report(alert, report):
    src_ip = safe_filename(alert.get("src_ip", "unknown_ip"))
    now = datetime.now().strftime("%Y%m%d_%H%M%S")

    report_path = REPORT_DIR / f"live_soc_report_{src_ip}_{now}.txt"

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)

    return report_path


def process_window():
    """
    Every WINDOW_SECONDS:
    1. Build features from traffic
    2. Run model
    3. Trigger Ollama for anomalies
    """

    df_live = build_feature_rows()

    if df_live.empty:
        print("[INFO] No HTTP/DNS traffic in this window.")
        return

    print(f"[INFO] Processing {len(df_live)} source IPs...")

    for _, row in df_live.iterrows():
        alert = row.to_dict()

        X_model = prepare_features_for_model(alert)

        prediction = model.predict(X_model)[0]
        anomaly_score = model.decision_function(X_model)[0]

        alert["anomaly_prediction"] = int(prediction)
        alert["anomaly_score"] = float(anomaly_score)
        alert["ai_alert"] = "Anomaly" if prediction == -1 else "Normal"

        if prediction == -1:
            alert["abnormal_features"] = compare_alert(alert)
            alert["risk_level"] = calculate_risk_level(alert)

            print(f"[ALERT] Live anomaly detected from {alert.get('src_ip')}")
            print("[OLLAMA] Generating SOC report...")

            report = generate_soc_report(alert)
            path = save_report(alert, report)

            print(f"[SAVED] {path}")

        else:
            print(f"[NORMAL] {alert.get('src_ip')}")

    reset_window()


def follow_file(path):
    """
    Live tail -f style reader.
    """

    print(f"[INFO] Watching: {path}")
    print(f"[INFO] Window size: {WINDOW_SECONDS} seconds")

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, 2)

        last_window_time = time.time()

        while True:
            line = f.readline()

            if line:
                try:
                    event = json.loads(line)
                    update_features_from_suricata_event(event)
                except json.JSONDecodeError:
                    pass

            if time.time() - last_window_time >= WINDOW_SECONDS:
                process_window()
                last_window_time = time.time()

            time.sleep(0.1)


if __name__ == "__main__":
    follow_file(SURICATA_EVE_PATH)
