import argparse
from datetime import datetime
from pathlib import Path

import joblib
import ollama
import pandas as pd


# =========================
# Config
# =========================

PROJECT_DIR = Path(__file__).resolve().parents[1]

MODEL_PATH = PROJECT_DIR / "model" / "isolation_forest_soc_model.pkl"
SCALER_PATH = PROJECT_DIR / "model" / "soc_scaler.pkl"
SCALER_INPUT_FEATURES_PATH = PROJECT_DIR / "meta" / "soc_scaler_input_features.pkl"
MODEL_FEATURES_PATH = PROJECT_DIR / "meta" / "soc_model_features.pkl"
NORMAL_STATE_PATH = PROJECT_DIR / "meta" / "soc_normal_state.pkl"

OLLAMA_MODEL = "llama3.1:8b"

REPORT_DIR = PROJECT_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)


# =========================
# Load saved ML objects
# =========================

model = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)
scaler_input_features = joblib.load(SCALER_INPUT_FEATURES_PATH)
model_features = joblib.load(MODEL_FEATURES_PATH)
normal_state = joblib.load(NORMAL_STATE_PATH)


# =========================
# Helper functions
# =========================

def safe_filename(value):
    """
    Make IP/time safe for Windows filenames.
    """
    return str(value).replace(":", "_").replace(".", "_").replace("/", "_").replace("\\", "_")


def prepare_event_features(row):
    """
    Prepare one event row for the scaler and ML model.

    Important:
    - The scaler expects the original features used during scaler.fit_transform(X)
    - The model expects the final features used during model.fit(df_x_scaled)
    """

    row_df = pd.DataFrame([row])

    # Add missing scaler columns as 0
    for col in scaler_input_features:
        if col not in row_df.columns:
            row_df[col] = 0

    # Keep only scaler input columns, same order as training
    X_raw = row_df[scaler_input_features]

    # Scale
    X_scaled = scaler.transform(X_raw)
    X_scaled_df = pd.DataFrame(X_scaled, columns=scaler_input_features)

    # Add missing model columns as 0 just in case
    for col in model_features:
        if col not in X_scaled_df.columns:
            X_scaled_df[col] = 0

    # Keep only model columns, same order as training
    X_model = X_scaled_df[model_features]

    return X_model


def compare_alert(row):
    """
    Compare alert values to normal baseline.
    Returns abnormal features, similar to your notebook logic.
    """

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
        abnormal_features.append("No single feature exceeded the abnormal threshold, but the overall pattern was anomalous.")

    return abnormal_features


def calculate_risk_level(alert):
    """
    Simple risk level logic based on ML anomaly score and suspicious_score.
    More negative anomaly_score = more abnormal for IsolationForest.
    """

    anomaly_score = float(alert.get("anomaly_score", 0))
    suspicious_score = float(alert.get("suspicious_score", 0))

    if anomaly_score < -0.20 or suspicious_score >= 5:
        return "High"
    elif anomaly_score < -0.08 or suspicious_score >= 3:
        return "Medium"
    else:
        return "Low"


def generate_soc_report(alert):
    """
    Call Ollama/Llama to generate the SOC report.
    """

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
- HTTP unique URL rate: {alert.get("http_unique_url_rate", "Not provided")}
- HTTP 404 rate: {alert.get("http_404_rate", "Not provided")}
- HTTP POST rate: {alert.get("http_post_rate", "Not provided")}
- HTTP total bytes: {alert.get("http_total_bytes", "Not provided")}
- HTTP average bytes: {alert.get("http_avg_bytes", "Not provided")}

DNS indicators:
- DNS total queries: {alert.get("dns_total_queries", "Not provided")}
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

Keep the report professional, clear, and useful for a SOC analyst.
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
        options={
            "temperature": 0.2
        }
    )

    return response["message"]["content"]


def save_report(alert, report):
    """
    Save generated report to reports/ folder.
    """

    src_ip = safe_filename(alert.get("src_ip", "unknown_ip"))
    event_time = safe_filename(alert.get("_time", "unknown_time"))
    now = datetime.now().strftime("%Y%m%d_%H%M%S")

    filename = REPORT_DIR / f"soc_report_{src_ip}_{event_time}_{now}.txt"

    with open(filename, "w", encoding="utf-8") as f:
        f.write(report)

    return filename


def process_event(row):
    """
    Main trigger function.

    1. Takes one event/log row
    2. Runs ML prediction
    3. If anomaly is detected, triggers Ollama
    4. Saves SOC report
    """

    alert = dict(row)

    X_model = prepare_event_features(alert)

    prediction = model.predict(X_model)[0]
    anomaly_score = model.decision_function(X_model)[0]

    alert["anomaly_prediction"] = int(prediction)
    alert["anomaly_score"] = float(anomaly_score)
    alert["ai_alert"] = "Anomaly" if prediction == -1 else "Normal"

    # This is the trigger
    if prediction == -1:
        alert["abnormal_features"] = compare_alert(alert)
        alert["risk_level"] = calculate_risk_level(alert)

        print(f"[ALERT] Anomaly detected from src_ip={alert.get('src_ip', 'unknown')}")
        print("[OLLAMA] Generating SOC report...")

        report = generate_soc_report(alert)
        report_path = save_report(alert, report)

        print(f"[SAVED] Report saved to: {report_path}")

        return {
            "alert": alert,
            "report": report,
            "report_path": str(report_path)
        }

    print(f"[NORMAL] No report generated for src_ip={alert.get('src_ip', 'unknown')}")
    return None


def process_csv(csv_path, max_reports=None):
    """
    Process a CSV file and generate reports only for anomalies.
    """

    df = pd.read_csv(csv_path)

    print(f"[INFO] Loaded {len(df)} rows from {csv_path}")

    generated_reports = []

    for index, row in df.iterrows():
        result = process_event(row.to_dict())

        if result is not None:
            generated_reports.append(result)

            if max_reports is not None and len(generated_reports) >= max_reports:
                print(f"[INFO] Max reports reached: {max_reports}")
                break

    print(f"[DONE] Generated {len(generated_reports)} SOC reports.")
    return generated_reports


# =========================
# Main
# =========================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC AI ML trigger + Ollama report generator")

    parser.add_argument(
        "--csv",
        type=str,
        default=str(PROJECT_DIR / "dataset" / "soc.csv"),
        help="Path to CSV file containing SOC features"
    )

    parser.add_argument(
        "--max-reports",
        type=int,
        default=3,
        help="Maximum number of anomaly reports to generate"
    )

    args = parser.parse_args()

    process_csv(args.csv, max_reports=args.max_reports)
