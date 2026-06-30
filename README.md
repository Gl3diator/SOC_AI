[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=plastic&logo=python&logoColor=white)](https://www.python.org/)
[![Suricata](https://img.shields.io/badge/Suricata-IDS%2FNSM-D71920?style=plastic)](https://suricata.io/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-Isolation%20Forest-F7931E?style=plastic)](https://scikit-learn.org/)
[![Ollama](https://img.shields.io/badge/Ollama-Local%20LLM-111111?style=plastic)](https://ollama.com/)
[![GPL-3.0 License](https://img.shields.io/badge/LICENSE-GPL3.0-blue?style=plastic)](LICENSE)

<div align="center">
  <h1>SOC AI Assistant</h1>
  <h6>Live Suricata network anomaly detection with local LLM-based SOC reporting</h6>
  <br />
</div>

<p align="center">
  <a href="#overview">Overview</a> .
  <a href="#key-features">Key Features</a> .
  <a href="#architecture">Architecture</a> .
  <a href="#model-artifacts">Model Artifacts</a> .
  <a href="#usage">Usage</a> .
  <a href="#repository-layout">Repository Layout</a> .
  <a href="#limitations">Limitations</a> .
  <a href="#contributing">Contributing</a> .
  <a href="#license">License</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Pandas-Data%20Processing-150458?style=for-the-badge&logo=pandas&logoColor=white"/>
  <img src="https://img.shields.io/badge/Isolation%20Forest-Anomaly%20Detection-success?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/Suricata-eve.json-informational?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/LLM-Local%20Reports-3DA639?style=for-the-badge"/>
</p>

## Overview

**SOC AI Assistant** is a cybersecurity AI prototype that monitors network activity, extracts HTTP and DNS behavior from Suricata `eve.json`, detects anomalous traffic with an Isolation Forest model, and generates SOC-style incident reports using a local Ollama/Llama model.

The current implementation uses **Suricata directly**. Wazuh integration is a future improvement and is not part of the active runtime pipeline.

## Key Features

- Live Suricata `eve.json` reader.
- Per-source-IP HTTP and DNS feature aggregation.
- Isolation Forest anomaly detection.
- StandardScaler-based inference using saved training feature order.
- Risk level assignment from anomaly score and suspicious score.
- Local Ollama/Llama report generation.
- CSV replay mode for testing existing SOC feature rows.
- Example generated SOC reports in `project/reports/`.

## Architecture

```text
Network traffic
        |
        v
Suricata IDS / NSM
        |
        v
/var/log/suricata/eve.json
        |
        v
project/src/live_wazuh_soc_ai.py
        |
        v
HTTP/DNS feature aggregation per source IP
        |
        v
Isolation Forest anomaly prediction
        |
        v
Ollama/Llama SOC report generation
        |
        v
project/reports/
```

## Feature Set

| Feature | Meaning |
| ------- | ------- |
| `http_total_requests` | Number of HTTP requests observed for a source IP. |
| `http_unique_url_rate` | Ratio of unique URLs to total HTTP requests. |
| `http_404_rate` | Ratio of HTTP 404 responses to total HTTP requests. |
| `http_post_rate` | Ratio of POST requests to total HTTP requests. |
| `http_total_bytes` | Estimated HTTP bytes from Suricata flow data. |
| `http_avg_bytes` | Average bytes per HTTP request. |
| `dns_total_queries` | Number of DNS queries observed. |
| `dns_unique_domains` | Number of unique queried domains. |
| `dns_unique_servers` | Number of unique DNS servers contacted. |

## Model Artifacts

| Path | Purpose |
| ---- | ------- |
| `project/model/isolation_forest_soc_model.pkl` | Trained Isolation Forest model. |
| `project/model/soc_scaler.pkl` | StandardScaler used at inference time. |
| `project/meta/soc_scaler_input_features.pkl` | Raw feature order expected by the scaler. |
| `project/meta/soc_model_features.pkl` | Scaled feature order expected by the model. |
| `project/meta/soc_normal_state.pkl` | Baseline statistics used to explain abnormal features. |
| `project/meta/features.json` | Human-readable copy of feature metadata. |

## Usage

### 1. Install Python Dependencies

```bash
cd soc_ai_git/project
chmod +x setup
./setup
source venv/bin/activate
```

### 2. Test Artifact Loading

```bash
python script/test_model_load.py
```

Expected final line:

```text
Model loaded successfully
```

### 3. Replay CSV Rows

```bash
python src/soc_trigger.py --csv dataset/soc.csv --max-reports 3
```

This processes existing SOC feature rows and generates reports only for anomalous rows.

### 4. Run Live Suricata Pipeline

Install and start Suricata first, then run:

```bash
sudo ./venv/bin/python src/live_wazuh_soc_ai.py
```

By default, the live script watches:

```text
/var/log/suricata/eve.json
```

### 5. Generate Controlled Lab Traffic

```bash
for i in {1..120}; do
  curl -s -o /dev/null "http://example.com/notfound_$i"
done

for i in {1..120}; do
  nslookup "test-$i.invalid" > /dev/null 2>&1
done
```

## Repository Layout

```text
soc_ai_git/
├── AUTHORS
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
├── SECURITY.md
├── project/
│   ├── dataset/
│   ├── meta/
│   ├── model/
│   ├── notebooks/
│   ├── reports/
│   ├── requirements.txt
│   ├── script/
│   ├── setup
│   └── src/
└── res/
    └── img/
```

## Limitations

- The trained model was created from an offline SOC dataset, while the live pipeline consumes Suricata events.
- The model flags anomalies but does not prove a specific attack type.
- Ollama/Llama generation speed depends heavily on VM CPU/RAM/GPU resources.
- Wazuh dashboard ingestion is not implemented yet.
- The live pipeline focuses on HTTP and DNS event types.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the expected workflow.

## License

This repository is licensed under the **GPL-3.0 License**. See [LICENSE](LICENSE).
