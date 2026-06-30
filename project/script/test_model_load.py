from pathlib import Path

import joblib


PROJECT_DIR = Path(__file__).resolve().parents[1]

artifacts = {
    "model": PROJECT_DIR / "model" / "isolation_forest_soc_model.pkl",
    "scaler": PROJECT_DIR / "model" / "soc_scaler.pkl",
    "scaler_input_features": PROJECT_DIR / "meta" / "soc_scaler_input_features.pkl",
    "model_features": PROJECT_DIR / "meta" / "soc_model_features.pkl",
    "normal_state": PROJECT_DIR / "meta" / "soc_normal_state.pkl",
}

for name, path in artifacts.items():
    joblib.load(path)
    print(f"{name}: loaded {path}")

print("Model loaded successfully")
