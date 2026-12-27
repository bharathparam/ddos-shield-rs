import os
import logging
from typing import Tuple
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier, IsolationForest, GradientBoostingClassifier

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

try:
    import xgboost as xgb
    HAS_XGBOOST = True
except Exception as e:
    HAS_XGBOOST = False
    logger.warning(f"XGBoost import failed ({e}). Falling back to GradientBoostingClassifier.")

MODELS_DIR = os.path.join(os.path.dirname(__file__), "models")

def generate_synthetic_cic_ddos_dataset(n_samples: int = 5000) -> Tuple[np.ndarray, np.ndarray]:
    """Generates synthetic dataset structured like CIC-DDoS2019 features."""
    np.random.seed(42)
    n_normal = n_samples // 2
    n_attack = n_samples - n_normal

    # Normal traffic distribution
    normal_pps = np.random.normal(loc=3000, scale=1000, size=n_normal)
    normal_bpp = np.random.normal(loc=600, scale=150, size=n_normal)
    normal_syn = np.random.normal(loc=0.1, scale=0.05, size=n_normal)
    normal_ack = np.random.normal(loc=0.8, scale=0.1, size=n_normal)
    normal_udp = np.random.normal(loc=0.05, scale=0.02, size=n_normal)
    normal_icmp = np.random.normal(loc=0.01, scale=0.005, size=n_normal)
    normal_ip_ent = np.random.normal(loc=4.5, scale=0.5, size=n_normal)
    normal_port_ent = np.random.normal(loc=3.5, scale=0.5, size=n_normal)
    normal_dur = np.random.normal(loc=5.0, scale=2.0, size=n_normal)
    normal_pkt_std = np.random.normal(loc=200, scale=50, size=n_normal)
    normal_iat_mean = np.random.normal(loc=0.1, scale=0.02, size=n_normal)
    normal_iat_std = np.random.normal(loc=0.02, scale=0.005, size=n_normal)
    normal_ttl_var = np.random.normal(loc=1.5, scale=0.5, size=n_normal)
    normal_syn_cnt = normal_pps * normal_syn
    normal_rst_cnt = np.random.normal(loc=10, scale=5, size=n_normal)

    X_normal = np.column_stack([
        normal_pps, normal_bpp, normal_syn, normal_ack, normal_udp, normal_icmp,
        normal_ip_ent, normal_port_ent, normal_dur, normal_pkt_std,
        normal_iat_mean, normal_iat_std, normal_ttl_var, normal_syn_cnt, normal_rst_cnt
    ])
    y_normal = np.zeros(n_normal, dtype=int)

    # Attack traffic distribution (SYN Flood, HTTP Flood, UDP Amp)
    attack_pps = np.random.uniform(low=12000, high=150000, size=n_attack)
    attack_bpp = np.random.uniform(low=40, high=1500, size=n_attack)
    attack_syn = np.random.uniform(low=1.5, high=8.0, size=n_attack)
    attack_ack = np.random.uniform(low=0.01, high=0.1, size=n_attack)
    attack_udp = np.random.uniform(low=0.1, high=0.8, size=n_attack)
    attack_icmp = np.random.uniform(low=0.01, high=0.1, size=n_attack)
    attack_ip_ent = np.random.uniform(low=0.5, high=2.0, size=n_attack)
    attack_port_ent = np.random.uniform(low=0.5, high=1.5, size=n_attack)
    attack_dur = np.random.uniform(low=10.0, high=120.0, size=n_attack)
    attack_pkt_std = np.random.uniform(low=10.0, high=50.0, size=n_attack)
    attack_iat_mean = np.random.uniform(low=0.00001, high=0.001, size=n_attack)
    attack_iat_std = np.random.uniform(low=0.000001, high=0.0001, size=n_attack)
    attack_ttl_var = np.random.uniform(low=0.01, high=0.5, size=n_attack)
    attack_syn_cnt = attack_pps * attack_syn
    attack_rst_cnt = np.random.uniform(low=0.0, high=2.0, size=n_attack)

    X_attack = np.column_stack([
        attack_pps, attack_bpp, attack_syn, attack_ack, attack_udp, attack_icmp,
        attack_ip_ent, attack_port_ent, attack_dur, attack_pkt_std,
        attack_iat_mean, attack_iat_std, attack_ttl_var, attack_syn_cnt, attack_rst_cnt
    ])
    y_attack = np.ones(n_attack, dtype=int)

    X = np.vstack([X_normal, X_attack])
    y = np.concatenate([y_normal, y_attack])
    return X, y

def train_and_save_models():
    os.makedirs(MODELS_DIR, exist_ok=True)
    logger.info("Generating synthetic CIC-DDoS2019 training dataset...")
    X, y = generate_synthetic_cic_ddos_dataset()

    logger.info("Training Random Forest Classifier...")
    rf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    rf.fit(X, y)
    joblib.dump(rf, os.path.join(MODELS_DIR, "random_forest.joblib"))

    logger.info("Training XGBoost / Gradient Boosting Classifier...")
    if HAS_XGBOOST:
        xgb_model = xgb.XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1, random_state=42)
    else:
        xgb_model = GradientBoostingClassifier(n_estimators=100, max_depth=6, learning_rate=0.1, random_state=42)
    xgb_model.fit(X, y)
    joblib.dump(xgb_model, os.path.join(MODELS_DIR, "xgboost.joblib"))

    logger.info("Training Isolation Forest Anomaly Detector...")
    iso = IsolationForest(n_estimators=100, contamination=0.1, random_state=42)
    iso.fit(X[y == 0]) # Fit on normal data
    joblib.dump(iso, os.path.join(MODELS_DIR, "isolation_forest.joblib"))

    logger.info(f"All ML models successfully trained and saved to {MODELS_DIR}")

if __name__ == "__main__":
    train_and_save_models()
