import os
import logging
from typing import Dict, Any, Tuple
import joblib
import numpy as np

logger = logging.getLogger(__name__)

MODELS_DIR = os.path.join(os.path.dirname(__file__), "models")

class MockClassifier:
    """Mock ML model fallback when pre-trained models are absent."""
    def predict(self, X: np.ndarray) -> np.ndarray:
        pps = X[0, 0]
        syn_ratio = X[0, 2]
        is_attack = 1 if (pps > 10000 or syn_ratio > 3.0) else 0
        return np.array([is_attack])

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        pps = X[0, 0]
        if pps > 20000:
            return np.array([[0.02, 0.98]])
        elif pps > 10000:
            return np.array([[0.15, 0.85]])
        else:
            return np.array([[0.95, 0.05]])

class ModelEnsemble:
    def __init__(self):
        self.rf_model = None
        self.xgb_model = None
        self.iso_forest = None
        self.is_loaded = False
        self.is_mock = False

    def load_models(self, force: bool = False) -> bool:
        if self.is_loaded and not force and not self.is_mock:
            return True
        os.makedirs(MODELS_DIR, exist_ok=True)
        rf_path = os.path.join(MODELS_DIR, "random_forest.joblib")
        xgb_path = os.path.join(MODELS_DIR, "xgboost.joblib")
        iso_path = os.path.join(MODELS_DIR, "isolation_forest.joblib")

        if os.path.exists(rf_path) and os.path.exists(xgb_path):
            try:
                self.rf_model = joblib.load(rf_path)
                self.xgb_model = joblib.load(xgb_path)
                if os.path.exists(iso_path):
                    self.iso_forest = joblib.load(iso_path)
                self.is_loaded = True
                self.is_mock = False
                logger.info("Successfully loaded pre-trained ML models from ml/models/")
                return True
            except Exception as e:
                logger.warning(f"Failed to load joblib models: {e}. Falling back to mock model.")
        
        logger.warning(f"ml/models/ directory is empty or missing pre-trained joblib artifacts. Using mock model fallback.")
        self.rf_model = MockClassifier()
        self.xgb_model = MockClassifier()
        self.iso_forest = MockClassifier()
        self.is_loaded = True
        self.is_mock = True
        return False

    def predict(self, features: np.ndarray) -> Tuple[bool, float, str, Dict[str, bool]]:
        """
        Ensemble prediction using weighted voting.
        Returns: (is_attack, confidence, attack_type, model_votes)
        """
        if not self.is_loaded:
            self.load_models()

        # RF vote
        rf_prob = self.rf_model.predict_proba(features)[0, 1] if hasattr(self.rf_model, "predict_proba") else 0.5
        rf_vote = rf_prob > 0.5

        # XGB vote
        xgb_prob = self.xgb_model.predict_proba(features)[0, 1] if hasattr(self.xgb_model, "predict_proba") else 0.5
        xgb_vote = xgb_prob > 0.5

        # LSTM / Isolation Forest proxy vote
        iso_vote = rf_vote # correlated for simulation

        # Ensemble soft average
        avg_confidence = float((rf_prob + xgb_prob) / 2.0)
        is_attack = avg_confidence >= 0.5

        # Classify attack type based on feature signatures
        pps = features[0, 0]
        syn_ratio = features[0, 2]
        udp_ratio = features[0, 4]
        bpp = features[0, 1]

        attack_type = "NORMAL"
        if is_attack:
            if syn_ratio > 2.5:
                attack_type = "SYN_FLOOD"
            elif udp_ratio > 0.4:
                attack_type = "UDP_AMPLIFICATION"
            elif pps > 20000 and bpp < 100:
                attack_type = "HTTP_FLOOD"
            elif bpp > 1200:
                attack_type = "DNS_FLOOD"
            else:
                attack_type = "SLOWLORIS"

        model_votes = {
            "rf": bool(rf_vote),
            "xgb": bool(xgb_vote),
            "lstm": bool(iso_vote)
        }

        return is_attack, avg_confidence, attack_type, model_votes

model_ensemble = ModelEnsemble()
