import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any
from ml.feature_extractor import feature_extractor
from ml.models import model_ensemble
from core.mitigation_engine import mitigation_engine, MitigationAction

_executor = ThreadPoolExecutor(max_workers=4)

async def predict_traffic(raw_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Asynchronous non-blocking ML inference wrapper.
    Runs feature extraction and ensemble voting off the main asyncio loop.
    """
    loop = asyncio.get_running_loop()

    def _sync_predict():
        features = feature_extractor.extract_features(raw_data)
        is_attack, confidence, attack_type, model_votes = model_ensemble.predict(features)
        return is_attack, confidence, attack_type, model_votes

    is_attack, confidence, attack_type, model_votes = await loop.run_in_executor(
        _executor, _sync_predict
    )

    action = "ALLOW"
    mitigation_info = None

    if is_attack:
        if confidence > 0.90:
            action = "BLOCK_IP"
            source_ip = raw_data.get("source_ip", "192.168.1.100")
            mitigation_info = await mitigation_engine.execute_mitigation(
                action=MitigationAction.BLOCK,
                target_ip=source_ip,
                reason=f"High confidence ({confidence:.2f}) {attack_type} DDoS detected"
            )
        else:
            action = "RATE_LIMIT"

    return {
        "source_ip": raw_data.get("source_ip", "0.0.0.0"),
        "is_attack": is_attack,
        "attack_type": attack_type,
        "confidence": round(confidence, 4),
        "action": action,
        "model_votes": model_votes,
        "mitigation_info": mitigation_info
    }
