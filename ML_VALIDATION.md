# ML Validation Report — `ddos-shield-ai`

**Evaluation Partition:** 500 held-out synthetic flow samples (`random.seed(99)`, 250 Normal / 250 Attack).

## `Network15` (`ensemble.json`)
- **Confusion Matrix:** `TP = 250`, `FP = 0`, `TN = 250`, `FN = 0`
- **Accuracy:** `1.0000` | **Precision:** `1.0000` | **Recall:** `1.0000` | **F1:** `1.0000`
- **Latency (via PyO3):** `1.14 µs/call`

## Limitations
- Results reflect synthetic held-out fixtures; real-world public intrusion datasets (CIC-DDoS2019 / CICIDS2017) must be evaluated offline before claiming production-grade accuracy.
