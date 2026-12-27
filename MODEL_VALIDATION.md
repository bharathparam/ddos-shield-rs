# ML Model Validation — `ddos-shield-ai`

**Dataset:** 500 held-out synthetic flow samples (250 Normal, 250 Attack; `random.seed(42)`).  
**Models:** 100-tree Random Forest + 100-tree XGBoost (`models/ensemble.json` vs `ml/models/*.joblib`).

- **Classification Agreement (Python vs Rust):** **500 / 500 (100.00%)**
- **Max Probability Difference:** **0.00000000**
- **Confusion Matrix (Rust):** `TP=250`, `FP=0`, `TN=250`, `FN=0`
- **Precision:** `1.0000` | **Recall:** `1.0000` | **F1:** `1.0000`
