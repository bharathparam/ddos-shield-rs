# Model Compatibility Report — `ddos-shield-ai`

- **Deployed Model:** `models/ensemble.json` (`schema_version = 1`, `model_version = "2.1.0"`, `n_features = 15`, 100 RF trees + 100 XGBoost trees).
- **Validation:** `EnsembleModel::validate` rejects unsupported `schema_version`, `n_features == 0`, or empty tree ensembles; `debug_assert_eq!(features.len(), self.n_features)` guards feature dimensions.
- **Parity:** 500/500 (100.00%) classification agreement with `0.00000000` max probability difference against Python `.joblib` models.
- **HTTP-Only Schema:** `extract_http_features` (`HTTP_FEATURE_COUNT = 6`) is separated from the 15-feature network schema.
