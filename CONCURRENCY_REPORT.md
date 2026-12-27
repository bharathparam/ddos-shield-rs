# Concurrency Report — `ddos-shield-ai`

1. **Atomic Model State:** Replaced separate `current`/`previous` `RwLock`s in `ModelManager` with a single `RwLock<ModelState>` (`current`, `previous`, `generation`), cloning `Arc<EnsembleModel>` before inference so locks are never held during prediction.
2. **Stale Inference Rejection:** `ml_cache` entries are tagged with `(is_attack, confidence, mono_ms, model_generation)` so predictions from previous model generations are ignored.
3. **Monotonic Time:** `PyShieldEngine` uses `Instant::now()` (`mono_start`) for rate-limiter refill, evaluation intervals, and cache TTLs, preventing externally supplied timestamps from manipulating mitigation state.
4. **Deadlock-Free Sharded State:** `FlowTracker`, `MitigationEngine::buckets`, `last_eval_ms`, and `ml_cache` all scope `DashMap` iterators before calling `.remove()`.
