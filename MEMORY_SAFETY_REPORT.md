# Memory Safety Report — `ddos-shield-ai`

All stateful structures are strictly bounded:
- `FlowTracker`: Bounded by `max_flows` (default `100,000`) with O(1) arbitrary-entry eviction; verified with 20,000 unique IPs at `max_flows=1000` (`active_flows == 1000`).
- `last_eval_ms` & `ml_cache`: Bounded by `max_flows` with synchronized eviction.
- `MitigationEngine::buckets`: Bounded by `max_buckets` (`100,000`) with O(1) eviction.
- `threats` & `audit_log`: Bounded `VecDeque` (`1,000` entries).
- `ShieldEngine` & `shield-ml-worker` queues: Bounded `crossbeam_channel` (`16,384` and `1,024` respectively).
- **Deadlock Prevention:** Fixed `DashMap` shard-lock deadlock in `FlowTracker::record`.
