"""Reproducible local HTTP benchmark for DDoS Shield AI."""

import http.client
import multiprocessing
import os
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import psutil
import uvicorn
from fastapi import FastAPI


def run_server(mode: str, port: int):
    sys.path.insert(0, os.path.abspath("python"))
    app = FastAPI()

    @app.get("/")
    def home():
        return {"message": "ok"}

    if mode != "unprotected":
        from ddos_shield import Shield

        if mode == "rust_monitor":
            s = Shield(mode="monitor", ml_enabled=True, dashboard=False)
            s.protect(app)
        elif mode == "rust_adaptive":
            s = Shield(mode="adaptive", ml_enabled=True, dashboard=False)
            s.protect(app)
        elif mode == "rust_dashboard":
            s = Shield(mode="monitor", ml_enabled=True, dashboard=True, dashboard_port=port + 1000)
            s.protect(app)

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="error")


def bench_http(port: int, total_requests: int = 2000, concurrency: int = 20):
    latencies_ms = []
    errors = 0

    def worker(n: int):
        nonlocal errors
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        local_lats = []
        for _ in range(n):
            t0 = time.perf_counter()
            try:
                conn.request("GET", "/")
                resp = conn.getresponse()
                resp.read()
                if resp.status not in (200, 429, 403):
                    errors += 1
            except Exception:
                errors += 1
            local_lats.append((time.perf_counter() - t0) * 1000.0)
        conn.close()
        return local_lats

    per_worker = total_requests // concurrency
    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        for res in ex.map(worker, [per_worker] * concurrency):
            latencies_ms.extend(res)
    elapsed = time.perf_counter() - t_start
    latencies_ms.sort()
    n = len(latencies_ms)
    return {
        "rps": n / elapsed,
        "p50_ms": latencies_ms[int(n * 0.50)],
        "p95_ms": latencies_ms[int(n * 0.95)],
        "p99_ms": latencies_ms[int(n * 0.99)],
        "errors": errors,
    }


def main():
    configs = [
        ("unprotected", 18761),
        ("rust_monitor", 18762),
        ("rust_adaptive", 18763),
        ("rust_dashboard", 18764),
    ]
    for name, port in configs:
        proc = multiprocessing.Process(target=run_server, args=(name, port), daemon=True)
        proc.start()
        time.sleep(1.5)
        p = psutil.Process(proc.pid)
        res = bench_http(port, total_requests=2000, concurrency=20)
        rss_mb = p.memory_info().rss / (1024 * 1024)
        print(f"{name:15s} | {res['rps']:8.1f} req/s | p50={res['p50_ms']:.2f}ms p95={res['p95_ms']:.2f}ms p99={res['p99_ms']:.2f}ms | RSS={rss_mb:.1f}MB | err={res['errors']}")
        proc.terminate()
        proc.join(timeout=3)


if __name__ == "__main__":
    main()
