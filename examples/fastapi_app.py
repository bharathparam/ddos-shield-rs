"""Minimal FastAPI + DDoS Shield AI example."""

from fastapi import FastAPI
from ddos_shield import Shield

app = FastAPI(title="Protected API")

shield = Shield(
    mode="monitor",
    ml_enabled=True,
    dashboard=True,
    dashboard_port=9090,
)
shield.protect(app)


@app.get("/")
def home():
    return {"message": "Hello World"}
