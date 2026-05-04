"""
Smart City IoT-IDS — REST API Server
Run:  uvicorn api:app --reload --port 8000

Endpoints:
  GET  /health        → liveness probe
  GET  /dashboard     → full dashboard snapshot (stats + devices + alerts)
  POST /simulate      → run one simulation cycle (n packets)
  POST /restore/{id}  → restore an isolated device
  POST /isolate/{id}  → manually isolate a device
"""

import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import random
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from src.ids_engine   import IDSEngine, ThreatLevel
from src.simulator    import TrafficSimulator, create_smart_city_devices


# ─── Global engine (initialised once at startup) ──────────
engine:    IDSEngine | None      = None
simulator: TrafficSimulator | None = None
_lock = threading.Lock()

def _boot():
    global engine, simulator
    eng = IDSEngine()
    sim = TrafficSimulator()
    devices = create_smart_city_devices()
    for d in devices:
        eng.register_device(d)

    baseline = []
    for d in devices:
        baseline.extend(sim.generate_normal(d, n=80))
    random.shuffle(baseline)
    eng.train(baseline)

    engine    = eng
    simulator = sim
    print("[IDS-API] Engine ready — models trained on",
          sum(len(engine.detector._models[t]["isolation_forest"].estimators_)
              for t in engine.detector._models), "total trees")


@asynccontextmanager
async def lifespan(app: FastAPI):
    _boot()
    yield

app = FastAPI(title="SmartCity IDS API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],        # tighten in production
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── Schemas ──────────────────────────────────────────────
class SimulateRequest(BaseModel):
    n: int = 10           # number of packets to process
    attack_prob: float = 0.40


# ─── Routes ───────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "engine_ready": engine is not None}


@app.get("/dashboard")
def dashboard():
    if engine is None:
        raise HTTPException(503, "Engine not ready")
    with _lock:
        data = engine.get_dashboard_data()
    return JSONResponse(content=data)


@app.post("/simulate")
def simulate(req: SimulateRequest):
    if engine is None or simulator is None:
        raise HTTPException(503, "Engine not ready")

    n = min(max(req.n, 1), 200)
    devices = list(engine.devices.values())

    attack_scenarios = {
        "PWR-002": simulator.generate_ddos,
        "CAM-001": simulator.generate_botnet_c2,
        "WTR-001": simulator.generate_port_scan,
        "TRF-002": simulator.generate_data_exfil,
    }

    new_alerts = []
    with _lock:
        for _ in range(n):
            device = random.choice(devices)
            if device.device_id in attack_scenarios and random.random() < req.attack_prob:
                packet = attack_scenarios[device.device_id](device)[0]
            else:
                packet = simulator.generate_normal(device)[0]
            alert = engine.process_packet(packet)
            if alert:
                new_alerts.append({
                    "alert_id":      alert.alert_id,
                    "device_id":     alert.device_id,
                    "threat_level":  alert.threat_level.value,
                    "anomaly_score": alert.anomaly_score,
                    "description":   alert.description,
                    "action_taken":  alert.action_taken,
                    "timestamp":     alert.timestamp,
                })

    return {
        "packets_processed": n,
        "new_alerts":        len(new_alerts),
        "alerts":            new_alerts,
    }


@app.post("/restore/{device_id}")
def restore(device_id: str):
    if engine is None:
        raise HTTPException(503, "Engine not ready")
    with _lock:
        device = engine.devices.get(device_id)
        if not device:
            raise HTTPException(404, f"Device {device_id!r} not found")
        msg = engine.isolator.restore(device)
    return {"message": msg}


@app.post("/isolate/{device_id}")
def isolate(device_id: str):
    if engine is None:
        raise HTTPException(503, "Engine not ready")
    with _lock:
        device = engine.devices.get(device_id)
        if not device:
            raise HTTPException(404, f"Device {device_id!r} not found")
        msg = engine.isolator.isolate(device, reason="Manual isolation via API")
        engine.stats["devices_isolated"] += 1
    return {"message": msg}
