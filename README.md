# Smart City IoT — Intrusion Detection System

> ML-powered anomaly detection for IoT device networks — Isolation Forest + Local Outlier Factor ensemble, live browser dashboard, FastAPI backend.

![Dashboard Preview](https://raw.githubusercontent.com/Abdulrahman-PROG/iot_detection_system/main/frontend/assets/preview.png)

---

## Live Demo

**[abdulrahman-prog.github.io/iot_detection_system](https://abdulrahman-prog.github.io/iot_detection_system/)**

The dashboard runs fully in-browser with a built-in JavaScript simulation engine. No backend required for the demo.

---

## Overview

This system monitors a smart city IoT fleet of 12 devices across 5 device types and detects network intrusions in real time using machine learning. Each device type gets its own trained model so that, for example, a camera's naturally high bandwidth is never confused with a DDoS attack on a power meter.

### Device Fleet

| ID | Type | Location |
|---|---|---|
| PWR-001/002/003 | Power Meter | Districts A–C |
| CAM-001/002/003 | Camera | Main Square, North Gate, Market St |
| WTR-001/002 | Water Sensor | Reservoir, Pipe Network |
| TRF-001/002 | Traffic Sensor | Intersection, Highway Entry |
| AIR-001/002 | Air Quality | Park Central, Industrial Zone |

### Attack Scenarios

| Target | Attack Type | Signature |
|---|---|---|
| PWR-002 | DDoS Flood | 800–2000 pkt/s, 200–1000 connections |
| CAM-001 | Botnet C2 | Encrypted beacon to ports 6667/31337/4444 |
| WTR-001 | Port Scan | Random ports, tiny SYN probes |
| TRF-002 | Data Exfiltration | Large outbound encrypted transfer |

---

## Architecture

```
iot_ids/
├── src/
│   ├── ids_engine.py     # ML core — AnomalyDetector, IDSEngine, DeviceIsolator
│   └── simulator.py      # Traffic generator — normal profiles + 4 attack types
├── main.py               # CLI demo runner
├── api.py                # FastAPI REST backend
├── requirements.txt
└── tests/
    └── test_ids.py       # 16 pytest tests

frontend/
├── index.html            # Dashboard UI
├── styles.css            # Dark design system
├── app.js                # Simulation engine + backend bridge
└── data/
    └── simulation_results.json   # Seed data for GitHub Pages
```

### ML Pipeline

```
NetworkPacket
     │
     ▼
FeatureExtractor ──► 8 normalized features
     │                (packet_size, rate, port_category,
     │                 entropy, connections, bps, external, port_normalized)
     ▼
AnomalyDetector (per DeviceType)
     ├── IsolationForest  (weight 0.6)  ← fast global anomaly
     └── LocalOutlierFactor (weight 0.4) ← density-based drift detection
     │
     ▼
ensemble score 0–1
     │
     ├── < 0.25  →  NORMAL
     ├── < 0.45  →  LOW      (logged)
     ├── < 0.65  →  MEDIUM   (logged)
     ├── < 0.82  →  HIGH     (device isolated)
     └── ≥ 0.82  →  CRITICAL (device isolated)
```

**Key design choice:** one model pair (IF + LOF) is trained per `DeviceType`, not globally. This prevents cameras' naturally high entropy and bandwidth from masking a DDoS attack on a low-traffic power meter.

---

## Getting Started

### Prerequisites

```bash
python >= 3.11
pip install -r iot_ids/requirements.txt
```

### Run the CLI Demo

```bash
cd iot_ids
python main.py
```

Sample output:

```
[+] 12 devices registered
[*] Generating baseline traffic for ML training...
[+] Models trained per device type: power_meter, camera, water_sensor, traffic_sensor, air_quality

Packet #   Device       Type               Score      Threat
─────────────────────────────────────────────────────────────────
3          WTR-001      ATTACK             0.494      ⚠️  MEDIUM
47         PWR-002      ATTACK             0.497      ⚠️  MEDIUM
83         CAM-001      ATTACK             0.500      ⚠️  MEDIUM
...

SIMULATION SUMMARY
  Total packets processed : 150
  Anomalies detected      : 20
  Devices isolated        : 0
  Alerts generated        : 20
```

Results are saved to `iot_ids/data/simulation_results.json`.

### Run the Backend API

```bash
cd iot_ids
uvicorn api:app --reload --port 8000
```

| Endpoint | Method | Description |
|---|---|---|
| `/health` | GET | Liveness probe |
| `/dashboard` | GET | Full snapshot — stats, devices, alerts |
| `/simulate` | POST | Process n packets through the ML engine |
| `/isolate/{id}` | POST | Manually isolate a device |
| `/restore/{id}` | POST | Restore an isolated device |

Interactive docs: [localhost:8000/docs](http://localhost:8000/docs)

### Run the Frontend Locally

```bash
cd frontend
python3 -m http.server 8080
# open http://localhost:8080
```

To connect to the backend:
1. Start `uvicorn api:app --port 8000`
2. In the dashboard sidebar, toggle **"Use backend API"**
3. Click **Test** to verify the connection

---

## Frontend Dashboard

### Panels

| Panel | Content |
|---|---|
| Left sidebar | Live stats, detection rate bar, simulation controls, attack legend |
| Centre top | 40-bar anomaly score chart with threshold lines |
| Centre bottom | Device fleet grid — click any card to open detail modal |
| Right | Live alert feed (up to 60 alerts) |

### Device Card States

- **Green accent** — NORMAL
- **Yellow accent** — LOW anomaly
- **Orange accent** — MEDIUM anomaly
- **Red accent** — HIGH (device auto-isolated)
- **Pulsing red accent** — CRITICAL
- **Dimmed + ISOLATED badge** — device cut from network

### Controls

| Control | Description |
|---|---|
| Start / Pause | Toggle simulation |
| Speed | Slow / Normal / Fast / Turbo |
| Inject attacks | Enable / disable attack packet injection |
| Use backend API | Switch between JS simulation and Python ML backend |
| Restore All | Un-isolate all devices |
| Reset Stats | Clear counters and chart |

---

## Running Tests

```bash
cd iot_ids
python -m pytest tests/ -v
```

```
16 passed in 11s
```

Test coverage includes:
- Feature extraction shape and value ranges
- Model training with insufficient samples (skips gracefully)
- Normal traffic false-positive rate < 30%
- DDoS detection reaching MEDIUM+ threat
- Auto-isolation on HIGH/CRITICAL packets
- Isolated device drops all packets
- Alert ID uniqueness (UUID)
- Dashboard exports full alert history

---

## Deploy to GitHub Pages

1. Push the repo to GitHub
2. Go to **Settings → Pages**
3. Source: **Deploy from a branch**
4. Branch: `main` · Folder: `/frontend`
5. Save

The dashboard will be live at:
```
https://<your-username>.github.io/<repo-name>/
```

On first load it fetches `data/simulation_results.json` from the last Python run as seed data, so the dashboard is never empty.

---

## Tech Stack

| Layer | Technology |
|---|---|
| ML | scikit-learn (Isolation Forest, LOF, StandardScaler) |
| Backend | FastAPI, Uvicorn |
| Data | NumPy, Pandas |
| Frontend | Vanilla JS, CSS custom properties, Inter + JetBrains Mono |
| Testing | pytest |
| Deploy | GitHub Pages |

---

## Project Structure at a Glance

```
Down Code/
├── README.md
├── .gitignore
├── frontend/                         # GitHub Pages source
│   ├── index.html
│   ├── styles.css
│   ├── app.js
│   ├── data/simulation_results.json
│   ├── .nojekyll
│   └── 404.html
└── iot_ids/                          # Python backend
    ├── src/
    │   ├── ids_engine.py
    │   └── simulator.py
    ├── tests/
    │   └── test_ids.py
    ├── main.py
    ├── api.py
    └── requirements.txt
```
