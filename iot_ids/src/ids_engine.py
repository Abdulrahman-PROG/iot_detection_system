"""
IoT Intrusion Detection System (IDS) - Core Engine
Smart City Network Security
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.neighbors import LocalOutlierFactor
from datetime import datetime
from pathlib import Path
import json
import logging
import uuid
import time
from dataclasses import dataclass, field, asdict
from typing import Optional
from enum import Enum

_LOG_PATH = Path(__file__).parent.parent / "logs" / "ids.log"
_LOG_PATH.parent.mkdir(exist_ok=True)

logging.basicConfig(
    filename=str(_LOG_PATH),
    level=logging.INFO,
    format='%(asctime)s | %(levelname)s | %(message)s'
)
logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# Enums & Data Classes
# ─────────────────────────────────────────────

class DeviceType(Enum):
    POWER_METER    = "power_meter"
    CAMERA         = "camera"
    WATER_SENSOR   = "water_sensor"
    TRAFFIC_SENSOR = "traffic_sensor"
    AIR_QUALITY    = "air_quality"


class ThreatLevel(Enum):
    NORMAL   = "normal"
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


@dataclass
class IoTDevice:
    device_id:    str
    device_type:  DeviceType
    location:     str
    ip_address:   str
    is_isolated:  bool  = False
    threat_level: ThreatLevel = ThreatLevel.NORMAL
    anomaly_score: float = 0.0
    last_seen:    str   = field(default_factory=lambda: datetime.now().isoformat())
    packet_count: int   = 0
    alert_count:  int   = 0


@dataclass
class NetworkPacket:
    device_id:        str
    timestamp:        str
    packet_size:      float   # bytes
    packet_rate:      float   # packets/sec
    dest_port:        int
    protocol:         str
    is_external:      bool
    payload_entropy:  float   # 0-8 bits (high = suspicious encrypted/random)
    connection_count: int
    bytes_per_second: float


@dataclass
class Alert:
    alert_id:      str
    device_id:     str
    timestamp:     str
    threat_level:  ThreatLevel
    anomaly_score: float
    description:   str
    action_taken:  str


# ─────────────────────────────────────────────
# Feature Extractor
# ─────────────────────────────────────────────

class FeatureExtractor:
    """Extracts ML features from raw network packets."""

    FEATURE_NAMES = [
        'packet_size', 'packet_rate', 'dest_port_normalized',
        'is_external', 'payload_entropy', 'connection_count',
        'bytes_per_second', 'port_category'
    ]

    # Well-known IoT ports → 0 (normal), unknown → 1 (suspicious)
    KNOWN_PORTS = {80, 443, 1883, 8883, 5683, 502, 47808, 22, 8080, 123, 554}

    def extract(self, packet: NetworkPacket) -> np.ndarray:
        port_normalized = packet.dest_port / 65535.0
        port_category   = 0.0 if packet.dest_port in self.KNOWN_PORTS else 1.0

        # Divisors chosen so attack-range values land above 1.0 (not clipped),
        # giving the StandardScaler real spread to work with.
        return np.array([
            packet.packet_size / 1500.0,
            packet.packet_rate / 500.0,           # DDoS: 800-2000 → 1.6-4.0 (not clipped)
            port_normalized,
            float(packet.is_external),
            packet.payload_entropy / 8.0,
            packet.connection_count / 50.0,        # DDoS: 200-1000 → 4-20 (not clipped)
            packet.bytes_per_second / 5_000.0,     # DDoS: 50k-200k → 10-40 (not clipped)
            port_category,
        ])


# ─────────────────────────────────────────────
# Anomaly Detector (per DeviceType)
# ─────────────────────────────────────────────

class AnomalyDetector:
    """
    Two-model ensemble per DeviceType:
      - Isolation Forest  → global anomaly detection (fast)
      - Local Outlier Factor → density-based (catches subtle drift)

    Training one model per device type prevents cross-type feature blending
    (e.g. cameras have naturally high entropy/bps — mixing them with power
    meters would make DDoS on power meters look unremarkable).
    """

    CONTAMINATION = 0.05

    def __init__(self):
        self._models: dict[DeviceType, dict] = {}
        self.feature_extractor = FeatureExtractor()

    def _make_models(self) -> dict:
        return {
            "isolation_forest": IsolationForest(
                n_estimators=200,
                contamination=self.CONTAMINATION,
                random_state=42,
                n_jobs=-1,
            ),
            "lof": LocalOutlierFactor(
                n_neighbors=20,
                contamination=self.CONTAMINATION,
                novelty=True,
                n_jobs=-1,
            ),
            "scaler": StandardScaler(),
            "fitted": False,
        }

    def train(self, packets: list[NetworkPacket]) -> dict:
        """Train one model pair per DeviceType found in packets."""
        from collections import defaultdict
        by_type: dict[str, list[NetworkPacket]] = defaultdict(list)
        for p in packets:
            by_type[p.device_id].append(p)

        # Re-group by DeviceType — packets don't carry it, so we bucket by
        # device_id prefix (engine passes device_type via _train_for_type).
        # The engine calls train_by_type directly; this method is kept for
        # backward-compat with the test suite which passes a flat list.
        raise RuntimeError(
            "Call train_by_type(packets_by_type) instead of train()."
        )

    def train_by_type(self, packets_by_type: dict[DeviceType, list[NetworkPacket]]) -> dict:
        """Train one model pair per DeviceType."""
        results = {}
        for dtype, packets in packets_by_type.items():
            if len(packets) < 50:
                logger.warning(
                    f"Skipping {dtype.value}: only {len(packets)} samples (need ≥50)"
                )
                continue
            m = self._make_models()
            X = np.array([self.feature_extractor.extract(p) for p in packets])
            X_scaled = m["scaler"].fit_transform(X)
            m["isolation_forest"].fit(X_scaled)
            m["lof"].fit(X_scaled)
            m["fitted"] = True
            self._models[dtype] = m
            results[dtype.value] = {"samples": len(packets), "features": len(FeatureExtractor.FEATURE_NAMES)}
            logger.info(f"Model trained for {dtype.value} on {len(packets)} samples")

        return {
            "device_types_trained": list(results.keys()),
            "details": results,
            "trained_at": datetime.now().isoformat(),
        }

    @property
    def is_fitted(self) -> bool:
        return bool(self._models)

    def predict(self, packet: NetworkPacket, device_type: DeviceType) -> tuple[float, ThreatLevel]:
        """
        Returns (anomaly_score 0-1, threat_level).
        Uses the model trained for this specific DeviceType.
        Falls back to NORMAL if no model exists for the type.
        """
        m = self._models.get(device_type)
        if m is None or not m["fitted"]:
            return 0.0, ThreatLevel.NORMAL

        X = self.feature_extractor.extract(packet).reshape(1, -1)
        X_scaled = m["scaler"].transform(X)

        if_score = -m["isolation_forest"].decision_function(X_scaled)[0]
        if_score = float(np.clip(if_score, 0, 1))

        lof_raw   = -m["lof"].decision_function(X_scaled)[0]
        lof_score = float(np.clip(lof_raw / 2.0, 0, 1))

        score  = 0.6 * if_score + 0.4 * lof_score
        threat = self._score_to_threat(score)
        return float(score), threat

    def _score_to_threat(self, score: float) -> ThreatLevel:
        if score < 0.25:  return ThreatLevel.NORMAL
        if score < 0.45:  return ThreatLevel.LOW
        if score < 0.65:  return ThreatLevel.MEDIUM
        if score < 0.82:  return ThreatLevel.HIGH
        return ThreatLevel.CRITICAL


# ─────────────────────────────────────────────
# Device Isolator
# ─────────────────────────────────────────────

class DeviceIsolator:
    """
    Simulates network isolation actions.
    In production → calls SDN controller / firewall API.
    """

    def isolate(self, device: IoTDevice, reason: str) -> str:
        device.is_isolated = True
        msg = f"[ISOLATED] Device {device.device_id} @ {device.ip_address} | Reason: {reason}"
        logger.warning(msg)
        return msg

    def restore(self, device: IoTDevice) -> str:
        device.is_isolated = False
        device.threat_level = ThreatLevel.NORMAL
        device.anomaly_score = 0.0
        msg = f"[RESTORED] Device {device.device_id} back online"
        logger.info(msg)
        return msg


# ─────────────────────────────────────────────
# Central IDS Engine
# ─────────────────────────────────────────────

class IDSEngine:
    """
    Central coordinator:
      1. Receives packets from all devices
      2. Runs per-DeviceType anomaly detection
      3. Triggers isolation if threat is HIGH/CRITICAL
      4. Maintains full audit trail of all alerts
    """

    ISOLATION_THRESHOLD = ThreatLevel.HIGH

    def __init__(self):
        self.detector  = AnomalyDetector()
        self.isolator  = DeviceIsolator()
        self.devices:  dict[str, IoTDevice] = {}
        self.alerts:   list[Alert] = []
        self.stats = {
            "total_packets": 0,
            "anomalies_detected": 0,
            "devices_isolated": 0,
            "started_at": datetime.now().isoformat()
        }

    def register_device(self, device: IoTDevice):
        self.devices[device.device_id] = device
        logger.info(f"Registered device: {device.device_id} ({device.device_type.value})")

    def train(self, baseline_packets: list[NetworkPacket]) -> dict:
        """Group baseline packets by DeviceType, then train one model per type."""
        from collections import defaultdict
        by_type: dict[DeviceType, list[NetworkPacket]] = defaultdict(list)
        for p in baseline_packets:
            device = self.devices.get(p.device_id)
            if device:
                by_type[device.device_type].append(p)
        return self.detector.train_by_type(by_type)

    def process_packet(self, packet: NetworkPacket) -> Optional[Alert]:
        """Main processing pipeline for each incoming packet."""
        self.stats["total_packets"] += 1

        device = self.devices.get(packet.device_id)
        if not device:
            logger.warning(f"Unknown device: {packet.device_id}")
            return None

        if device.is_isolated:
            return None

        device.packet_count += 1
        device.last_seen = packet.timestamp

        score, threat = self.detector.predict(packet, device.device_type)
        device.anomaly_score = score
        device.threat_level  = threat

        if threat == ThreatLevel.NORMAL:
            return None

        self.stats["anomalies_detected"] += 1
        device.alert_count += 1

        alert = self._create_alert(device, score, threat, packet)
        self.alerts.append(alert)

        action = "Logged"
        if self._should_isolate(threat):
            self.isolator.isolate(device, alert.description)
            action = "Device isolated"
            self.stats["devices_isolated"] += 1

        alert.action_taken = action
        logger.warning(f"ALERT [{threat.value}] device={device.device_id} score={score:.3f}")
        return alert

    def _should_isolate(self, threat: ThreatLevel) -> bool:
        order = [ThreatLevel.NORMAL, ThreatLevel.LOW,
                 ThreatLevel.MEDIUM, ThreatLevel.HIGH, ThreatLevel.CRITICAL]
        return order.index(threat) >= order.index(self.ISOLATION_THRESHOLD)

    def _create_alert(self, device: IoTDevice, score: float,
                      threat: ThreatLevel, packet: NetworkPacket) -> Alert:
        descriptions = {
            ThreatLevel.LOW:      f"Slight traffic anomaly: packet_rate={packet.packet_rate:.1f}/s",
            ThreatLevel.MEDIUM:   f"Suspicious pattern: entropy={packet.payload_entropy:.2f}, external={packet.is_external}",
            ThreatLevel.HIGH:     f"Likely attack: {packet.connection_count} connections, port={packet.dest_port}",
            ThreatLevel.CRITICAL: f"BOTNET/DDoS signature: rate={packet.bytes_per_second:.0f}B/s to external:{packet.is_external}",
        }
        return Alert(
            alert_id      = str(uuid.uuid4()),
            device_id     = device.device_id,
            timestamp     = datetime.now().isoformat(),
            threat_level  = threat,
            anomaly_score = round(score, 4),
            description   = descriptions.get(threat, "Unknown anomaly"),
            action_taken  = "Pending"
        )

    def get_dashboard_data(self) -> dict:
        """Serializable snapshot for the dashboard — includes full alert history."""
        return {
            "stats": self.stats,
            "devices": [
                {**asdict(d),
                 "device_type":  d.device_type.value,
                 "threat_level": d.threat_level.value}
                for d in self.devices.values()
            ],
            "alerts": [
                {**asdict(a), "threat_level": a.threat_level.value}
                for a in self.alerts          # full history, not capped at 20
            ]
        }
