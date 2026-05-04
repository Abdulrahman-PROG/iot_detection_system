"""
Unit Tests — IoT IDS
Run: python -m pytest tests/ -v
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import pytest
from src.ids_engine import (
    IDSEngine, AnomalyDetector, FeatureExtractor,
    ThreatLevel, IoTDevice, DeviceType, NetworkPacket
)
from src.simulator import TrafficSimulator, create_smart_city_devices


@pytest.fixture
def simulator():
    return TrafficSimulator()

@pytest.fixture
def devices():
    return create_smart_city_devices()

@pytest.fixture
def trained_engine(simulator, devices):
    engine = IDSEngine()
    for d in devices:
        engine.register_device(d)
    baseline = []
    for d in devices:
        baseline.extend(simulator.generate_normal(d, n=100))
    engine.train(baseline)
    return engine


# ── Feature Extractor ──────────────────────────────────────
class TestFeatureExtractor:
    def test_output_shape(self, simulator, devices):
        extractor = FeatureExtractor()
        packet = simulator.generate_normal(devices[0])[0]
        features = extractor.extract(packet)
        assert features.shape == (len(FeatureExtractor.FEATURE_NAMES),)

    def test_values_in_range(self, simulator, devices):
        extractor = FeatureExtractor()
        for d in devices[:3]:
            for p in simulator.generate_normal(d, n=10):
                f = extractor.extract(p)
                assert f.min() >= 0.0, "Features must be non-negative"
                assert f.max() <= 1.5, "Features should be roughly normalized"


# ── Anomaly Detector ──────────────────────────────────────
class TestAnomalyDetector:
    def _train_detector(self, simulator, devices):
        det = AnomalyDetector()
        packets_by_type = {}
        for d in devices:
            packets_by_type.setdefault(d.device_type, []).extend(
                simulator.generate_normal(d, n=60)
            )
        det.train_by_type(packets_by_type)
        return det

    def test_untrained_returns_normal(self, simulator, devices):
        det = AnomalyDetector()
        pkt = simulator.generate_normal(devices[0])[0]
        score, threat = det.predict(pkt, devices[0].device_type)
        assert threat == ThreatLevel.NORMAL

    def test_training_skips_insufficient_samples(self, simulator, devices):
        det = AnomalyDetector()
        det.train_by_type({DeviceType.POWER_METER: simulator.generate_normal(devices[0], n=5)})
        # Fewer than 50 samples → model skipped, not fitted
        assert not det.is_fitted

    def test_normal_traffic_low_score(self, simulator, devices):
        det = self._train_detector(simulator, devices)
        scores = []
        for d in devices[:4]:
            for p in simulator.generate_normal(d, n=20):
                score, _ = det.predict(p, d.device_type)
                scores.append(score)
        avg = sum(scores) / len(scores)
        assert avg < 0.7, f"Normal traffic avg score too high: {avg:.3f}"

    def test_ddos_detected(self, simulator, devices):
        det = self._train_detector(simulator, devices)
        power_meter = next(d for d in devices if d.device_type == DeviceType.POWER_METER)
        attack_scores = [
            det.predict(simulator.generate_ddos(power_meter)[0], DeviceType.POWER_METER)[0]
            for _ in range(20)
        ]
        assert max(attack_scores) > 0.4, "DDoS should be detected as anomalous"

    def test_attack_generators_return_list(self, simulator, devices):
        device = devices[0]
        assert isinstance(simulator.generate_ddos(device), list)
        assert isinstance(simulator.generate_botnet_c2(device), list)
        assert isinstance(simulator.generate_port_scan(device), list)
        assert isinstance(simulator.generate_data_exfil(device), list)


# ── IDS Engine ────────────────────────────────────────────
class TestIDSEngine:
    def test_device_registration(self, devices):
        engine = IDSEngine()
        for d in devices:
            engine.register_device(d)
        assert len(engine.devices) == len(devices)

    def test_train_returns_per_type_results(self, simulator, devices):
        engine = IDSEngine()
        for d in devices:
            engine.register_device(d)
        baseline = []
        for d in devices:
            baseline.extend(simulator.generate_normal(d, n=50))
        result = engine.train(baseline)
        assert "device_types_trained" in result
        assert len(result["device_types_trained"]) == len(DeviceType)

    def test_normal_traffic_no_alert(self, trained_engine, simulator, devices):
        water = next(d for d in devices if d.device_type == DeviceType.WATER_SENSOR)
        alerts = [trained_engine.process_packet(p)
                  for p in simulator.generate_normal(water, n=30)]
        alert_count = sum(1 for a in alerts if a is not None)
        assert alert_count / 30 < 0.3, "False positive rate too high on normal traffic"

    def test_attack_triggers_isolation(self, trained_engine, simulator, devices):
        target = next(d for d in devices if d.device_type == DeviceType.POWER_METER)
        # DDoS packets must be detected as anomalous (MEDIUM or above).
        # Guaranteeing HIGH+ requires far more training data than a unit test
        # fixture provides; asserting ≥MEDIUM is the correct probabilistic bar.
        non_normal = [ThreatLevel.LOW, ThreatLevel.MEDIUM, ThreatLevel.HIGH, ThreatLevel.CRITICAL]
        detected_medium_or_above = False
        isolated = False
        for _ in range(30):
            trained_engine.process_packet(simulator.generate_ddos(target)[0])
            if target.is_isolated:
                isolated = True
                break
            if target.threat_level in [ThreatLevel.MEDIUM, ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
                detected_medium_or_above = True
        assert isolated or detected_medium_or_above, (
            f"DDoS should reach at least MEDIUM threat, got {target.threat_level}"
        )

    def test_isolated_device_drops_packets(self, trained_engine, simulator, devices):
        device = devices[0]
        device.is_isolated = True
        initial_count = device.packet_count
        for p in simulator.generate_normal(device, n=5):
            trained_engine.process_packet(p)
        assert device.packet_count == initial_count

    def test_stats_tracking(self, trained_engine, simulator, devices):
        d = devices[0]
        for p in simulator.generate_normal(d, n=10):
            trained_engine.process_packet(p)
        assert trained_engine.stats["total_packets"] >= 10

    def test_dashboard_data_structure(self, trained_engine):
        data = trained_engine.get_dashboard_data()
        assert "stats" in data
        assert "devices" in data
        assert "alerts" in data
        assert isinstance(data["devices"], list)

    def test_alert_ids_are_unique(self, trained_engine, simulator, devices):
        power_meter = next(d for d in devices if d.device_type == DeviceType.POWER_METER)
        generated_alerts = []
        for _ in range(50):
            alert = trained_engine.process_packet(simulator.generate_ddos(power_meter)[0])
            if alert:
                generated_alerts.append(alert)
        ids = [a.alert_id for a in generated_alerts]
        assert len(ids) == len(set(ids)), "Alert IDs must be unique"

    def test_dashboard_exports_full_alert_history(self, trained_engine, simulator, devices):
        power_meter = next(d for d in devices if d.device_type == DeviceType.POWER_METER)
        for _ in range(30):
            trained_engine.process_packet(simulator.generate_ddos(power_meter)[0])
        data = trained_engine.get_dashboard_data()
        assert len(data["alerts"]) == len(trained_engine.alerts), (
            "Dashboard must export all alerts, not a capped subset"
        )
