"""
Smart City IoT-IDS — Demo Runner
Run:  python main.py
"""

import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import random
import json
from src.ids_engine   import IDSEngine, ThreatLevel
from src.simulator    import TrafficSimulator, create_smart_city_devices

BANNER = """
╔══════════════════════════════════════════════════════════╗
║   Smart City IoT Intrusion Detection System (IDS)       ║
║   ML-based Anomaly Detection — Isolation Forest + LOF   ║
╚══════════════════════════════════════════════════════════╝
"""

def run_demo():
    print(BANNER)

    # 1 ── Initialize
    engine    = IDSEngine()
    simulator = TrafficSimulator()
    devices   = create_smart_city_devices()

    for d in devices:
        engine.register_device(d)
    print(f"[+] {len(devices)} devices registered\n")

    # 2 ── Generate baseline traffic and train per-DeviceType ML models
    print("[*] Generating baseline traffic for ML training...")
    baseline_packets = []
    for device in devices:
        baseline_packets.extend(simulator.generate_normal(device, n=80))

    random.shuffle(baseline_packets)
    result = engine.train(baseline_packets)
    types_trained = ", ".join(result["device_types_trained"])
    print(f"[+] Models trained per device type: {types_trained}\n")

    # 3 ── Simulate live traffic (mixed normal + attacks)
    print("[*] Simulating live network traffic...\n")
    print(f"{'Packet #':<10} {'Device':<12} {'Type':<18} {'Score':<10} {'Threat'}")
    print("─" * 65)

    # Maps attack-target device IDs to their attack generator method.
    # 40% injection probability ensures HIGH/CRITICAL alerts fire reliably.
    attack_scenarios = {
        "PWR-002": simulator.generate_ddos,
        "CAM-001": simulator.generate_botnet_c2,
        "WTR-001": simulator.generate_port_scan,
        "TRF-002": simulator.generate_data_exfil,
    }
    ATTACK_PROB = 0.40

    alerts = []
    for i in range(1, 151):
        device = random.choice(devices)

        if device.device_id in attack_scenarios and random.random() < ATTACK_PROB:
            packet = attack_scenarios[device.device_id](device)[0]
            traffic_type = "ATTACK"
        else:
            packet = simulator.generate_normal(device)[0]
            traffic_type = "normal"

        alert = engine.process_packet(packet)

        if alert or traffic_type == "ATTACK":
            score  = device.anomaly_score
            threat = device.threat_level.value.upper()
            marker = "🚨" if alert and alert.threat_level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL) else ("⚠️ " if alert else "  ")
            print(f"{i:<10} {device.device_id:<12} {traffic_type:<18} {score:<10.3f} {marker} {threat}")
            if alert:
                alerts.append(alert)

    # 4 ── Summary
    data = engine.get_dashboard_data()
    stats = data["stats"]

    print("\n" + "═" * 65)
    print("SIMULATION SUMMARY")
    print("═" * 65)
    print(f"  Total packets processed : {stats['total_packets']}")
    print(f"  Anomalies detected      : {stats['anomalies_detected']}")
    print(f"  Devices isolated        : {stats['devices_isolated']}")
    print(f"  Alerts generated        : {len(alerts)}")

    isolated = [d for d in data["devices"] if d["is_isolated"]]
    if isolated:
        print(f"\n  Isolated devices:")
        for d in isolated:
            print(f"    • {d['device_id']} ({d['device_type']}) @ {d['ip_address']}")

    print("\n  Top 5 Alerts:")
    critical_alerts = sorted(alerts, key=lambda a: a.anomaly_score, reverse=True)[:5]
    for a in critical_alerts:
        print(f"    [{a.threat_level.value.upper():8}] {a.device_id} — {a.description}")

    # 5 ── Save results (full alert history)
    os.makedirs("data", exist_ok=True)
    with open("data/simulation_results.json", "w") as f:
        json.dump(data, f, indent=2, default=str)
    print("\n[+] Results saved → data/simulation_results.json")
    print(f"    ({len(data['alerts'])} alerts in export)")
    print("[+] Logs saved    → logs/ids.log\n")


if __name__ == "__main__":
    run_demo()
