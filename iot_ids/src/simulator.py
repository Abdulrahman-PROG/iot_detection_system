"""
Traffic Simulator — generates realistic IoT device traffic
(normal baseline + attack scenarios)
"""

import random
import numpy as np
from datetime import datetime, timedelta
from src.ids_engine import NetworkPacket, IoTDevice, DeviceType


class TrafficSimulator:
    """
    Generates realistic network packets for IoT devices.
    Supports normal patterns + 4 attack scenarios:
      - DDoS flood
      - Botnet C2 communication
      - Port scan
      - Data exfiltration
    """

    # Each device type has its own "normal" traffic fingerprint
    DEVICE_PROFILES = {
        DeviceType.POWER_METER: {
            "packet_size":      (200,  50),   # (mean, std) bytes
            "packet_rate":      (2,    0.5),  # packets/sec
            "bytes_per_second": (400,  100),
            "typical_ports":    [502, 1883],  # Modbus, MQTT
            "entropy":          (3.5,  0.5),
            "connection_count": (2,    1),
            "external_prob":    0.05,
        },
        DeviceType.CAMERA: {
            "packet_size":      (1200, 100),
            "packet_rate":      (30,   5),
            "bytes_per_second": (36000,5000),
            "typical_ports":    [554, 8080, 443],  # RTSP, HTTP, HTTPS
            "entropy":          (6.5,  0.5),       # compressed video = high entropy
            "connection_count": (3,    1),
            "external_prob":    0.10,
        },
        DeviceType.WATER_SENSOR: {
            "packet_size":      (150,  30),
            "packet_rate":      (1,    0.3),
            "bytes_per_second": (150,  50),
            "typical_ports":    [5683, 1883],  # CoAP, MQTT
            "entropy":          (3.0,  0.4),
            "connection_count": (1,    1),
            "external_prob":    0.02,
        },
        DeviceType.TRAFFIC_SENSOR: {
            "packet_size":      (300,  80),
            "packet_rate":      (5,    1),
            "bytes_per_second": (1500, 300),
            "typical_ports":    [1883, 443],
            "entropy":          (4.0,  0.6),
            "connection_count": (2,    1),
            "external_prob":    0.08,
        },
        DeviceType.AIR_QUALITY: {
            "packet_size":      (100,  20),
            "packet_rate":      (0.5,  0.1),
            "bytes_per_second": (50,   15),
            "typical_ports":    [5683, 1883],
            "entropy":          (2.8,  0.3),
            "connection_count": (1,    0),
            "external_prob":    0.02,
        },
    }

    def generate_normal(self, device: IoTDevice, n: int = 1) -> list[NetworkPacket]:
        """Generate n normal packets for a device."""
        profile = self.DEVICE_PROFILES[device.device_type]
        packets = []

        for _ in range(n):
            pkt_size  = max(64, np.random.normal(*profile["packet_size"]))
            pkt_rate  = max(0.1, np.random.normal(*profile["packet_rate"]))
            bps       = max(10, np.random.normal(*profile["bytes_per_second"]))
            entropy   = np.clip(np.random.normal(*profile["entropy"]), 0, 8)
            conn_cnt  = max(1, int(np.random.normal(*profile["connection_count"])))
            is_ext    = random.random() < profile["external_prob"]
            port      = random.choice(profile["typical_ports"])

            packets.append(NetworkPacket(
                device_id        = device.device_id,
                timestamp        = datetime.now().isoformat(),
                packet_size      = pkt_size,
                packet_rate      = pkt_rate,
                dest_port        = port,
                protocol         = "TCP" if port in [443, 8080, 554] else "UDP",
                is_external      = is_ext,
                payload_entropy  = entropy,
                connection_count = conn_cnt,
                bytes_per_second = bps,
            ))
        return packets

    def generate_ddos(self, device: IoTDevice) -> list[NetworkPacket]:
        """Simulate DDoS flood: extreme packet rate + high connections."""
        return [NetworkPacket(
            device_id        = device.device_id,
            timestamp        = datetime.now().isoformat(),
            packet_size      = random.uniform(60, 150),
            packet_rate      = random.uniform(800, 2000),
            dest_port        = random.choice([80, 443, 53]),
            protocol         = "UDP",
            is_external      = True,
            payload_entropy  = random.uniform(7.0, 8.0),
            connection_count = random.randint(200, 1000),
            bytes_per_second = random.uniform(50000, 200000),
        )]

    def generate_botnet_c2(self, device: IoTDevice) -> list[NetworkPacket]:
        """Simulate botnet C&C beacon: encrypted traffic to suspicious IP."""
        return [NetworkPacket(
            device_id        = device.device_id,
            timestamp        = datetime.now().isoformat(),
            packet_size      = random.uniform(400, 800),
            packet_rate      = random.uniform(0.1, 2),
            dest_port        = random.choice([6667, 31337, 4444, 9999]),
            protocol         = "TCP",
            is_external      = True,
            payload_entropy  = random.uniform(7.2, 8.0),
            connection_count = random.randint(1, 5),
            bytes_per_second = random.uniform(200, 1000),
        )]

    def generate_port_scan(self, device: IoTDevice) -> list[NetworkPacket]:
        """Simulate port scanning behavior: many different ports."""
        return [NetworkPacket(
            device_id        = device.device_id,
            timestamp        = datetime.now().isoformat(),
            packet_size      = random.uniform(40, 80),
            packet_rate      = random.uniform(50, 300),
            dest_port        = random.randint(1, 65535),
            protocol         = "TCP",
            is_external      = False,
            payload_entropy  = random.uniform(1.0, 3.0),
            connection_count = random.randint(50, 200),
            bytes_per_second = random.uniform(2000, 10000),
        )]

    def generate_data_exfil(self, device: IoTDevice) -> list[NetworkPacket]:
        """Simulate data exfiltration: large outbound encrypted transfer."""
        return [NetworkPacket(
            device_id        = device.device_id,
            timestamp        = datetime.now().isoformat(),
            packet_size      = random.uniform(1000, 1500),
            packet_rate      = random.uniform(10, 50),
            dest_port        = random.choice([443, 8443, 21, 22]),
            protocol         = "TCP",
            is_external      = True,
            payload_entropy  = random.uniform(7.0, 8.0),
            connection_count = random.randint(1, 3),
            bytes_per_second = random.uniform(8000, 50000),
        )]


def create_smart_city_devices() -> list[IoTDevice]:
    """Instantiate the device fleet of a sample smart city district."""
    return [
        # Power meters
        IoTDevice("PWR-001", DeviceType.POWER_METER,    "District-A", "192.168.10.1"),
        IoTDevice("PWR-002", DeviceType.POWER_METER,    "District-B", "192.168.10.2"),
        IoTDevice("PWR-003", DeviceType.POWER_METER,    "District-C", "192.168.10.3"),
        # Cameras
        IoTDevice("CAM-001", DeviceType.CAMERA,         "Main-Square",   "192.168.20.1"),
        IoTDevice("CAM-002", DeviceType.CAMERA,         "North-Gate",    "192.168.20.2"),
        IoTDevice("CAM-003", DeviceType.CAMERA,         "Market-Street", "192.168.20.3"),
        # Water sensors
        IoTDevice("WTR-001", DeviceType.WATER_SENSOR,   "Reservoir-1",   "192.168.30.1"),
        IoTDevice("WTR-002", DeviceType.WATER_SENSOR,   "Pipe-Network-A","192.168.30.2"),
        # Traffic sensors
        IoTDevice("TRF-001", DeviceType.TRAFFIC_SENSOR, "Intersection-1","192.168.40.1"),
        IoTDevice("TRF-002", DeviceType.TRAFFIC_SENSOR, "Highway-Entry", "192.168.40.2"),
        # Air quality
        IoTDevice("AIR-001", DeviceType.AIR_QUALITY,    "Park-Central",  "192.168.50.1"),
        IoTDevice("AIR-002", DeviceType.AIR_QUALITY,    "Industrial-Zone","192.168.50.2"),
    ]
