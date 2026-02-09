"""
ThreatFlux - Feature Mapper
Converts attack metadata into CICIDS2017-like feature vectors for ML inference
"""

import numpy as np
import hashlib


class FeatureMapper:
    """
    Maps attack event metadata to CICIDS2017 feature vectors
    Generates deterministic, attack-type-specific feature patterns
    """
    
    def __init__(self):
        """Initialize feature mapper with CICIDS2017 feature names"""
        self.feature_names = [
            "Destination Port", "Flow Duration", "Total Fwd Packets",
            "Total Length of Fwd Packets", "Fwd Packet Length Max",
            "Fwd Packet Length Min", "Fwd Packet Length Mean",
            "Fwd Packet Length Std", "Bwd Packet Length Max",
            "Bwd Packet Length Min", "Bwd Packet Length Mean",
            "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s",
            "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
            "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max",
            "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std",
            "Bwd IAT Max", "Bwd IAT Min", "Fwd Header Length",
            "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
            "Min Packet Length", "Max Packet Length", "Packet Length Mean",
            "Packet Length Std", "Packet Length Variance", "FIN Flag Count",
            "PSH Flag Count", "ACK Flag Count", "Average Packet Size",
            "Subflow Fwd Bytes", "Init_Win_bytes_forward",
            "Init_Win_bytes_backward", "act_data_pkt_fwd",
            "min_seg_size_forward", "Active Mean", "Active Max",
            "Active Min", "Idle Mean", "Idle Max", "Idle Min"
        ]
        
        # Attack type profiles (characteristic patterns)
        self.attack_profiles = {
            'ddos': self._ddos_profile,
            'dos': self._dos_profile,
            'port scan': self._port_scan_profile,
            'port scanning': self._port_scan_profile,
            'brute force': self._brute_force_profile,
            'bruteforce': self._brute_force_profile,
            'sql injection': self._web_attack_profile,
            'xss': self._web_attack_profile,
            'web attack': self._web_attack_profile,
            'infiltration': self._infiltration_profile,
            'botnet': self._botnet_profile,
            'bots': self._botnet_profile
        }
    
    def map_attack_to_features(self, attack_event):
        """
        Convert attack event metadata to CICIDS feature vector
        
        Args:
            attack_event: Dictionary with attack metadata
                         {attack_type, source_ip, destination_ip, ...}
        
        Returns:
            Dictionary mapping feature names to values
        """
        attack_type = str(attack_event.get('attack_type', '')).lower()
        
        # Find matching profile
        profile_func = None
        for key, func in self.attack_profiles.items():
            if key in attack_type:
                profile_func = func
                break
        
        # Default to generic attack profile if no match
        if not profile_func:
            profile_func = self._generic_attack_profile
        
        # Generate deterministic seed from source IP for consistency
        source_ip = attack_event.get('source_ip', '0.0.0.0')
        seed = int(hashlib.md5(source_ip.encode()).hexdigest()[:8], 16)
        np.random.seed(seed)
        
        # Generate features using profile
        features = profile_func(attack_event)
        
        return features
    
    def _ddos_profile(self, event):
        """DDoS attack: High volume, high packet rate, many connections"""
        return {
            "Destination Port": 80,  # Typically HTTP
            "Flow Duration": np.random.uniform(10, 500),  # Very short flows
            "Total Fwd Packets": np.random.uniform(1500, 5000),  # MANY packets
            "Total Length of Fwd Packets": np.random.uniform(200000, 800000),  # Large volume
            "Fwd Packet Length Max": np.random.uniform(1400, 1500),
            "Fwd Packet Length Min": np.random.uniform(20, 60),
            "Fwd Packet Length Mean": np.random.uniform(400, 800),  # High
            "Fwd Packet Length Std": np.random.uniform(200, 400),  # High variance
            "Bwd Packet Length Max": np.random.uniform(1000, 1400),
            "Bwd Packet Length Min": np.random.uniform(20, 50),
            "Bwd Packet Length Mean": np.random.uniform(300, 600),
            "Bwd Packet Length Std": np.random.uniform(150, 350),
            "Flow Bytes/s": np.random.uniform(500000, 2000000),  # VERY high
            "Flow Packets/s": np.random.uniform(2000, 8000),  # VERY high
            "Flow IAT Mean": np.random.uniform(0.1, 2),  # Very low inter-arrival
            "Flow IAT Std": np.random.uniform(0.5, 5),
            "Flow IAT Max": np.random.uniform(10, 50),
            "Flow IAT Min": 0,
            "Fwd IAT Total": np.random.uniform(10, 500),
            "Fwd IAT Mean": np.random.uniform(0.1, 2),
            "Fwd IAT Std": np.random.uniform(0.5, 5),
            "Fwd IAT Max": np.random.uniform(10, 50),
            "Fwd IAT Min": 0,
            "Bwd IAT Total": np.random.uniform(10, 300),
            "Bwd IAT Mean": np.random.uniform(0.2, 3),
            "Bwd IAT Std": np.random.uniform(0.8, 8),
            "Bwd IAT Max": np.random.uniform(15, 80),
            "Bwd IAT Min": 0,
            "Fwd Header Length": np.random.uniform(15000, 40000),  # Very high
            "Bwd Header Length": np.random.uniform(10000, 30000),  # Very high
            "Fwd Packets/s": np.random.uniform(2000, 6000),  # Very high
            "Bwd Packets/s": np.random.uniform(1000, 4000),  # High
            "Min Packet Length": 20,
            "Max Packet Length": 1500,
            "Packet Length Mean": np.random.uniform(400, 750),
            "Packet Length Std": np.random.uniform(200, 450),
            "Packet Length Variance": np.random.uniform(40000, 200000),  # Very high
            "FIN Flag Count": np.random.uniform(0, 3),
            "PSH Flag Count": np.random.uniform(500, 2000),  # High
            "ACK Flag Count": np.random.uniform(1000, 4000),  # High
            "Average Packet Size": np.random.uniform(400, 750),
            "Subflow Fwd Bytes": np.random.uniform(200000, 800000),
            "Init_Win_bytes_forward": 8192,
            "Init_Win_bytes_backward": 8192,
            "act_data_pkt_fwd": np.random.uniform(800, 3000),  # High
            "min_seg_size_forward": 20,
            "Active Mean": np.random.uniform(1000, 5000),  # Lower (busy)
            "Active Max": np.random.uniform(3000, 15000),
            "Active Min": np.random.uniform(100, 2000),
            "Idle Mean": np.random.uniform(1, 20),  # Very low (no idle)
            "Idle Max": np.random.uniform(10, 100),
            "Idle Min": 0
        }
    
    def _dos_profile(self, event):
        """DoS attack: Similar to DDoS but from single source"""
        features = self._ddos_profile(event)
        # DoS has slightly lower packet rates (single source)
        features["Flow Packets/s"] *= 0.6
        features["Flow Bytes/s"] *= 0.6
        features["Total Fwd Packets"] *= 0.7
        return features
    
    def _port_scan_profile(self, event):
        """Port Scan: Many connections, low packets per flow, high connection rate"""
        return {
            "Destination Port": np.random.randint(1, 65535),  # Random ports
            "Flow Duration": np.random.uniform(1, 100),  # VERY short
            "Total Fwd Packets": np.random.uniform(1, 3),  # Very few packets
            "Total Length of Fwd Packets": np.random.uniform(40, 200),  # Small
            "Fwd Packet Length Max": np.random.uniform(60, 100),
            "Fwd Packet Length Min": 40,
            "Fwd Packet Length Mean": np.random.uniform(50, 70),
            "Fwd Packet Length Std": np.random.uniform(2, 15),
            "Bwd Packet Length Max": np.random.uniform(50, 80),
            "Bwd Packet Length Min": 40,
            "Bwd Packet Length Mean": np.random.uniform(45, 65),
            "Bwd Packet Length Std": np.random.uniform(2, 12),
            "Flow Bytes/s": np.random.uniform(50, 500),  # Very low
            "Flow Packets/s": np.random.uniform(5, 50),  # Moderate
            "Flow IAT Mean": np.random.uniform(100, 500),  # Higher intervals
            "Flow IAT Std": np.random.uniform(50, 200),
            "Flow IAT Max": np.random.uniform(500, 2000),
            "Flow IAT Min": np.random.uniform(20, 100),
            "Fwd IAT Total": np.random.uniform(10, 100),
            "Fwd IAT Mean": np.random.uniform(50, 200),  # Spread out
            "Fwd IAT Std": np.random.uniform(20, 100),
            "Fwd IAT Max": np.random.uniform(100, 500),
            "Fwd IAT Min": np.random.uniform(10, 50),
            "Bwd IAT Total": np.random.uniform(10, 80),
            "Bwd IAT Mean": np.random.uniform(50, 150),
            "Bwd IAT Std": np.random.uniform(20, 80),
            "Bwd IAT Max": np.random.uniform(100, 400),
            "Bwd IAT Min": np.random.uniform(10, 40),
            "Fwd Header Length": np.random.uniform(20, 100),  # Small headers
            "Bwd Header Length": np.random.uniform(20, 80),
            "Fwd Packets/s": np.random.uniform(5, 30),
            "Bwd Packets/s": np.random.uniform(2, 15),
            "Min Packet Length": 40,
            "Max Packet Length": 100,
            "Packet Length Mean": np.random.uniform(50, 70),
            "Packet Length Std": np.random.uniform(2, 15),
            "Packet Length Variance": np.random.uniform(4, 225),  # Low variance
            "FIN Flag Count": np.random.uniform(0, 1),
            "PSH Flag Count": np.random.uniform(0, 1),
            "ACK Flag Count": np.random.uniform(0, 2),  # Often no ACK
            "Average Packet Size": np.random.uniform(50, 70),
            "Subflow Fwd Bytes": np.random.uniform(40, 200),
            "Init_Win_bytes_forward": 8192,
            "Init_Win_bytes_backward": 8192,
            "act_data_pkt_fwd": np.random.uniform(0, 2),
            "min_seg_size_forward": 20,
            "Active Mean": np.random.uniform(50, 200),  # Very short active
            "Active Max": np.random.uniform(100, 500),
            "Active Min": np.random.uniform(10, 100),
            "Idle Mean": np.random.uniform(5000, 20000),  # Mostly idle
            "Idle Max": np.random.uniform(10000, 50000),
            "Idle Min": np.random.uniform(1000, 10000)
        }
    
    def _brute_force_profile(self, event):
        """Brute Force: Repeated auth attempts, moderate packet rate"""
        # Target common auth ports
        auth_ports = [22, 21, 23, 3389, 3306]  # SSH, FTP, Telnet, RDP, MySQL
        
        return {
            "Destination Port": np.random.choice(auth_ports),
            "Flow Duration": np.random.uniform(1000, 10000),
            "Total Fwd Packets": np.random.uniform(50, 200),
            "Total Length of Fwd Packets": np.random.uniform(5000, 20000),
            "Fwd Packet Length Max": np.random.uniform(200, 500),
            "Fwd Packet Length Min": np.random.uniform(60, 100),
            "Fwd Packet Length Mean": np.random.uniform(100, 200),
            "Fwd Packet Length Std": np.random.uniform(20, 80),
            "Bwd Packet Length Max": np.random.uniform(150, 400),
            "Bwd Packet Length Min": np.random.uniform(50, 90),
            "Bwd Packet Length Mean": np.random.uniform(80, 150),
            "Bwd Packet Length Std": np.random.uniform(15, 60),
            "Flow Bytes/s": np.random.uniform(5000, 20000),
            "Flow Packets/s": np.random.uniform(50, 200),
            "Flow IAT Mean": np.random.uniform(20, 100),
            "Flow IAT Std": np.random.uniform(10, 50),
            "Flow IAT Max": np.random.uniform(100, 500),
            "Flow IAT Min": np.random.uniform(5, 20),
            "Fwd IAT Total": np.random.uniform(1000, 10000),
            "Fwd IAT Mean": np.random.uniform(20, 100),
            "Fwd IAT Std": np.random.uniform(10, 50),
            "Fwd IAT Max": np.random.uniform(100, 500),
            "Fwd IAT Min": np.random.uniform(5, 20),
            "Bwd IAT Total": np.random.uniform(1000, 8000),
            "Bwd IAT Mean": np.random.uniform(25, 120),
            "Bwd IAT Std": np.random.uniform(15, 60),
            "Bwd IAT Max": np.random.uniform(150, 600),
            "Bwd IAT Min": np.random.uniform(10, 30),
            "Fwd Header Length": np.random.uniform(1000, 5000),
            "Bwd Header Length": np.random.uniform(800, 3000),
            "Fwd Packets/s": np.random.uniform(50, 150),
            "Bwd Packets/s": np.random.uniform(30, 100),
            "Min Packet Length": 60,
            "Max Packet Length": 500,
            "Packet Length Mean": np.random.uniform(100, 180),
            "Packet Length Std": np.random.uniform(20, 70),
            "Packet Length Variance": np.random.uniform(400, 5000),
            "FIN Flag Count": np.random.uniform(5, 20),
            "PSH Flag Count": np.random.uniform(20, 80),
            "ACK Flag Count": np.random.uniform(50, 150),
            "Average Packet Size": np.random.uniform(100, 180),
            "Subflow Fwd Bytes": np.random.uniform(5000, 20000),
            "Init_Win_bytes_forward": 8192,
            "Init_Win_bytes_backward": 8192,
            "act_data_pkt_fwd": np.random.uniform(20, 80),
            "min_seg_size_forward": 20,
            "Active Mean": np.random.uniform(2000, 8000),
            "Active Max": np.random.uniform(5000, 15000),
            "Active Min": np.random.uniform(500, 3000),
            "Idle Mean": np.random.uniform(500, 3000),
            "Idle Max": np.random.uniform(1000, 10000),
            "Idle Min": np.random.uniform(100, 1000)
        }
    
    def _web_attack_profile(self, event):
        """Web attacks (SQL Injection, XSS): Large payloads, HTTP/HTTPS"""
        return {
            "Destination Port": np.random.choice([80, 443, 8080]),  # Web ports
            "Flow Duration": np.random.uniform(2000, 15000),
            "Total Fwd Packets": np.random.uniform(30, 150),
            "Total Length of Fwd Packets": np.random.uniform(10000, 50000),
            "Fwd Packet Length Max": np.random.uniform(800, 1500),  # Large payloads
            "Fwd Packet Length Min": np.random.uniform(60, 150),
            "Fwd Packet Length Mean": np.random.uniform(300, 800),  # High mean
            "Fwd Packet Length Std": np.random.uniform(100, 300),
            "Bwd Packet Length Max": np.random.uniform(500, 1200),
            "Bwd Packet Length Min": np.random.uniform(50, 100),
            "Bwd Packet Length Mean": np.random.uniform(200, 500),
            "Bwd Packet Length Std": np.random.uniform(50, 200),
            "Flow Bytes/s": np.random.uniform(8000, 30000),
            "Flow Packets/s": np.random.uniform(30, 150),
            "Flow IAT Mean": np.random.uniform(50, 200),
            "Flow IAT Std": np.random.uniform(20, 100),
            "Flow IAT Max": np.random.uniform(200, 1000),
            "Flow IAT Min": np.random.uniform(10, 50),
            "Fwd IAT Total": np.random.uniform(2000, 15000),
            "Fwd IAT Mean": np.random.uniform(50, 200),
            "Fwd IAT Std": np.random.uniform(20, 100),
            "Fwd IAT Max": np.random.uniform(200, 1000),
            "Fwd IAT Min": np.random.uniform(10, 50),
            "Bwd IAT Total": np.random.uniform(1500, 10000),
            "Bwd IAT Mean": np.random.uniform(60, 250),
            "Bwd IAT Std": np.random.uniform(30, 120),
            "Bwd IAT Max": np.random.uniform(300, 1200),
            "Bwd IAT Min": np.random.uniform(15, 60),
            "Fwd Header Length": np.random.uniform(1500, 8000),
            "Bwd Header Length": np.random.uniform(1000, 5000),
            "Fwd Packets/s": np.random.uniform(30, 100),
            "Bwd Packets/s": np.random.uniform(20, 80),
            "Min Packet Length": 60,
            "Max Packet Length": 1500,
            "Packet Length Mean": np.random.uniform(300, 700),
            "Packet Length Std": np.random.uniform(100, 300),
            "Packet Length Variance": np.random.uniform(10000, 90000),
            "FIN Flag Count": np.random.uniform(2, 15),
            "PSH Flag Count": np.random.uniform(15, 60),
            "ACK Flag Count": np.random.uniform(30, 120),
            "Average Packet Size": np.random.uniform(300, 700),
            "Subflow Fwd Bytes": np.random.uniform(10000, 50000),
            "Init_Win_bytes_forward": 8192,
            "Init_Win_bytes_backward": 8192,
            "act_data_pkt_fwd": np.random.uniform(15, 60),
            "min_seg_size_forward": 20,
            "Active Mean": np.random.uniform(3000, 12000),
            "Active Max": np.random.uniform(8000, 25000),
            "Active Min": np.random.uniform(1000, 5000),
            "Idle Mean": np.random.uniform(300, 2000),
            "Idle Max": np.random.uniform(1000, 8000),
            "Idle Min": np.random.uniform(100, 800)
        }
    
    def _infiltration_profile(self, event):
        """Infiltration: Stealthy, low-rate, varied patterns"""
        return {
            "Destination Port": np.random.choice([22, 80, 443, 8080]),
            "Flow Duration": np.random.uniform(10000, 50000),  # Long duration
            "Total Fwd Packets": np.random.uniform(20, 100),
            "Total Length of Fwd Packets": np.random.uniform(3000, 15000),
            "Fwd Packet Length Max": np.random.uniform(300, 800),
            "Fwd Packet Length Min": np.random.uniform(40, 100),
            "Fwd Packet Length Mean": np.random.uniform(150, 400),
            "Fwd Packet Length Std": np.random.uniform(50, 150),
            "Bwd Packet Length Max": np.random.uniform(250, 700),
            "Bwd Packet Length Min": np.random.uniform(40, 90),
            "Bwd Packet Length Mean": np.random.uniform(120, 350),
            "Bwd Packet Length Std": np.random.uniform(40, 130),
            "Flow Bytes/s": np.random.uniform(1000, 5000),  # Low rate
            "Flow Packets/s": np.random.uniform(10, 50),  # Low rate
            "Flow IAT Mean": np.random.uniform(200, 800),  # Higher intervals
            "Flow IAT Std": np.random.uniform(100, 400),
            "Flow IAT Max": np.random.uniform(1000, 5000),
            "Flow IAT Min": np.random.uniform(50, 200),
            "Fwd IAT Total": np.random.uniform(10000, 50000),
            "Fwd IAT Mean": np.random.uniform(200, 800),
            "Fwd IAT Std": np.random.uniform(100, 400),
            "Fwd IAT Max": np.random.uniform(1000, 5000),
            "Fwd IAT Min": np.random.uniform(50, 200),
            "Bwd IAT Total": np.random.uniform(8000, 40000),
            "Bwd IAT Mean": np.random.uniform(250, 900),
            "Bwd IAT Std": np.random.uniform(120, 450),
            "Bwd IAT Max": np.random.uniform(1200, 6000),
            "Bwd IAT Min": np.random.uniform(60, 250),
            "Fwd Header Length": np.random.uniform(500, 3000),
            "Bwd Header Length": np.random.uniform(400, 2000),
            "Fwd Packets/s": np.random.uniform(10, 40),
            "Bwd Packets/s": np.random.uniform(8, 35),
            "Min Packet Length": 40,
            "Max Packet Length": 800,
            "Packet Length Mean": np.random.uniform(150, 380),
            "Packet Length Std": np.random.uniform(50, 140),
            "Packet Length Variance": np.random.uniform(2500, 20000),
            "FIN Flag Count": np.random.uniform(1, 10),
            "PSH Flag Count": np.random.uniform(10, 40),
            "ACK Flag Count": np.random.uniform(20, 80),
            "Average Packet Size": np.random.uniform(150, 380),
            "Subflow Fwd Bytes": np.random.uniform(3000, 15000),
            "Init_Win_bytes_forward": 8192,
            "Init_Win_bytes_backward": 8192,
            "act_data_pkt_fwd": np.random.uniform(10, 40),
            "min_seg_size_forward": 20,
            "Active Mean": np.random.uniform(5000, 20000),
            "Active Max": np.random.uniform(10000, 40000),
            "Active Min": np.random.uniform(2000, 10000),
            "Idle Mean": np.random.uniform(1000, 5000),
            "Idle Max": np.random.uniform(3000, 15000),
            "Idle Min": np.random.uniform(500, 3000)
        }
    
    def _botnet_profile(self, event):
        """Botnet/Bots: Periodic callbacks, C&C communication"""
        return {
            "Destination Port": np.random.choice([80, 443, 8080, 6667, 1234]),
            "Flow Duration": np.random.uniform(5000, 25000),
            "Total Fwd Packets": np.random.uniform(40, 180),
            "Total Length of Fwd Packets": np.random.uniform(5000, 25000),
            "Fwd Packet Length Max": np.random.uniform(400, 1000),
            "Fwd Packet Length Min": np.random.uniform(50, 120),
            "Fwd Packet Length Mean": np.random.uniform(180, 450),
            "Fwd Packet Length Std": np.random.uniform(60, 180),
            "Bwd Packet Length Max": np.random.uniform(350, 900),
            "Bwd Packet Length Min": np.random.uniform(45, 110),
            "Bwd Packet Length Mean": np.random.uniform(160, 420),
            "Bwd Packet Length Std": np.random.uniform(55, 170),
            "Flow Bytes/s": np.random.uniform(3000, 12000),
            "Flow Packets/s": np.random.uniform(25, 120),
            "Flow IAT Mean": np.random.uniform(100, 400),
            "Flow IAT Std": np.random.uniform(50, 200),
            "Flow IAT Max": np.random.uniform(500, 2000),
            "Flow IAT Min": np.random.uniform(20, 100),
            "Fwd IAT Total": np.random.uniform(5000, 25000),
            "Fwd IAT Mean": np.random.uniform(100, 400),
            "Fwd IAT Std": np.random.uniform(50, 200),
            "Fwd IAT Max": np.random.uniform(500, 2000),
            "Fwd IAT Min": np.random.uniform(20, 100),
            "Bwd IAT Total": np.random.uniform(4000, 20000),
            "Bwd IAT Mean": np.random.uniform(120, 450),
            "Bwd IAT Std": np.random.uniform(60, 220),
            "Bwd IAT Max": np.random.uniform(600, 2500),
            "Bwd IAT Min": np.random.uniform(25, 120),
            "Fwd Header Length": np.random.uniform(1000, 6000),
            "Bwd Header Length": np.random.uniform(800, 4500),
            "Fwd Packets/s": np.random.uniform(25, 100),
            "Bwd Packets/s": np.random.uniform(20, 90),
            "Min Packet Length": 50,
            "Max Packet Length": 1000,
            "Packet Length Mean": np.random.uniform(180, 440),
            "Packet Length Std": np.random.uniform(60, 175),
            "Packet Length Variance": np.random.uniform(3600, 30000),
            "FIN Flag Count": np.random.uniform(3, 18),
            "PSH Flag Count": np.random.uniform(18, 70),
            "ACK Flag Count": np.random.uniform(40, 140),
            "Average Packet Size": np.random.uniform(180, 440),
            "Subflow Fwd Bytes": np.random.uniform(5000, 25000),
            "Init_Win_bytes_forward": 8192,
            "Init_Win_bytes_backward": 8192,
            "act_data_pkt_fwd": np.random.uniform(18, 70),
            "min_seg_size_forward": 20,
            "Active Mean": np.random.uniform(4000, 18000),
            "Active Max": np.random.uniform(9000, 35000),
            "Active Min": np.random.uniform(1500, 8000),
            "Idle Mean": np.random.uniform(800, 4000),
            "Idle Max": np.random.uniform(2000, 12000),
            "Idle Min": np.random.uniform(300, 2500)
        }
    
    def _generic_attack_profile(self, event):
        """Generic attack pattern for unknown attack types"""
        return {
            "Destination Port": np.random.randint(1, 65535),
            "Flow Duration": np.random.uniform(1000, 20000),
            "Total Fwd Packets": np.random.uniform(50, 300),
            "Total Length of Fwd Packets": np.random.uniform(5000, 30000),
            "Fwd Packet Length Max": np.random.uniform(500, 1200),
            "Fwd Packet Length Min": np.random.uniform(40, 100),
            "Fwd Packet Length Mean": np.random.uniform(200, 500),
            "Fwd Packet Length Std": np.random.uniform(50, 200),
            "Bwd Packet Length Max": np.random.uniform(400, 1000),
            "Bwd Packet Length Min": np.random.uniform(40, 90),
            "Bwd Packet Length Mean": np.random.uniform(150, 400),
            "Bwd Packet Length Std": np.random.uniform(40, 180),
            "Flow Bytes/s": np.random.uniform(5000, 25000),
            "Flow Packets/s": np.random.uniform(50, 250),
            "Flow IAT Mean": np.random.uniform(50, 300),
            "Flow IAT Std": np.random.uniform(20, 150),
            "Flow IAT Max": np.random.uniform(200, 1500),
            "Flow IAT Min": np.random.uniform(5, 50),
            "Fwd IAT Total": np.random.uniform(1000, 20000),
            "Fwd IAT Mean": np.random.uniform(50, 300),
            "Fwd IAT Std": np.random.uniform(20, 150),
            "Fwd IAT Max": np.random.uniform(200, 1500),
            "Fwd IAT Min": np.random.uniform(5, 50),
            "Bwd IAT Total": np.random.uniform(800, 15000),
            "Bwd IAT Mean": np.random.uniform(60, 350),
            "Bwd IAT Std": np.random.uniform(25, 180),
            "Bwd IAT Max": np.random.uniform(250, 1800),
            "Bwd IAT Min": np.random.uniform(8, 60),
            "Fwd Header Length": np.random.uniform(1000, 7000),
            "Bwd Header Length": np.random.uniform(800, 5000),
            "Fwd Packets/s": np.random.uniform(50, 200),
            "Bwd Packets/s": np.random.uniform(30, 150),
            "Min Packet Length": 40,
            "Max Packet Length": 1200,
            "Packet Length Mean": np.random.uniform(200, 450),
            "Packet Length Std": np.random.uniform(50, 190),
            "Packet Length Variance": np.random.uniform(2500, 35000),
            "FIN Flag Count": np.random.uniform(2, 15),
            "PSH Flag Count": np.random.uniform(15, 65),
            "ACK Flag Count": np.random.uniform(40, 150),
            "Average Packet Size": np.random.uniform(200, 450),
            "Subflow Fwd Bytes": np.random.uniform(5000, 30000),
            "Init_Win_bytes_forward": 8192,
            "Init_Win_bytes_backward": 8192,
            "act_data_pkt_fwd": np.random.uniform(15, 65),
            "min_seg_size_forward": 20,
            "Active Mean": np.random.uniform(3000, 15000),
            "Active Max": np.random.uniform(7000, 30000),
            "Active Min": np.random.uniform(1000, 7000),
            "Idle Mean": np.random.uniform(500, 3500),
            "Idle Max": np.random.uniform(1500, 10000),
            "Idle Min": np.random.uniform(200, 2000)
        }


if __name__ == "__main__":
    # Demo usage
    print("=" * 60)
    print("ThreatFlux - Feature Mapper Demo")
    print("=" * 60)
    
    mapper = FeatureMapper()
    
    test_attacks = [
        {'attack_type': 'DDoS', 'source_ip': '192.168.1.100'},
        {'attack_type': 'Port Scan', 'source_ip': '10.0.0.50'},
        {'attack_type': 'SQL Injection', 'source_ip': '172.16.0.200'},
        {'attack_type': 'Brute Force', 'source_ip': '8.8.8.8'}
    ]
    
    for attack in test_attacks:
        print(f"\n{attack['attack_type']} from {attack['source_ip']}:")
        features = mapper.map_attack_to_features(attack)
        print(f"  Destination Port: {features['Destination Port']}")
        print(f"  Flow Packets/s: {features['Flow Packets/s']:.1f}")
        print(f"  Flow Bytes/s: {features['Flow Bytes/s']:.1f}")
        print(f"  Avg Packet Size: {features['Average Packet Size']:.1f}")
