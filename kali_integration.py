#!/usr/bin/env python3
"""
Kali Linux Integration Script for ThreatFlux
This script simulates sending attack data from Kali to ThreatFlux dashboard
"""

import httpx
import sys
import time
from datetime import datetime

# Configuration
THREATFLUX_URL = "http://127.0.0.1:5000"  # Change to your ThreatFlux server IP
KALI_IP = "192.168.1.50"  # Change to your Kali Linux IP
TARGET_IP = "10.0.0.1"  # Change to your target IP


def send_attack(attack_type, description=""):
    """Send attack data to ThreatFlux for ML analysis"""
    
    payload = {
        "attack_type": attack_type,
        "source_ip": KALI_IP,
        "destination_ip": TARGET_IP,
        "timestamp": datetime.utcnow().isoformat(),
        "description": description or f"{attack_type} attack from Kali Linux"
    }
    
    try:
        print(f"🚀 Sending: {attack_type}")
        response = httpx.post(
            f"{THREATFLUX_URL}/api/kali/attack",
            json=payload,
            timeout=10
        )
        
        if response.status_code == 200:
            result = response.json()
            if result['success']:
                data = result['data']
                print(f"   ✅ ML Prediction: {data['ml_prediction']}")
                print(f"   📊 Confidence: {data['confidence']:.2%}")
                print(f"   🎯 Attack Probability: {data['attack_probability']:.2%}")
                print(f"   ⚠️  Risk Score: {data['risk_score']:.1f}/100")
                print(f"   💾 Event ID: {data.get('event_id')}")
                return True
            else:
                print(f"   ❌ Error: {result.get('error')}")
                return False
        else:
            print(f"   ❌ HTTP {response.status_code}: {response.text}")
            return False
            
    except httpx.ConnectError:
        print(f"   ❌ Cannot connect to ThreatFlux at {THREATFLUX_URL}")
        print("   Make sure the dashboard is running: python app.py")
        return False
    except Exception as e:
        print(f"   ❌ Exception: {e}")
        return False


def main():
    print("=" * 70)
    print("ThreatFlux - Kali Linux Integration")
    print("=" * 70)
    print(f"Target Dashboard: {THREATFLUX_URL}")
    print(f"Kali IP: {KALI_IP}")
    print(f"Target IP: {TARGET_IP}")
    print("=" * 70)
    print()
    
    # Test connection
    print("Testing connection to ThreatFlux...")
    try:
        response = httpx.get(f"{THREATFLUX_URL}/api/health", timeout=5)
        if response.status_code == 200:
            health = response.json()
            print(f"✅ Connected! ML Model: {'Loaded' if health.get('model_loaded') else 'Not Loaded'}")
        else:
            print(f"⚠️  Dashboard responded but with status {response.status_code}")
    except:
        print("❌ Cannot connect to ThreatFlux. Make sure it's running!")
        print("   Start ThreatFlux: python app.py")
        sys.exit(1)
    
    print()
    print("Sending attack simulations...")
    print()
    
    # Simulate different attack types
    attacks = [
        ("DDoS", "Distributed Denial of Service - High volume traffic flood"),
        ("Port Scan", "Network reconnaissance - Scanning for open ports"),
        ("SQL Injection", "Web application attack - Database exploitation attempt"),
        ("Brute Force", "Authentication attack - Password cracking attempt"),
        ("XSS", "Web application attack - Cross-site scripting payload"),
        ("Infiltration", "Advanced persistent threat - Stealthy network infiltration"),
    ]
    
    success_count = 0
    for attack_type, description in attacks:
        if send_attack(attack_type, description):
            success_count += 1
        print()
        time.sleep(1)  # Rate limit
    
    print("=" * 70)
    print(f"✅ Successfully sent {success_count}/{len(attacks)} attacks")
    print(f"📊 View results at: {THREATFLUX_URL}")
    print("=" * 70)
    
    # Instructions for real attack integration
    print()
    print("💡 INTEGRATION GUIDE:")
    print("   1. After running real attacks (nmap, hping3, sqlmap, etc.)")
    print("   2. Call send_attack() with the attack type")
    print("   3. ThreatFlux will:")
    print("      - Map attack to CICIDS2017 features")
    print("      - Run XGBoost ML inference")
    print("      - Store with real confidence scores")
    print("      - Display on dashboard")
    print()
    print("Example:")
    print("   # After running: nmap -p- 10.0.0.1")
    print("   send_attack('Port Scan', 'Nmap full port scan')")
    print()


if __name__ == "__main__":
    main()
