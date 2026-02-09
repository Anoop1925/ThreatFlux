#!/usr/bin/env python3
"""
Test Supabase Connection
"""

from src.supabase_client import SupabaseClient

print("Testing Supabase connection...")
print("=" * 60)

try:
    # Initialize client
    client = SupabaseClient()
    print("✓ Client initialized")
    
    # Test connection
    client.connect()
    print("✓ Connected to Supabase")
    
    # Get statistics
    stats = client.get_statistics()
    print("\n📊 Database Statistics:")
    print(f"  Total Requests: {stats['total_requests']}")
    print(f"  Threats Detected: {stats['threats_detected']}")
    print(f"  Most Active IP: {stats['most_active_ip']}")
    print(f"  Highest Risk: {stats['highest_risk']}")
    
    # Get recent threats
    threats = client.get_attack_events(limit=5)
    print(f"\n📋 Recent Events: {len(threats)} found")
    
    # Get attack type distribution
    distribution = client.get_attack_type_distribution()
    print(f"\n🎯 Attack Types: {len(distribution)} types found")
    if distribution:
        for attack_type, count in distribution.items():
            print(f"  {attack_type}: {count}")
    
    print("\n" + "=" * 60)
    print("✓ All tests passed! Supabase is ready.")
    print("=" * 60)
    
except Exception as e:
    print(f"\n❌ Error: {e}")
    print("\nPlease check:")
    print("  1. Supabase credentials in .env file")
    print("  2. attack_events table created (run supabase_setup.sql)")
    print("  3. Internet connection")
