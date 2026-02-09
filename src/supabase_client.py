"""
ThreatFlux - Supabase Database Client
Handles connection and operations with Supabase PostgreSQL database
"""

import os
import httpx
from postgrest import SyncPostgrestClient
from dotenv import load_dotenv
from datetime import datetime

# Load environment variables
load_dotenv()


class SupabaseClient:
    """
    Supabase database client for managing attack events
    """
    
    def __init__(self):
        """Initialize Supabase client"""
        self.url = os.getenv('SUPABASE_URL')
        self.key = os.getenv('SUPABASE_KEY')
        self.client = None
        self.headers = None
        
        if not self.url or not self.key:
            print("Warning: SUPABASE_URL or SUPABASE_KEY not set in .env file")
        
    def connect(self):
        """Establish connection to Supabase"""
        try:
            # Set up headers for authentication
            self.headers = {
                "apikey": self.key,
                "Authorization": f"Bearer {self.key}"
            }
            
            # Create PostgREST client
            rest_url = f"{self.url}/rest/v1"
            self.client = SyncPostgrestClient(
                base_url=rest_url,
                schema="public",
                headers=self.headers
            )
            print("Connected to Supabase successfully")
            return True
        except Exception as e:
            print(f"Error connecting to Supabase: {e}")
            return False
    
    def get_attack_events(self, limit=100, order_by='timestamp', ascending=False):
        """
        Retrieve attack events from database
        
        Args:
            limit: Maximum number of records to fetch
            order_by: Column to sort by (default: timestamp)
            ascending: Sort order (default: False for newest first)
        
        Returns:
            List of attack event dictionaries
        """
        try:
            if not self.client:
                self.connect()
            
            # Build query
            query = self.client.from_("attack_events").select("*")
            
            # Apply ordering
            if ascending:
                query = query.order(order_by, desc=False)
            else:
                query = query.order(order_by, desc=True)
            
            # Apply limit
            query = query.limit(limit)
            
            # Execute query
            response = query.execute()
            
            return response.data
            
        except Exception as e:
            print(f"Error fetching attack events: {e}")
            return []
    
    def get_attack_by_id(self, event_id):
        """
        Retrieve a specific attack event by ID
        
        Args:
            event_id: Event ID
        
        Returns:
            Attack event dictionary or None
        """
        try:
            if not self.client:
                self.connect()
            
            response = self.client.from_("attack_events")\
                .select("*")\
                .eq("id", event_id)\
                .execute()
            
            if response.data:
                return response.data[0]
            return None
            
        except Exception as e:
            print(f"Error fetching attack by ID: {e}")
            return None
    
    def insert_attack_event(self, event_data):
        """
        Insert a new attack event
        
        Args:
            event_data: Dictionary with event data
        
        Returns:
            Inserted event data or None
        """
        try:
            if not self.client:
                self.connect()
            
            response = self.client.from_("attack_events")\
                .insert(event_data)\
                .execute()
            
            return response.data[0] if response.data else None
            
        except Exception as e:
            print(f"Error inserting attack event: {e}")
            return None
    
    def update_attack_prediction(self, event_id, prediction_data):
        """
        Update attack event with ML prediction results
        
        Args:
            event_id: Event ID
            prediction_data: Dictionary with prediction fields
        
        Returns:
            Updated event data or None
        """
        try:
            if not self.client:
                self.connect()
            
            response = self.client.from_("attack_events")\
                .update(prediction_data)\
                .eq("id", event_id)\
                .execute()
            
            return response.data[0] if response.data else None
            
        except Exception as e:
            print(f"Error updating prediction: {e}")
            return None
    
    def get_statistics(self):
        """
        Get summary statistics for dashboard
        
        Returns:
            Dictionary with statistics
        """
        try:
            if not self.client:
                self.connect()
            
            # Total events
            total_response = self.client.from_("attack_events")\
                .select("id", count="exact")\
                .execute()
            total_requests = len(total_response.data) if total_response.data else 0
            
            # Threats detected (predicted as attack)
            threats_response = self.client.from_("attack_events")\
                .select("id", count="exact")\
                .eq("ml_prediction", "Attack")\
                .execute()
            threats_detected = len(threats_response.data) if threats_response.data else 0
            
            # Most active source IP
            ip_response = self.client.from_("attack_events")\
                .select("source_ip")\
                .execute()
            
            most_active_ip = 'N/A'
            if ip_response.data:
                from collections import Counter
                ip_counts = Counter([event['source_ip'] for event in ip_response.data])
                if ip_counts:
                    most_active_ip = ip_counts.most_common(1)[0][0]
            
            # Highest risk score
            risk_response = self.client.from_("attack_events")\
                .select("risk_score")\
                .order("risk_score", desc=True)\
                .limit(1)\
                .execute()
            
            highest_risk = 0
            if risk_response.data and risk_response.data[0].get('risk_score'):
                highest_risk = risk_response.data[0]['risk_score']
            
            return {
                'total_requests': total_requests,
                'threats_detected': threats_detected,
                'most_active_ip': most_active_ip,
                'highest_risk': highest_risk
            }
            
        except Exception as e:
            print(f"Error fetching statistics: {e}")
            return {
                'total_requests': 0,
                'threats_detected': 0,
                'most_active_ip': 'N/A',
                'highest_risk': 0
            }
    
    def get_attack_type_distribution(self):
        """
        Get distribution of attack types
        
        Returns:
            Dictionary mapping attack types to counts
        """
        try:
            if not self.client:
                self.connect()
            
            response = self.client.from_("attack_events")\
                .select("attack_type")\
                .execute()
            
            if not response.data:
                return {}
            
            from collections import Counter
            attack_counts = Counter([event['attack_type'] for event in response.data])
            
            return dict(attack_counts)
            
        except Exception as e:
            print(f"Error fetching attack type distribution: {e}")
            return {}


# Database schema for reference
"""
CREATE TABLE attack_events (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ DEFAULT NOW(),
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45),
    attack_type VARCHAR(100) NOT NULL,
    description TEXT,
    ml_prediction VARCHAR(20),
    confidence FLOAT,
    risk_score FLOAT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Create index for faster queries
CREATE INDEX idx_timestamp ON attack_events(timestamp DESC);
CREATE INDEX idx_source_ip ON attack_events(source_ip);
CREATE INDEX idx_attack_type ON attack_events(attack_type);
"""


if __name__ == "__main__":
    # Example usage
    print("="*60)
    print("ThreatFlux - Supabase Client Demo")
    print("="*60)
    
    client = SupabaseClient()
    
    if client.connect():
        print("\nFetching attack events...")
        events = client.get_attack_events(limit=5)
        print(f"Found {len(events)} events")
        
        if events:
            print("\nLatest event:")
            print(events[0])
        
        print("\nFetching statistics...")
        stats = client.get_statistics()
        print(f"Total Requests: {stats['total_requests']}")
        print(f"Threats Detected: {stats['threats_detected']}")
        print(f"Most Active IP: {stats['most_active_ip']}")
        print(f"Highest Risk: {stats['highest_risk']}")
    else:
        print("\nFailed to connect to Supabase")
        print("Please ensure:")
        print("1. You have created a .env file from .env.example")
        print("2. SUPABASE_URL and SUPABASE_KEY are set correctly")
