-- ThreatFlux Supabase Database Setup
-- Run this SQL in your Supabase SQL Editor

-- Create attack_events table
CREATE TABLE IF NOT EXISTS attack_events (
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

-- Create indexes for faster queries
CREATE INDEX IF NOT EXISTS idx_attack_events_timestamp ON attack_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_attack_events_source_ip ON attack_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_attack_events_attack_type ON attack_events(attack_type);
CREATE INDEX IF NOT EXISTS idx_attack_events_ml_prediction ON attack_events(ml_prediction);

-- Insert sample data for testing
INSERT INTO attack_events (source_ip, destination_ip, attack_type, ml_prediction, confidence, risk_score, description)
VALUES 
    ('192.168.1.100', '10.0.0.1', 'DDoS', 'Attack', 0.95, 87.5, 'Distributed Denial of Service attack detected'),
    ('172.16.0.50', '10.0.0.1', 'Port Scan', 'Attack', 0.88, 65.2, 'Port scanning activity detected'),
    ('10.10.10.25', '10.0.0.1', 'Brute Force', 'Attack', 0.92, 78.3, 'SSH brute force attempt'),
    ('192.168.1.105', '10.0.0.1', 'SQL Injection', 'Attack', 0.98, 94.1, 'SQL injection attempt on web server'),
    ('172.16.0.75', '10.0.0.1', 'XSS', 'Attack', 0.85, 72.8, 'Cross-site scripting attempt detected')
ON CONFLICT DO NOTHING;

-- Verify table creation
SELECT 
    'attack_events table created successfully' as status,
    COUNT(*) as sample_records
FROM attack_events;

-- Comment
COMMENT ON TABLE attack_events IS 'Stores cyber attack events for ThreatFlux dashboard visualization';
