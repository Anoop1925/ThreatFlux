"""
ThreatFlux - Flask Dashboard Application
Main web application for threat intelligence visualization
"""

from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
import os
import sys
from datetime import datetime, timedelta
import random

# Add src to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from src.supabase_client import SupabaseClient
from src.predictor import ThreatPredictor, predict_from_attack_metadata

# Initialize Flask app
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')
CORS(app)

# Initialize clients
db_client = SupabaseClient()
predictor = ThreatPredictor(model_path='backend/model.pkl')

# Load ML model on startup
print("Loading ML model...")
if predictor.load_model():
    print("✓ ML model loaded successfully")
else:
    print("⚠ Warning: ML model not found. Using fallback predictions.")


@app.route('/')
def index():
    """Render main dashboard"""
    return render_template('index.html')


@app.route('/api/statistics')
def get_statistics():
    """
    API endpoint to get dashboard statistics
    
    Returns:
        JSON with summary metrics
    """
    try:
        stats = db_client.get_statistics()
        return jsonify({
            'success': True,
            'data': stats
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/threats')
def get_threats():
    """
    API endpoint to get threat events
    
    Query parameters:
        limit: Maximum number of records (default: 50)
        order: Sort order - 'asc' or 'desc' (default: 'desc')
    
    Returns:
        JSON with threat events list
    """
    try:
        limit = request.args.get('limit', 50, type=int)
        order = request.args.get('order', 'desc', type=str)
        
        ascending = (order.lower() == 'asc')
        
        events = db_client.get_attack_events(limit=limit, ascending=ascending)
        
        return jsonify({
            'success': True,
            'count': len(events),
            'data': events
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/attack-distribution')
def get_attack_distribution():
    """
    API endpoint to get attack type distribution
    
    Returns:
        JSON with attack type counts
    """
    try:
        distribution = db_client.get_attack_type_distribution()
        
        # Format for charts
        labels = list(distribution.keys())
        values = list(distribution.values())
        
        return jsonify({
            'success': True,
            'data': {
                'labels': labels,
                'values': values
            }
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/timeline')
def get_timeline():
    """
    API endpoint to get requests over time
    
    Returns:
        JSON with time-series data
    """
    try:
        # Get all events
        events = db_client.get_attack_events(limit=1000)
        
        if not events:
            return jsonify({
                'success': True,
                'data': {
                    'timestamps': [],
                    'counts': []
                }
            })
        
        # Group by hour
        from collections import defaultdict
        hourly_counts = defaultdict(int)
        
        for event in events:
            # Parse timestamp
            if isinstance(event.get('timestamp'), str):
                try:
                    dt = datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00'))
                    hour_key = dt.strftime('%Y-%m-%d %H:00')
                    hourly_counts[hour_key] += 1
                except:
                    continue
        
        # Sort by time
        sorted_times = sorted(hourly_counts.keys())
        timestamps = sorted_times
        counts = [hourly_counts[t] for t in sorted_times]
        
        return jsonify({
            'success': True,
            'data': {
                'timestamps': timestamps,
                'counts': counts
            }
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/predict', methods=['POST'])
def predict_threat():
    """
    API endpoint to predict threat for an event
    
    Request body:
        {
            "attack_type": "DDoS",
            "source_ip": "192.168.1.100",
            "timestamp": "2026-02-09T14:30:00"
        }
    
    Returns:
        JSON with prediction results
    """
    try:
        event_data = request.json
        
        if not event_data:
            return jsonify({
                'success': False,
                'error': 'No event data provided'
            }), 400
        
        # Make ML-based prediction using feature mapping
        prediction = predict_from_attack_metadata(event_data)
        
        return jsonify({
            'success': True,
            'data': prediction
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/health')
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'model_loaded': predictor.is_loaded,
        'timestamp': datetime.utcnow().isoformat()
    })


@app.route('/api/kali/attack', methods=['POST'])
def receive_kali_attack():
    """
    API endpoint for Kali Linux to send attack data
    Performs real ML inference and stores in database
    
    Request body:
        {
            "attack_type": "DDoS" | "Port Scan" | "Brute Force" | "SQL Injection" | "XSS" | etc.,
            "source_ip": "192.168.1.100",
            "destination_ip": "10.0.0.1",
            "timestamp": "2026-02-09T14:30:00" (optional, defaults to now),
            "description": "Optional description"
        }
    
    Returns:
        JSON with ML prediction and storage confirmation
    """
    try:
        attack_data = request.json
        
        if not attack_data:
            return jsonify({
                'success': False,
                'error': 'No attack data provided'
            }), 400
        
        # Validate required fields
        if 'attack_type' not in attack_data or 'source_ip' not in attack_data:
            return jsonify({
                'success': False,
                'error': 'Missing required fields: attack_type, source_ip'
            }), 400
        
        # Add timestamp if not provided
        if 'timestamp' not in attack_data:
            attack_data['timestamp'] = datetime.utcnow().isoformat()
        
        # Perform ML inference using feature mapping
        print(f"🔍 Analyzing attack: {attack_data['attack_type']} from {attack_data['source_ip']}")
        prediction = predict_from_attack_metadata(attack_data)
        
        # Prepare event for storage
        event = {
            'timestamp': attack_data['timestamp'],
            'source_ip': attack_data['source_ip'],
            'destination_ip': attack_data.get('destination_ip', '10.0.0.1'),
            'attack_type': attack_data['attack_type'],
            'description': attack_data.get('description', f"Attack from Kali Linux: {attack_data['attack_type']}"),
            'ml_prediction': prediction['prediction'],
            'confidence': prediction['confidence'],
            'risk_score': prediction['risk_score']
        }
        
        # Store in database
        stored_event = db_client.insert_attack_event(event)
        
        if stored_event:
            print(f"✅ Attack stored with ML prediction: {prediction['prediction']} ({prediction['confidence']:.1%} confidence)")
            return jsonify({
                'success': True,
                'message': 'Attack analyzed and stored',
                'data': {
                    'event_id': stored_event.get('id'),
                    'ml_prediction': prediction['prediction'],
                    'confidence': prediction['confidence'],
                    'attack_probability': prediction['attack_probability'],
                    'benign_probability': prediction['benign_probability'],
                    'risk_score': prediction['risk_score'],
                    'stored_at': stored_event.get('timestamp')
                }
            })
        else:
            return jsonify({
                'success': False,
                'error': 'Failed to store attack in database',
                'prediction': prediction
            }), 500
            
    except Exception as e:
        print(f"❌ Error processing Kali attack: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


# Demo data generator (for testing without Supabase)
@app.route('/api/demo/generate', methods=['POST'])
def generate_demo_data():
    """
    Generate demo attack events for testing
    Only use this for demonstration purposes
    """
    try:
        count = request.json.get('count', 10)
        
        attack_types = [
            'DDoS', 'Port Scan', 'Brute Force', 
            'SQL Injection', 'XSS', 'Infiltration'
        ]
        
        demo_events = []
        
        for i in range(count):
            # Generate random event
            event = {
                'timestamp': (datetime.utcnow() - timedelta(hours=random.randint(0, 24))).isoformat(),
                'source_ip': f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'destination_ip': '10.0.0.1',
                'attack_type': random.choice(attack_types),
                'description': 'Simulated attack from Kali Linux'
            }
            
            # Get real ML prediction using feature mapping
            prediction = predict_from_attack_metadata(event)
            
            # Add prediction fields
            event['ml_prediction'] = prediction['prediction']
            event['confidence'] = prediction['confidence']
            event['risk_score'] = prediction['risk_score']
            
            # Insert into database
            inserted = db_client.insert_attack_event(event)
            if inserted:
                demo_events.append(inserted)
        
        return jsonify({
            'success': True,
            'message': f'Generated {len(demo_events)} demo events',
            'count': len(demo_events)
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return jsonify({
        'success': False,
        'error': 'Endpoint not found'
    }), 404


@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors"""
    return jsonify({
        'success': False,
        'error': 'Internal server error'
    }), 500


if __name__ == '__main__':
    print("="*60)
    print("ThreatFlux - AI-Based Cyber Threat Intelligence Dashboard")
    print("="*60)
    print("\nStarting Flask application...")
    print("Dashboard will be available at: http://127.0.0.1:5000")
    print("\nPress CTRL+C to stop the server")
    print("="*60)
    
    # Run Flask app
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=True
    )
