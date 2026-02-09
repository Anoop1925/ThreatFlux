"""
ThreatFlux - Prediction Module
Loads trained model and makes predictions on attack events
"""

import numpy as np
import pandas as pd
import joblib
import os


class ThreatPredictor:
    """
    ML-based threat predictor
    Loads trained model and makes predictions on attack event data
    """
    
    def __init__(self, model_path='backend/model.pkl'):
        """
        Initialize predictor with trained model
        
        Args:
            model_path: Path to the saved model file
        """
        self.model_path = model_path
        self.model = None
        self.feature_columns = None
        self.is_loaded = False
        
    def load_model(self):
        """Load the trained model and feature columns"""
        try:
            # Load model
            if not os.path.exists(self.model_path):
                raise FileNotFoundError(f"Model not found at {self.model_path}")
            
            self.model = joblib.load(self.model_path)
            print(f"Model loaded from {self.model_path}")
            
            # Load feature columns
            features_path = self.model_path.replace('.pkl', '_features.pkl')
            if os.path.exists(features_path):
                self.feature_columns = joblib.load(features_path)
                print(f"Features loaded: {len(self.feature_columns)} columns")
            else:
                print("Warning: Feature columns file not found. Using model defaults.")
                self.feature_columns = None
            
            self.is_loaded = True
            return True
            
        except Exception as e:
            print(f"Error loading model: {e}")
            self.is_loaded = False
            return False
    
    def predict_single(self, features):
        """
        Predict threat for a single event
        
        Args:
            features: Dictionary or list of feature values
            
        Returns:
            Dictionary with prediction results
        """
        if not self.is_loaded:
            raise RuntimeError("Model not loaded. Call load_model() first.")
        
        # Convert to numpy array
        if isinstance(features, dict):
            if self.feature_columns:
                X = np.array([[features.get(col, 0) for col in self.feature_columns]])
            else:
                X = np.array([list(features.values())])
        else:
            X = np.array([features])
        
        # Make prediction
        prediction = self.model.predict(X)[0]
        probability = self.model.predict_proba(X)[0]
        
        return {
            'prediction': 'Attack' if prediction == 1 else 'Benign',
            'prediction_label': int(prediction),
            'confidence': float(max(probability)),
            'attack_probability': float(probability[1]),
            'benign_probability': float(probability[0])
        }
    
    def predict_batch(self, features_list):
        """
        Predict threats for multiple events
        
        Args:
            features_list: List of feature dictionaries or arrays
            
        Returns:
            List of prediction dictionaries
        """
        if not self.is_loaded:
            raise RuntimeError("Model not loaded. Call load_model() first.")
        
        results = []
        for features in features_list:
            result = self.predict_single(features)
            results.append(result)
        
        return results
    
    def get_risk_score(self, attack_type, attack_probability):
        """
        Calculate risk score based on attack type and ML confidence
        
        Args:
            attack_type: Type of attack (string)
            attack_probability: Probability from ML model (0-1)
            
        Returns:
            Risk score (0-100)
        """
        # Base score from ML probability
        base_score = attack_probability * 100
        
        # Adjust based on attack type severity
        severity_multipliers = {
            'ddos': 1.2,
            'dos': 1.2,
            'portscan': 0.8,
            'bruteforce': 1.1,
            'brute force': 1.1,
            'sql injection': 1.3,
            'xss': 1.2,
            'infiltration': 1.4,
            'botnet': 1.3
        }
        
        attack_lower = attack_type.lower()
        multiplier = 1.0
        
        for key, mult in severity_multipliers.items():
            if key in attack_lower:
                multiplier = mult
                break
        
        # Calculate final score (capped at 100)
        risk_score = min(base_score * multiplier, 100)
        
        return round(risk_score, 2)


def predict_from_attack_metadata(attack_event):
    """
    Make ML-based prediction for attack event using real feature mapping
    
    Converts attack metadata into CICIDS2017-like features and
    runs XGBoost model inference to get real predictions.
    
    Args:
        attack_event: Dictionary with attack event data
                     {attack_type, source_ip, destination_ip, timestamp, ...}
    
    Returns:
        Dictionary with ML prediction results
        {prediction, prediction_label, confidence, attack_probability, 
         benign_probability, risk_score}
    """
    from src.feature_mapper import FeatureMapper
    
    # Initialize predictor
    predictor = ThreatPredictor(model_path='backend/model.pkl')
    
    if not predictor.load_model():
        # Fallback if model not loaded
        print("⚠ Warning: ML model not loaded, using fallback prediction")
        return {
            'prediction': 'Attack',
            'prediction_label': 1,
            'confidence': 0.85,
            'attack_probability': 0.85,
            'benign_probability': 0.15,
            'risk_score': 75.0
        }
    
    # Map attack metadata to CICIDS features
    mapper = FeatureMapper()
    feature_dict = mapper.map_attack_to_features(attack_event)
    
    # Convert to ordered array matching model's expected features
    feature_array = [feature_dict[col] for col in predictor.feature_columns]
    
    # Make ML prediction
    result = predictor.predict_single(feature_array)
    
    # Calculate risk score using ML confidence
    risk_score = predictor.get_risk_score(
        attack_event.get('attack_type', 'unknown'),
        result['attack_probability']
    )
    
    result['risk_score'] = risk_score
    
    return result


# Keep old function name for backward compatibility
def predict_from_placeholder(attack_event):
    """
    Backward compatibility wrapper
    Now uses real ML inference via feature mapping
    """
    return predict_from_attack_metadata(attack_event)


if __name__ == "__main__":
    # Example usage
    print("="*60)
    print("ThreatFlux - ML Prediction Module Demo")
    print("="*60)
    
    # Test prediction with real ML inference
    predictor = ThreatPredictor()
    
    if predictor.load_model():
        # Example attack events with different types
        test_events = [
            {
                'timestamp': '2026-02-09 14:30:00',
                'source_ip': '192.168.1.100',
                'destination_ip': '10.0.0.1',
                'attack_type': 'DDoS'
            },
            {
                'timestamp': '2026-02-09 14:31:00',
                'source_ip': '10.0.0.50',
                'destination_ip': '10.0.0.1',
                'attack_type': 'Port Scan'
            },
            {
                'timestamp': '2026-02-09 14:32:00',
                'source_ip': '172.16.0.200',
                'destination_ip': '10.0.0.1',
                'attack_type': 'SQL Injection'
            }
        ]
        
        print("\nTesting ML-based predictions:\n")
        
        for event in test_events:
            print(f"Attack: {event['attack_type']} from {event['source_ip']}")
            
            result = predict_from_attack_metadata(event)
            
            print(f"  ML Prediction: {result['prediction']}")
            print(f"  Confidence: {result['confidence']:.2%}")
            print(f"  Attack Probability: {result['attack_probability']:.2%}")
            print(f"  Risk Score: {result['risk_score']}/100")
            print()
    else:
        print("\nModel not found. Please train models first:")
        print("  python train_cicids2017.py")
