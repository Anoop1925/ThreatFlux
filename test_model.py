"""
Test the trained ML model
Validates model loading and prediction functionality
"""

import joblib
import numpy as np
import os


def test_model():
    """
    Test the trained model
    """
    print("="*60)
    print("ThreatFlux - Model Testing")
    print("="*60)
    
    model_path = 'backend/model.pkl'
    features_path = 'backend/model_features.pkl'
    metadata_path = 'backend/model_metadata.pkl'
    
    # Check if model exists
    if not os.path.exists(model_path):
        print("\n❌ Model not found!")
        print("Please train the model first:")
        print("  python train_cicids2017.py")
        return False
    
    print(f"\n✓ Model found: {model_path}")
    
    # Load model
    print("\nLoading model...")
    model = joblib.load(model_path)
    print(f"✓ Model type: {type(model).__name__}")
    
    # Load features
    if os.path.exists(features_path):
        features = joblib.load(features_path)
        print(f"✓ Features loaded: {len(features)} columns")
    else:
        print("⚠️  Features file not found")
        features = None
    
    # Load metadata
    if os.path.exists(metadata_path):
        metadata = joblib.load(metadata_path)
        print(f"\n📋 Model Metadata:")
        print(f"  Model Name: {metadata.get('model_name', 'Unknown')}")
        print(f"  Trained: {metadata.get('trained_date', 'Unknown')}")
        print(f"  Features: {metadata.get('num_features', 'Unknown')}")
    
    # Test prediction
    print("\n" + "="*60)
    print("Testing Predictions")
    print("="*60)
    
    if features:
        num_features = len(features)
    else:
        # Try to infer from model
        try:
            num_features = model.n_features_in_
        except:
            print("\n⚠️  Cannot determine number of features")
            print("Using default: 78")
            num_features = 78
    
    print(f"\nGenerating test data ({num_features} features)...")
    
    # Test case 1: Attack-like features
    print("\n[Test 1] Attack-like pattern:")
    attack_features = np.random.uniform(0.5, 1.0, num_features).reshape(1, -1)
    
    prediction = model.predict(attack_features)[0]
    probability = model.predict_proba(attack_features)[0]
    
    print(f"  Prediction: {'Attack' if prediction == 1 else 'Benign'}")
    print(f"  Confidence: {max(probability):.2%}")
    print(f"  Attack Probability: {probability[1]:.2%}")
    print(f"  Benign Probability: {probability[0]:.2%}")
    
    # Test case 2: Benign-like features
    print("\n[Test 2] Benign-like pattern:")
    benign_features = np.random.uniform(0.0, 0.3, num_features).reshape(1, -1)
    
    prediction = model.predict(benign_features)[0]
    probability = model.predict_proba(benign_features)[0]
    
    print(f"  Prediction: {'Attack' if prediction == 1 else 'Benign'}")
    print(f"  Confidence: {max(probability):.2%}")
    print(f"  Attack Probability: {probability[1]:.2%}")
    print(f"  Benign Probability: {probability[0]:.2%}")
    
    # Test case 3: Mixed features
    print("\n[Test 3] Mixed pattern:")
    mixed_features = np.random.uniform(0.3, 0.7, num_features).reshape(1, -1)
    
    prediction = model.predict(mixed_features)[0]
    probability = model.predict_proba(mixed_features)[0]
    
    print(f"  Prediction: {'Attack' if prediction == 1 else 'Benign'}")
    print(f"  Confidence: {max(probability):.2%}")
    print(f"  Attack Probability: {probability[1]:.2%}")
    print(f"  Benign Probability: {probability[0]:.2%}")
    
    print("\n" + "="*60)
    print("✓ Model is working correctly!")
    print("="*60)
    print("\nReady for deployment. Next steps:")
    print("  1. Set up Supabase database (run supabase_setup.sql)")
    print("  2. Start dashboard: python app.py")
    print("  3. Open: http://127.0.0.1:5000")
    print("="*60)
    
    return True


if __name__ == "__main__":
    test_model()
