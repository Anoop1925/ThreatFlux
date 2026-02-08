"""
ThreatFlux - ML Model Training Module
Trains multiple classifiers and evaluates performance
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import (
    accuracy_score, 
    precision_score, 
    recall_score, 
    f1_score, 
    roc_auc_score,
    classification_report,
    confusion_matrix
)
import joblib
import os
import sys

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.preprocess import load_dataset, preprocess_dataset


def train_logistic_regression(X_train, y_train):
    """Train Logistic Regression model"""
    print("\n" + "="*50)
    print("Training Logistic Regression...")
    print("="*50)
    
    model = LogisticRegression(
        max_iter=1000,
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_train, y_train)
    
    print("Logistic Regression training complete!")
    return model


def train_random_forest(X_train, y_train):
    """Train Random Forest model"""
    print("\n" + "="*50)
    print("Training Random Forest...")
    print("="*50)
    
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        random_state=42,
        n_jobs=-1,
        verbose=1
    )
    model.fit(X_train, y_train)
    
    print("Random Forest training complete!")
    return model


def train_xgboost(X_train, y_train):
    """Train XGBoost model"""
    print("\n" + "="*50)
    print("Training XGBoost...")
    print("="*50)
    
    model = XGBClassifier(
        n_estimators=100,
        max_depth=10,
        learning_rate=0.1,
        random_state=42,
        n_jobs=-1,
        verbosity=1
    )
    model.fit(X_train, y_train)
    
    print("XGBoost training complete!")
    return model


def evaluate_model(model, X_test, y_test, model_name):
    """
    Evaluate model performance
    
    Args:
        model: Trained model
        X_test: Test features
        y_test: Test labels
        model_name: Name of the model for display
    
    Returns:
        Dictionary with evaluation metrics
    """
    print(f"\n{'='*50}")
    print(f"Evaluating {model_name}")
    print('='*50)
    
    # Make predictions
    y_pred = model.predict(X_test)
    y_pred_proba = model.predict_proba(X_test)[:, 1]
    
    # Calculate metrics
    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    roc_auc = roc_auc_score(y_test, y_pred_proba)
    
    # Display results
    print(f"\nAccuracy:  {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1-Score:  {f1:.4f}")
    print(f"ROC-AUC:   {roc_auc:.4f}")
    
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Benign', 'Attack']))
    
    return {
        'model_name': model_name,
        'accuracy': accuracy,
        'precision': precision,
        'recall': recall,
        'f1_score': f1,
        'roc_auc': roc_auc
    }


def save_model(model, model_name, feature_columns, output_dir='models'):
    """
    Save trained model and metadata
    
    Args:
        model: Trained model
        model_name: Name for saving
        feature_columns: List of feature names
        output_dir: Output directory
    """
    os.makedirs(output_dir, exist_ok=True)
    
    # Save model
    model_path = os.path.join(output_dir, f'{model_name}.joblib')
    joblib.dump(model, model_path)
    print(f"\nModel saved to {model_path}")
    
    # Save feature columns
    features_path = os.path.join(output_dir, f'{model_name}_features.joblib')
    joblib.dump(feature_columns, features_path)
    print(f"Features saved to {features_path}")


def main():
    """Main training pipeline"""
    
    # Configuration
    csv_path = 'data/your_ids_dataset.csv'  # Update this path
    test_size = 0.2
    random_state = 42
    
    print("="*60)
    print("ThreatFlux - ML Model Training")
    print("="*60)
    
    # Load and preprocess data
    if not os.path.exists(csv_path):
        print(f"\nERROR: Dataset not found at {csv_path}")
        print("Please place your IDS dataset CSV file in the 'data' folder")
        return
    
    df = load_dataset(csv_path)
    X, y, encoder, feature_columns = preprocess_dataset(df)
    
    # Split data
    print(f"\nSplitting data: {100*(1-test_size):.0f}% train, {100*test_size:.0f}% test...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, 
        test_size=test_size, 
        random_state=random_state,
        stratify=y
    )
    
    print(f"Training set: {X_train.shape[0]} samples")
    print(f"Test set: {X_test.shape[0]} samples")
    
    # Train models
    models = {}
    
    # 1. Logistic Regression
    models['logistic_regression'] = train_logistic_regression(X_train, y_train)
    
    # 2. Random Forest
    models['random_forest'] = train_random_forest(X_train, y_train)
    
    # 3. XGBoost
    models['xgboost'] = train_xgboost(X_train, y_train)
    
    # Evaluate all models
    print("\n" + "="*60)
    print("MODEL EVALUATION SUMMARY")
    print("="*60)
    
    results = []
    for name, model in models.items():
        metrics = evaluate_model(model, X_test, y_test, name.replace('_', ' ').title())
        results.append(metrics)
    
    # Display comparison
    print("\n" + "="*60)
    print("PERFORMANCE COMPARISON")
    print("="*60)
    results_df = pd.DataFrame(results)
    print(results_df.to_string(index=False))
    
    # Save best model (XGBoost for production)
    print("\n" + "="*60)
    print("SAVING MODELS")
    print("="*60)
    
    save_model(models['xgboost'], 'xgboost_model', feature_columns)
    save_model(models['random_forest'], 'random_forest_model', feature_columns)
    save_model(models['logistic_regression'], 'logistic_regression_model', feature_columns)
    
    print("\n" + "="*60)
    print("TRAINING COMPLETE!")
    print("="*60)
    print(f"Models saved in 'models/' directory")
    print(f"XGBoost model will be used for predictions in production")


if __name__ == "__main__":
    main()
