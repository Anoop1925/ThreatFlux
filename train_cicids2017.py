"""
ThreatFlux - Optimized Training for CICIDS2017 Dataset
Handles large preprocessed dataset efficiently with intelligent sampling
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
import time
from collections import Counter


def load_dataset_efficiently(csv_path, sample_size=200000):
    """
    Load large CICIDS2017 dataset with intelligent sampling
    
    Args:
        csv_path: Path to the cleaned dataset
        sample_size: Number of rows to sample (default: 200k for efficiency)
    
    Returns:
        Sampled DataFrame
    """
    print("="*70)
    print("LOADING CICIDS2017 DATASET")
    print("="*70)
    
    # First, inspect the dataset structure
    print(f"\nReading dataset from: {csv_path}")
    print("Loading first 1000 rows to inspect structure...")
    
    df_sample = pd.read_csv(csv_path, nrows=1000, low_memory=False)
    print(f"\nDataset columns ({len(df_sample.columns)}):")
    print(df_sample.columns.tolist())
    print(f"\nDataset shape (sample): {df_sample.shape}")
    print(f"\nColumn data types:")
    print(df_sample.dtypes.value_counts())
    
    # Count total rows
    print("\nCounting total rows...")
    total_rows = sum(1 for _ in open(csv_path)) - 1  # Subtract header
    print(f"Total rows in dataset: {total_rows:,}")
    
    # Decide on sampling strategy
    if total_rows > sample_size:
        print(f"\n⚠️  Dataset is large ({total_rows:,} rows)")
        print(f"Sampling {sample_size:,} rows for efficient training...")
        print("This preserves class balance while keeping memory manageable.")
        
        # Calculate skip probability to get desired sample size
        skip_prob = 1 - (sample_size / total_rows)
        
        # Load with random sampling
        df = pd.read_csv(
            csv_path, 
            skiprows=lambda i: i > 0 and np.random.random() > (1 - skip_prob),
            low_memory=False
        )
        
        print(f"✓ Loaded {len(df):,} rows (sampled)")
    else:
        print(f"\nLoading full dataset ({total_rows:,} rows)...")
        df = pd.read_csv(csv_path, low_memory=False)
        print(f"✓ Loaded {len(df):,} rows")
    
    return df


def identify_label_column(df):
    """
    Identify the target label column
    Common names: 'Label', 'Attack Type', 'label', 'attack_type'
    """
    possible_names = ['Label', 'label', 'Attack Type', 'attack_type', 
                      'CLASS', 'class', 'target', 'Target']
    
    for name in possible_names:
        if name in df.columns:
            print(f"\n✓ Found label column: '{name}'")
            return name
    
    # If not found, ask user or use last column
    print("\n⚠️  Label column not found in common names.")
    print("Available columns:", df.columns.tolist())
    return df.columns[-1]  # Assume last column


def prepare_features_and_labels(df, label_column):
    """
    Prepare features and labels for training
    - Minimal preprocessing (data is already cleaned)
    - Binary classification (Benign vs Attack)
    - Drop obvious non-feature columns if present
    """
    print("\n" + "="*70)
    print("PREPARING FEATURES AND LABELS")
    print("="*70)
    
    # Extract labels
    y_raw = df[label_column]
    
    print(f"\nOriginal label distribution:")
    label_counts = y_raw.value_counts()
    for label, count in label_counts.items():
        print(f"  {label}: {count:,} ({count/len(y_raw)*100:.2f}%)")
    
    # Binary encoding: BENIGN/Normal/Normal Traffic = 0, Everything else = 1
    y = y_raw.apply(lambda x: 0 if str(x).upper() in ['BENIGN', 'NORMAL', 'NORMAL TRAFFIC'] else 1)
    
    print(f"\nBinary classification:")
    print(f"  Benign (0): {sum(y == 0):,} ({sum(y == 0)/len(y)*100:.2f}%)")
    print(f"  Attack (1): {sum(y == 1):,} ({sum(y == 1)/len(y)*100:.2f}%)")
    
    # Prepare features
    X = df.drop(columns=[label_column])
    
    # Drop obvious non-feature columns if they exist
    non_feature_cols = []
    for col in X.columns:
        col_lower = col.lower()
        # Check for ID, timestamp, IP address columns
        if any(keyword in col_lower for keyword in ['id', 'timestamp', 'time', 'date', 'ip', 'port', 'flow']):
            # Check if it's actually non-numeric (likely an identifier)
            if X[col].dtype == 'object' or col_lower in ['flow id', 'source ip', 'destination ip']:
                non_feature_cols.append(col)
    
    if non_feature_cols:
        print(f"\n⚠️  Dropping {len(non_feature_cols)} non-feature columns:")
        for col in non_feature_cols:
            print(f"  - {col}")
        X = X.drop(columns=non_feature_cols)
    
    # Handle infinite values (replace with NaN, then drop if necessary)
    print("\nChecking for infinite values...")
    inf_mask = np.isinf(X.select_dtypes(include=[np.number])).any()
    if inf_mask.any():
        inf_cols = inf_mask[inf_mask].index.tolist()
        print(f"  Found infinite values in {len(inf_cols)} columns")
        X.replace([np.inf, -np.inf], np.nan, inplace=True)
    else:
        print("  No infinite values found ✓")
    
    # Check for NaN values
    print("\nChecking for missing values...")
    nan_count = X.isna().sum().sum()
    if nan_count > 0:
        print(f"  Found {nan_count:,} missing values")
        print("  Dropping rows with missing values...")
        valid_rows = ~X.isna().any(axis=1)
        X = X[valid_rows]
        y = y[valid_rows]
        print(f"  ✓ Remaining rows: {len(X):,}")
    else:
        print("  No missing values found ✓")
    
    # Ensure all columns are numeric
    non_numeric = X.select_dtypes(exclude=[np.number]).columns
    if len(non_numeric) > 0:
        print(f"\n⚠️  Found {len(non_numeric)} non-numeric columns, dropping:")
        for col in non_numeric:
            print(f"  - {col}")
        X = X.select_dtypes(include=[np.number])
    
    print(f"\n✓ Final feature matrix: {X.shape[0]:,} rows × {X.shape[1]} features")
    print(f"✓ Features: {X.columns.tolist()[:10]}... (showing first 10)")
    
    return X, y, X.columns.tolist()


def train_and_evaluate_models(X_train, X_test, y_train, y_test):
    """
    Train and evaluate multiple ML models
    Returns best model based on F1-score
    """
    print("\n" + "="*70)
    print("TRAINING AND EVALUATING MODELS")
    print("="*70)
    
    models = {}
    results = []
    
    # 1. Logistic Regression (Fast baseline)
    print("\n[1/3] Training Logistic Regression...")
    start_time = time.time()
    lr_model = LogisticRegression(
        max_iter=500,  # Reduced for large dataset
        random_state=42,
        n_jobs=-1,
        verbose=0
    )
    lr_model.fit(X_train, y_train)
    lr_time = time.time() - start_time
    models['Logistic Regression'] = lr_model
    print(f"✓ Training completed in {lr_time:.2f} seconds")
    
    # 2. Random Forest (Robust baseline)
    print("\n[2/3] Training Random Forest...")
    start_time = time.time()
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,  # Limited depth for speed
        random_state=42,
        n_jobs=-1,
        verbose=0
    )
    rf_model.fit(X_train, y_train)
    rf_time = time.time() - start_time
    models['Random Forest'] = rf_model
    print(f"✓ Training completed in {rf_time:.2f} seconds")
    
    # 3. XGBoost (Primary model)
    print("\n[3/3] Training XGBoost...")
    start_time = time.time()
    xgb_model = XGBClassifier(
        n_estimators=100,
        max_depth=8,
        learning_rate=0.1,
        random_state=42,
        n_jobs=-1,
        verbosity=0
    )
    xgb_model.fit(X_train, y_train)
    xgb_time = time.time() - start_time
    models['XGBoost'] = xgb_model
    print(f"✓ Training completed in {xgb_time:.2f} seconds")
    
    # Evaluate all models
    print("\n" + "="*70)
    print("MODEL EVALUATION")
    print("="*70)
    
    best_model = None
    best_score = 0
    best_name = ""
    
    for name, model in models.items():
        print(f"\n{name}:")
        print("-" * 50)
        
        # Predictions
        y_pred = model.predict(X_test)
        y_pred_proba = model.predict_proba(X_test)[:, 1]
        
        # Metrics
        accuracy = accuracy_score(y_test, y_pred)
        precision = precision_score(y_test, y_pred, zero_division=0)
        recall = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        roc_auc = roc_auc_score(y_test, y_pred_proba)
        
        print(f"Accuracy:  {accuracy:.4f}")
        print(f"Precision: {precision:.4f}")
        print(f"Recall:    {recall:.4f}")
        print(f"F1-Score:  {f1:.4f}")
        print(f"ROC-AUC:   {roc_auc:.4f}")
        
        # Track best model
        if f1 > best_score:
            best_score = f1
            best_model = model
            best_name = name
        
        results.append({
            'Model': name,
            'Accuracy': accuracy,
            'Precision': precision,
            'Recall': recall,
            'F1-Score': f1,
            'ROC-AUC': roc_auc
        })
    
    # Display comparison
    print("\n" + "="*70)
    print("PERFORMANCE COMPARISON")
    print("="*70)
    results_df = pd.DataFrame(results)
    print("\n" + results_df.to_string(index=False))
    
    print(f"\n🏆 Best Model: {best_name} (F1-Score: {best_score:.4f})")
    
    return best_model, best_name, results_df


def save_model(model, feature_columns, model_name, output_path='backend/model.pkl'):
    """
    Save trained model and metadata
    """
    print("\n" + "="*70)
    print("SAVING MODEL")
    print("="*70)
    
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    # Save model
    joblib.dump(model, output_path)
    print(f"✓ Model saved to: {output_path}")
    
    # Save features
    features_path = output_path.replace('.pkl', '_features.pkl')
    joblib.dump(feature_columns, features_path)
    print(f"✓ Features saved to: {features_path}")
    
    # Save metadata
    metadata = {
        'model_name': model_name,
        'num_features': len(feature_columns),
        'feature_names': feature_columns,
        'trained_date': pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    metadata_path = output_path.replace('.pkl', '_metadata.pkl')
    joblib.dump(metadata, metadata_path)
    print(f"✓ Metadata saved to: {metadata_path}")
    
    print(f"\n✓ All model artifacts saved in 'backend/' directory")


def main():
    """
    Main training pipeline for CICIDS2017 dataset
    """
    print("\n" + "="*70)
    print(" ThreatFlux - ML Training Pipeline for CICIDS2017")
    print("="*70)
    print("\nDataset: Cleaned and Preprocessed CICIDS2017")
    print("Strategy: Intelligent sampling + Efficient training")
    print("="*70)
    
    # Configuration
    csv_path = 'data/cicids2017_cleaned.csv'
    sample_size = 200000  # 200k rows for efficient training
    test_size = 0.2
    random_state = 42
    
    # Step 1: Load dataset
    if not os.path.exists(csv_path):
        print(f"\n❌ ERROR: Dataset not found at {csv_path}")
        print("Please ensure 'dataset.csv' is in the 'data/' folder")
        return
    
    df = load_dataset_efficiently(csv_path, sample_size=sample_size)
    
    # Step 2: Identify label column
    label_column = identify_label_column(df)
    
    # Step 3: Prepare features and labels
    X, y, feature_columns = prepare_features_and_labels(df, label_column)
    
    # Step 4: Train/test split
    print("\n" + "="*70)
    print("SPLITTING DATA")
    print("="*70)
    print(f"\nSplit: {int((1-test_size)*100)}% train, {int(test_size*100)}% test")
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, 
        test_size=test_size, 
        random_state=random_state,
        stratify=y  # Preserve class balance
    )
    
    print(f"Training set: {len(X_train):,} samples")
    print(f"Test set:     {len(X_test):,} samples")
    
    # Step 5: Train and evaluate models
    best_model, best_name, results_df = train_and_evaluate_models(
        X_train, X_test, y_train, y_test
    )
    
    # Step 6: Save best model
    save_model(best_model, feature_columns, best_name)
    
    # Final summary
    print("\n" + "="*70)
    print(" TRAINING COMPLETE!")
    print("="*70)
    print(f"\n✓ Best Model: {best_name}")
    print(f"✓ Model saved: backend/model.pkl")
    print(f"✓ Features: {len(feature_columns)}")
    print(f"✓ Ready for deployment with ThreatFlux dashboard")
    print("\nNext steps:")
    print("  1. Ensure Supabase is configured (.env file)")
    print("  2. Create attack_events table in Supabase")
    print("  3. Run: python app.py")
    print("  4. Open: http://127.0.0.1:5000")
    print("="*70 + "\n")


if __name__ == "__main__":
    main()
