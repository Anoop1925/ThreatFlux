"""
ThreatFlux - Data Preprocessing Module
Loads and prepares IDS dataset (CICIDS-style) for ML training
"""

import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder
import os


def load_dataset(csv_path):
    """
    Load IDS dataset from CSV file
    
    Args:
        csv_path: Path to the CSV file
        
    Returns:
        DataFrame with loaded data
    """
    print(f"Loading dataset from {csv_path}...")
    df = pd.read_csv(csv_path)
    print(f"Dataset loaded: {df.shape[0]} rows, {df.shape[1]} columns")
    return df


def preprocess_dataset(df, label_column='Label'):
    """
    Preprocess the dataset:
    - Remove infinite values and NaN
    - Drop non-numeric columns except label
    - Encode label (Benign vs Attack types)
    
    Args:
        df: Input DataFrame
        label_column: Name of the label column (default: 'Label')
        
    Returns:
        X: Feature matrix (numeric only)
        y: Encoded labels (0=Benign, 1=Attack)
        label_encoder: Fitted LabelEncoder object
        feature_columns: List of feature column names
    """
    print("Starting preprocessing...")
    
    # Make a copy to avoid modifying original
    df = df.copy()
    
    # Replace infinite values with NaN
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    
    # Check if label column exists
    if label_column not in df.columns:
        raise ValueError(f"Label column '{label_column}' not found in dataset")
    
    # Extract labels
    y_raw = df[label_column]
    
    # Binary encoding: Benign = 0, Any Attack = 1
    y_binary = y_raw.apply(lambda x: 0 if str(x).lower() == 'benign' else 1)
    
    # For reference, also create multi-class labels
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y_raw)
    
    print(f"Label distribution:")
    print(f"  Benign: {sum(y_binary == 0)}")
    print(f"  Attack: {sum(y_binary == 1)}")
    print(f"  Attack types found: {list(label_encoder.classes_)}")
    
    # Drop non-numeric columns (keep only features)
    X = df.drop(columns=[label_column])
    
    # Identify and keep only numeric columns
    numeric_cols = X.select_dtypes(include=[np.number]).columns.tolist()
    X = X[numeric_cols]
    
    # Drop rows with NaN values
    valid_rows = ~X.isna().any(axis=1)
    X = X[valid_rows]
    y_binary = y_binary[valid_rows]
    
    print(f"After preprocessing: {X.shape[0]} rows, {X.shape[1]} features")
    print(f"Features: {X.columns.tolist()[:10]}... (showing first 10)")
    
    return X, y_binary, label_encoder, X.columns.tolist()


def save_preprocessed_data(X, y, feature_columns, output_dir='data'):
    """
    Save preprocessed data to disk
    
    Args:
        X: Feature matrix
        y: Labels
        feature_columns: List of feature names
        output_dir: Output directory
    """
    os.makedirs(output_dir, exist_ok=True)
    
    # Save as CSV for inspection
    preprocessed_df = pd.DataFrame(X, columns=feature_columns)
    preprocessed_df['Label'] = y
    output_path = os.path.join(output_dir, 'preprocessed_data.csv')
    preprocessed_df.to_csv(output_path, index=False)
    
    print(f"Preprocessed data saved to {output_path}")


if __name__ == "__main__":
    # Example usage
    csv_path = 'data/your_ids_dataset.csv'  # Update this path
    
    if os.path.exists(csv_path):
        # Load dataset
        df = load_dataset(csv_path)
        
        # Preprocess
        X, y, encoder, features = preprocess_dataset(df)
        
        # Save preprocessed data
        save_preprocessed_data(X, y, features)
        
        print("\nPreprocessing complete!")
        print(f"Features shape: {X.shape}")
        print(f"Labels shape: {y.shape}")
    else:
        print(f"Dataset not found at {csv_path}")
        print("Please place your IDS dataset CSV file in the 'data' folder")
        print("Expected format: CICIDS-style with 'Label' column")
