"""
Quick Dataset Validator
Checks the structure of dataset.csv without loading the full file
"""

import pandas as pd
import os


def validate_dataset(csv_path='data/cicids2017_cleaned.csv'):
    """
    Quickly validate dataset structure
    """
    print("="*60)
    print("ThreatFlux - Dataset Validator")
    print("="*60)
    
    if not os.path.exists(csv_path):
        print(f"\n❌ Dataset not found at: {csv_path}")
        return False
    
    file_size = os.path.getsize(csv_path) / (1024 * 1024)  # MB
    print(f"\n✓ Dataset found: {csv_path}")
    print(f"✓ File size: {file_size:.2f} MB")
    
    # Load first 100 rows
    print("\nLoading first 100 rows...")
    df_sample = pd.read_csv(csv_path, nrows=100, low_memory=False)
    
    print(f"\n✓ Columns: {len(df_sample.columns)}")
    print("\nColumn names:")
    for i, col in enumerate(df_sample.columns, 1):
        print(f"  {i:2d}. {col}")
    
    print(f"\n✓ Sample shape: {df_sample.shape}")
    
    # Check for label column
    possible_labels = ['Label', 'label', 'Attack Type', 'attack_type']
    found_label = None
    for label in possible_labels:
        if label in df_sample.columns:
            found_label = label
            break
    
    if found_label:
        print(f"\n✓ Label column found: '{found_label}'")
        print(f"\nUnique labels in sample:")
        label_counts = df_sample[found_label].value_counts()
        for label, count in label_counts.items():
            print(f"  - {label}: {count}")
    else:
        print(f"\n⚠️  No standard label column found")
        print(f"Please verify the target column name")
    
    # Count total rows
    print("\nCounting total rows (this may take a moment)...")
    total_rows = sum(1 for _ in open(csv_path)) - 1
    print(f"✓ Total rows: {total_rows:,}")
    
    print("\n" + "="*60)
    print("Dataset validation complete!")
    print("="*60)
    print("\nReady to train. Run:")
    print("  python train_cicids2017.py")
    print("="*60)
    
    return True


if __name__ == "__main__":
    validate_dataset()
