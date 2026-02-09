# 🚀 ThreatFlux Quick Start Guide

## ✅ Prerequisites Completed

- [x] Supabase account created
- [x] Environment variables configured in `.env`
- [x] CICIDS2017 dataset added to `data/dataset.csv`
- [x] Project structure set up

---

## 📋 Step-by-Step Setup

### Step 1: Install Dependencies

```powershell
# Create and activate virtual environment
python -m venv venv
venv\Scripts\activate

# Install required packages
pip install -r requirements.txt
```

**Expected time:** 2-3 minutes

---

### Step 2: Validate Dataset

Before training, verify your dataset is correctly formatted:

```powershell
python validate_dataset.py
```

**Expected output:**
```
✓ Dataset found: data/dataset.csv
✓ File size: XXX MB
✓ Columns: 53
✓ Label column found: 'Label'
✓ Total rows: 2,XXX,XXX
```

---

### Step 3: Set Up Supabase Database

1. Go to your Supabase project: https://xaypdheovmizuqhevyvp.supabase.co

2. Navigate to **SQL Editor** (left sidebar)

3. Copy and paste the contents of `supabase_setup.sql`

4. Click **Run** to create the table and indexes

5. Verify by checking the **Table Editor** - you should see `attack_events` table with 5 sample records

---

### Step 4: Train ML Models

This is the main step - training on the CICIDS2017 dataset:

```powershell
python train_cicids2017.py
```

**What happens:**
- Loads dataset with intelligent sampling (200k rows for efficiency)
- Identifies label column automatically
- Minimal preprocessing (data is already cleaned)
- Trains 3 models: Logistic Regression, Random Forest, XGBoost
- Evaluates performance (Accuracy, Precision, Recall, F1, ROC-AUC)
- Saves best model to `backend/model.pkl`

**Expected time:** 5-15 minutes (depending on your CPU)

**Expected output:**
```
=======================================================================
 ThreatFlux - ML Training Pipeline for CICIDS2017
=======================================================================

LOADING CICIDS2017 DATASET
...
✓ Loaded 200,000 rows (sampled)

PREPARING FEATURES AND LABELS
...
Binary classification:
  Benign (0): XXX,XXX (XX%)
  Attack (1): XXX,XXX (XX%)
✓ Final feature matrix: XXX,XXX rows × XX features

SPLITTING DATA
...
Training set: XXX,XXX samples
Test set:     XX,XXX samples

TRAINING AND EVALUATING MODELS
...
[1/3] Training Logistic Regression...
✓ Training completed in X.XX seconds

[2/3] Training Random Forest...
✓ Training completed in XX.XX seconds

[3/3] Training XGBoost...
✓ Training completed in XX.XX seconds

MODEL EVALUATION
...
                Model  Accuracy  Precision    Recall  F1-Score   ROC-AUC
 Logistic Regression    0.9XXX     0.9XXX    0.9XXX    0.9XXX    0.9XXX
       Random Forest    0.9XXX     0.9XXX    0.9XXX    0.9XXX    0.9XXX
             XGBoost    0.9XXX     0.9XXX    0.9XXX    0.9XXX    0.9XXX

🏆 Best Model: XGBoost (F1-Score: 0.9XXX)

SAVING MODEL
✓ Model saved to: backend/model.pkl
✓ Features saved to: backend/model_features.pkl
✓ Metadata saved to: backend/model_metadata.pkl

 TRAINING COMPLETE!
```

---

### Step 5: Test Database Connection

```powershell
python src/supabase_client.py
```

**Expected output:**
```
Connected to Supabase successfully

Fetching attack events...
Found 5 events

Latest event:
{'id': 1, 'timestamp': '...', 'source_ip': '192.168.1.100', ...}

Fetching statistics...
Total Requests: 5
Threats Detected: 5
Most Active IP: 192.168.1.100
Highest Risk: 94.1
```

---

### Step 6: Launch Dashboard

```powershell
python app.py
```

**Expected output:**
```
Loading ML model...
✓ ML model loaded successfully
Model loaded from backend/model.pkl
Features loaded: XX columns

 * Serving Flask app 'app'
 * Debug mode: on
 * Running on http://127.0.0.1:5000
```

**Then open your browser:** http://127.0.0.1:5000

---

## 🎯 What You Should See

### Dashboard Features:

1. **Summary Cards:**
   - Total Requests: 5
   - Threats Detected: 5
   - Most Active IP: 192.168.1.100
   - Highest Risk Score: 94.1

2. **Charts:**
   - Requests Over Time (line chart)
   - Attack Type Distribution (doughnut chart)

3. **Live Threat Feed:**
   - Table showing all attack events
   - ML predictions
   - Risk scores
   - Timestamps

---

## 🧪 Generate More Demo Data

To populate more attack events for testing:

```powershell
# In a new PowerShell window (keep app.py running)
curl -X POST http://127.0.0.1:5000/api/demo/generate -H "Content-Type: application/json" -d "{\"count\": 50}"
```

This will generate 50 random attack events with ML predictions.

**Refresh the dashboard** to see the new data appear!

---

## 🔧 Troubleshooting

### Issue: "Dataset not found"
**Solution:** Verify `data/dataset.csv` exists and is the CICIDS2017 cleaned file

### Issue: "Model not found"
**Solution:** Run `python train_cicids2017.py` first to train and save the model

### Issue: "Failed to connect to Supabase"
**Solution:** 
1. Check `.env` file has correct SUPABASE_URL and SUPABASE_KEY
2. Verify Supabase project is active
3. Check internet connection

### Issue: "No module named 'flask'"
**Solution:** 
1. Activate virtual environment: `venv\Scripts\activate`
2. Install dependencies: `pip install -r requirements.txt`

### Issue: Training takes too long
**Solution:** Edit `train_cicids2017.py` line 245:
```python
sample_size = 100000  # Reduce from 200000 to 100000
```

---

## 📊 Expected Model Performance

Based on CICIDS2017 dataset, you should see:

| Model | Accuracy | F1-Score | ROC-AUC |
|-------|----------|----------|---------|
| Logistic Regression | ~96% | ~96% | ~98% |
| Random Forest | ~98% | ~98% | ~99% |
| **XGBoost** | **~99%** | **~99%** | **~99%** |

XGBoost is typically selected as the best model.

---

## 🎓 For Your Project Presentation

### Key Points to Highlight:

1. **Dataset:** CICIDS2017 (2.5M rows, 53 features) - industry-standard benchmark
2. **Sampling Strategy:** Intelligent sampling preserves class balance while managing memory
3. **Binary Classification:** Benign vs Attack (simplifies but effective)
4. **Multiple Models:** Compared 3 algorithms, selected best (XGBoost)
5. **High Accuracy:** ~99% accuracy on test set
6. **Real-time Dashboard:** SOC-style visualization with live updates
7. **Production-ready:** Model persistence, API endpoints, responsive UI

### Architecture Diagram:
```
Dataset (CSV) → Preprocessing → ML Training → Model (.pkl)
                                                    ↓
Kali Attacks → Supabase DB → ML Predictions → Dashboard
```

---

## 📝 Next Steps

1. ✅ Complete all 6 setup steps above
2. Take screenshots of:
   - Training output (model performance)
   - Dashboard with data
   - Attack events table
3. Document your attack scenarios (if using Kali)
4. Prepare presentation slides
5. Practice explaining ML metrics

---

## 🆘 Need Help?

If you encounter any issues:

1. Check this guide thoroughly
2. Review error messages carefully
3. Verify all prerequisites are met
4. Check the main README.md for detailed documentation

---

**Happy Training! 🚀**

Your ThreatFlux dashboard will be impressive for your final year project presentation!
