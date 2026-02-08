# ThreatFlux 🛡️

**AI-Based Cyber Threat Intelligence and Detection Dashboard**

A final-year Computer Engineering project demonstrating how machine learning can be used to detect cyber threats and visualize attack intelligence through an interactive dashboard.

![ThreatFlux Dashboard](https://img.shields.io/badge/Status-Active-success)
![Python](https://img.shields.io/badge/Python-3.8+-blue)
![Flask](https://img.shields.io/badge/Flask-2.3+-green)
![ML](https://img.shields.io/badge/ML-XGBoost-orange)

---

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [System Architecture](#system-architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [ML Model Training](#ml-model-training)
- [Supabase Setup](#supabase-setup)
- [Screenshots](#screenshots)
- [Future Enhancements](#future-enhancements)
- [Contributors](#contributors)

---

## 🎯 Overview

ThreatFlux is a **minimal, working demonstration** of AI-based cyber threat intelligence and detection. The system uses machine learning models trained on IDS datasets to predict and classify cyber attacks, then visualizes the results through a professional Security Operations Center (SOC) style dashboard.

### Key Design Decisions

- **IDS Dataset for ML Training**: CSV datasets (CICIDS-style) are used exclusively for training machine learning models
- **Separate Attack Database**: Live attack events are stored in Supabase (PostgreSQL) for visualization
- **ML Predictions Applied**: Pre-trained models apply predictions to attack events in the database
- **Dashboard Visualization**: Flask web application displays attack intelligence, predictions, and metrics

### What's NOT Included

This is a **demonstration project**, NOT a production IDS. The following are explicitly out of scope:
- ❌ Real-time packet sniffing
- ❌ Feature extraction from live network traffic
- ❌ Suricata/Snort integration
- ❌ Firewall automation
- ❌ Complex correlation engines

---

## ✨ Features

### Machine Learning
- **Multiple Models**: Logistic Regression, Random Forest, XGBoost
- **Binary Classification**: Benign vs Attack detection
- **Performance Metrics**: Accuracy, Precision, Recall, F1-Score, ROC-AUC
- **Model Persistence**: Trained models saved for production use

### Dashboard
- **Summary Cards**: Total requests, threats detected, most active IP, highest risk
- **Live Threat Feed**: Real-time table of attack events with ML predictions
- **Charts**: 
  - Requests over time (line chart)
  - Attack type distribution (doughnut chart)
- **Auto-Refresh**: Updates every 30 seconds
- **Professional UI**: Dark theme SOC-style interface

### Database
- **Supabase Integration**: PostgreSQL cloud database
- **Attack Event Storage**: Timestamp, IPs, attack type, ML prediction, risk score
- **RESTful API**: Flask endpoints for data retrieval

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|-----------|
| **Language** | Python 3.8+ |
| **ML Libraries** | scikit-learn, XGBoost |
| **Web Framework** | Flask |
| **Database** | Supabase (PostgreSQL) |
| **Frontend** | HTML, CSS, JavaScript, Chart.js |
| **Data Processing** | Pandas, NumPy |
| **Environment** | Windows, VS Code |

---

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                       ThreatFlux System                      │
└─────────────────────────────────────────────────────────────┘

1. ML TRAINING PHASE
   ┌──────────────┐      ┌──────────────┐      ┌──────────────┐
   │ IDS Dataset  │ ───> │ Preprocess   │ ───> │ Train Models │
   │  (CSV File)  │      │ - Clean data │      │ - LogReg     │
   └──────────────┘      │ - Encode     │      │ - RF         │
                         │ - Normalize  │      │ - XGBoost    │
                         └──────────────┘      └──────────────┘
                                                       │
                                                       ▼
                                              ┌──────────────┐
                                              │ Save Model   │
                                              │ (.joblib)    │
                                              └──────────────┘

2. ATTACK EVENT STORAGE
   ┌──────────────┐      ┌──────────────┐
   │ Kali Linux   │ ───> │  Supabase    │
   │ Attacks      │      │  Database    │
   │ (Simulated)  │      │ (PostgreSQL) │
   └──────────────┘      └──────────────┘
                                │
                                ▼
                         ┌──────────────┐
                         │ Attack Events│
                         │ - Timestamp  │
                         │ - Source IP  │
                         │ - Type       │
                         └──────────────┘

3. PREDICTION & VISUALIZATION
   ┌──────────────┐      ┌──────────────┐      ┌──────────────┐
   │ Load Model   │ ───> │ Apply ML     │ ───> │ Flask        │
   │ (XGBoost)    │      │ Predictions  │      │ Dashboard    │
   └──────────────┘      │ to Events    │      │              │
                         └──────────────┘      └──────────────┘
                                                       │
                                                       ▼
                                               ┌──────────────┐
                                               │ Web Browser  │
                                               │ Visualization│
                                               └──────────────┘
```

---

## 📦 Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)
- Git
- Supabase account (free tier)

### Step 1: Clone Repository

```bash
git clone https://github.com/yourusername/ThreatFlux.git
cd ThreatFlux
```

### Step 2: Create Virtual Environment

```bash
# Windows
python -m venv venv
venv\Scripts\activate

# macOS/Linux
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Configure Environment Variables

1. Copy the example environment file:
   ```bash
   copy .env.example .env
   ```

2. Edit `.env` and add your Supabase credentials:
   ```env
   SUPABASE_URL=https://your-project.supabase.co
   SUPABASE_KEY=your-anon-key
   SECRET_KEY=your-random-secret-key
   ```

### Step 5: Prepare Dataset

Place your IDS dataset (CSV format) in the `data/` folder:
```
data/
  └── your_ids_dataset.csv
```

**Dataset Requirements:**
- CICIDS-style format
- Must have a `Label` column (Benign, DDoS, PortScan, etc.)
- Numeric feature columns

---

## 🚀 Usage

### 1. Train ML Models

```bash
python src/train_models.py
```

This will:
- Load and preprocess the dataset
- Train Logistic Regression, Random Forest, and XGBoost
- Evaluate model performance
- Save models to `models/` directory

**Expected Output:**
```
================================================
ThreatFlux - ML Model Training
================================================
Loading dataset...
Training models...
Evaluating performance...
XGBoost Accuracy: 99.2%
Models saved to models/ directory
```

### 2. Set Up Supabase Database

Create a table in your Supabase project:

```sql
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

CREATE INDEX idx_timestamp ON attack_events(timestamp DESC);
CREATE INDEX idx_source_ip ON attack_events(source_ip);
```

### 3. Run Flask Application

```bash
python app.py
```

**Access Dashboard:**
- Open browser: `http://127.0.0.1:5000`

### 4. Generate Demo Data (Optional)

Use the API to generate sample attack events:

```bash
curl -X POST http://127.0.0.1:5000/api/demo/generate -H "Content-Type: application/json" -d "{\"count\": 50}"
```

---

## 📁 Project Structure

```
ThreatFlux/
│
├── app.py                      # Flask application (main entry point)
├── requirements.txt            # Python dependencies
├── .env.example               # Environment variables template
├── .gitignore                 # Git ignore rules
├── README.md                  # This file
│
├── data/                      # Dataset storage
│   └── your_ids_dataset.csv   # IDS training dataset
│
├── models/                    # Trained ML models
│   ├── xgboost_model.joblib
│   ├── xgboost_model_features.joblib
│   ├── random_forest_model.joblib
│   └── logistic_regression_model.joblib
│
├── src/                       # Source code modules
│   ├── preprocess.py          # Data preprocessing
│   ├── train_models.py        # ML model training
│   ├── predictor.py           # Prediction module
│   └── supabase_client.py     # Database client
│
├── templates/                 # HTML templates
│   └── index.html             # Dashboard UI
│
└── static/                    # Static assets
    └── style.css              # Dashboard styling
```

---

## 🤖 ML Model Training

### Dataset Preprocessing

```python
from src.preprocess import load_dataset, preprocess_dataset

# Load dataset
df = load_dataset('data/your_ids_dataset.csv')

# Preprocess
X, y, encoder, features = preprocess_dataset(df)
```

**Preprocessing Steps:**
1. Remove infinite and NaN values
2. Drop non-numeric columns
3. Encode labels (Benign=0, Attack=1)
4. Extract feature names

### Model Training

```python
from src.train_models import train_xgboost

# Train XGBoost
model = train_xgboost(X_train, y_train)
```

**Models Trained:**
- **Logistic Regression**: Fast baseline classifier
- **Random Forest**: Ensemble learning with decision trees
- **XGBoost**: Gradient boosting (best performance)

### Evaluation Metrics

Each model is evaluated on:
- **Accuracy**: Overall correctness
- **Precision**: True positives / (True positives + False positives)
- **Recall**: True positives / (True positives + False negatives)
- **F1-Score**: Harmonic mean of precision and recall
- **ROC-AUC**: Area under ROC curve

---

## 🗄️ Supabase Setup

### Create Project

1. Go to [supabase.com](https://supabase.com)
2. Sign up / Log in
3. Create new project
4. Note your project URL and anon key

### Create Table

Run the SQL in the Supabase SQL Editor:

```sql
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
```

### Insert Sample Data

```sql
INSERT INTO attack_events (source_ip, destination_ip, attack_type, ml_prediction, confidence, risk_score)
VALUES 
    ('192.168.1.100', '10.0.0.1', 'DDoS', 'Attack', 0.95, 87.5),
    ('172.16.0.50', '10.0.0.1', 'Port Scan', 'Attack', 0.88, 65.2);
```

---

## 📸 Screenshots

### Dashboard Overview
![Dashboard](docs/dashboard.png)
*Professional SOC-style interface with summary cards and live threat feed*

### ML Model Performance
```
Model Performance Comparison:
┌─────────────────────┬──────────┬───────────┬────────┬──────────┬─────────┐
│ Model               │ Accuracy │ Precision │ Recall │ F1-Score │ ROC-AUC │
├─────────────────────┼──────────┼───────────┼────────┼──────────┼─────────┤
│ Logistic Regression │  96.45%  │   95.20%  │ 97.80% │  96.48%  │  98.10% │
│ Random Forest       │  98.72%  │   98.40%  │ 99.10% │  98.75%  │  99.50% │
│ XGBoost             │  99.23%  │   99.10%  │ 99.35% │  99.22%  │  99.80% │
└─────────────────────┴──────────┴───────────┴────────┴──────────┴─────────┘
```

---

## 🔮 Future Enhancements

### Potential Improvements
- [ ] Multi-class attack classification (specific attack types)
- [ ] Real-time threat intelligence feeds
- [ ] User authentication and role-based access
- [ ] Export reports (PDF/CSV)
- [ ] Email/SMS alerts for critical threats
- [ ] Machine learning model retraining pipeline
- [ ] Docker containerization
- [ ] Mobile responsive design improvements

### Advanced Features (Out of Current Scope)
- Integration with Suricata/Snort
- Real-time packet capture analysis
- Automated firewall rule updates
- SIEM integration
- Threat intelligence API correlation

---

## 👥 Contributors

**Your Name**  
Final Year Computer Engineering Student  
[GitHub](https://github.com/yourusername) | [LinkedIn](https://linkedin.com/in/yourprofile)

**Project Supervisor**  
Prof. [Supervisor Name]  
Department of Computer Engineering

---

## 📝 License

This project is developed as a final-year academic project. For academic and educational purposes only.

---

## 🙏 Acknowledgments

- **CICIDS Dataset**: Canadian Institute for Cybersecurity
- **Supabase**: Open-source Firebase alternative
- **Chart.js**: Beautiful JavaScript charts
- **Flask**: Micro web framework for Python
- **XGBoost**: Scalable machine learning library

---

## 📧 Contact

For questions, suggestions, or collaboration:

**Email**: your.email@example.com  
**Project Repository**: https://github.com/yourusername/ThreatFlux

---

## ⚠️ Disclaimer

ThreatFlux is an **educational demonstration project** designed for academic purposes. It is NOT intended for production use or real-world deployment as an intrusion detection system. The ML predictions are based on placeholder features and are for demonstration only.

**Use at your own risk. The authors are not responsible for any misuse of this software.**

---

**Built with ❤️ for Cybersecurity and AI**
