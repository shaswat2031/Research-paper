"""
AI Model Training Kernel (Sentinel-v2) 
------------------------------------------------
Now using Supervised Random Forest with Balanced Class Weights.
Optimized for high Recall in security scenarios.
"""

import pandas as pd
import sqlite3
import joblib
import os
import json
import numpy as np

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, classification_report, confusion_matrix
    from sklearn.model_selection import train_test_split
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    print("ML Module Note: Scikit-learn not found.")

DB_PATH = 'trust_api.db'
MODEL_PATH = 'sentinel_kernel.joblib'

def train_sentinel():
    if not SKLEARN_AVAILABLE:
        print("Scikit-learn required for Random Forest.")
        return False
        
    print("Extracting intelligence... Loading synthetic datasets...")
    if not os.path.exists(DB_PATH):
        print(f"DB Path {DB_PATH} not found.")
        return False

    conn = sqlite3.connect(DB_PATH)
    
    try:
        # Load Raw Data
        df_events = pd.read_sql_query("SELECT * FROM security_events", conn)
    except Exception as e:
        print(f"Database error: {e}")
        return False
    finally:
        conn.close()

    if len(df_events) < 100:
        print("Insufficient data to train robustly. Please run seed_data.py.")
        return False

    print(f"Preparing features for {len(df_events)} behavioural requests...")
    
    features = []
    labels = []
    
    for i, row in df_events.iterrows():
        flags = json.loads(row['anomalies']) if row['anomalies'] else []
        is_geo_jump = 1.0 if 'Geo-Jump Discovery' in flags else 0.0
        
        # Scenario extraction
        norm_rate = 0.8 if ('Velocity Anomaly' in flags) else np.random.uniform(0.1, 0.4)
        div_index = 0.06 if row['verdict'] == 'BLOCK' else np.random.uniform(1.5, 3.5)
        sess_age = np.random.uniform(1.0, 120.0) 
        auth_fail = 0.9 if 'Brute Force' in flags else 0.0
        
        # True label reconstruction (1 = Anomaly/Threat, 0 = Normal)
        true_label = 1 if row['verdict'] in ['BLOCK', 'CHALLENGE'] or (row['admin_label'] == 1) else 0
        if row['admin_label'] == 0: 
            true_label = 0
            
        features.append([norm_rate, div_index, is_geo_jump, sess_age, auth_fail])
        labels.append(true_label)

    cols = ['normalized_request_rate', 'diversity_index', 'geodistance_change', 'session_age', 'auth_failure_pct']
    X = pd.DataFrame(features, columns=cols)
    y = np.array(labels)

    # 1. Handle Class Imbalance with 'balanced' weights
    print("Training Random Forest Classifier (Optimized for Security)...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    model = RandomForestClassifier(
        n_estimators=200, 
        class_weight='balanced', 
        max_depth=10,
        random_state=42
    )
    model.fit(X_train, y_train)

    # 2. Adjust Decision Threshold (User Recommendation: 0.25)
    # Lower threshold = catch more anomalies (Higher Recall)
    threshold = 0.25
    probs = model.predict_proba(X_test)[:, 1]
    y_pred = (probs > threshold).astype(int)

    # Metrics Evaluation
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    cm = confusion_matrix(y_test, y_pred)

    print("\n" + "="*50)
    print("SENTINEL-V2: OPTIMIZED MODEL EVALUATION")
    print("="*50)
    print(f"Algorithm:   Random Forest (Balanced)")
    print(f"Threshold:   {threshold} (Recall-First Strategy)")
    print(f"Accuracy:    {acc*100:.2f}%")
    print(f"Precision:   {prec*100:.2f}% (Ability to avoid false alarms)")
    print(f"Recall:      {rec*100:.2f}% (Ability to catch attacks)")
    print(f"F1-Score:    {f1*100:.2f}%")
    print("="*50)

    print("\nConfusion Matrix:")
    print(f"   TN: {cm[0][0]} | FP: {cm[0][1]}")
    print(f"   FN: {cm[1][0]} | TP: {cm[1][1]}")
    
    print("\nDetailed Classification Report:")
    print(classification_report(y_test, y_pred, target_names=['Normal', 'Anomaly'], zero_division=0))

    # Action Plan Success Check
    if rec >= 0.80:
        print("SECURITY GOAL MET: Recall is above 80%.")
    else:
        print("ACTION NEEDED: Recall is still below 80%. Tuning required.")

    # Save Digital Brain
    joblib.dump(model, MODEL_PATH)
    print(f"\nSentinel-v2 Brain successfully deployed to '{MODEL_PATH}'.")
    
    return True

if __name__ == "__main__":
    train_sentinel()
