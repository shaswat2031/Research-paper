"""
🛡️ Phase 3: AI-Driven Trust Engine (Deterministic Rules + ML Kernel)
---------------------------------------------------------------
Implements the exact Mathematical formula from the research paper:
T = 100 - Sum(wi * pi) - lambda * AnomalyScore
"""

from typing import Dict, Any, List, Tuple
from datetime import datetime
import joblib
import pandas as pd
import numpy as np
import os
import json

MODEL_PATH = 'sentinel_kernel.joblib'
THETA_THRESHOLD = 40.0

class SecurityVerdict:
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"

class RuleEngine:
    def __init__(self):
        # Penalty weights (wi) derived from experimental paper analysis
        self.W_GEO_SHIFT = 65.0       # T drops to 35 (Challenge trigger!)
        self.W_VELOCITY_SHIFT = 70.0  # T drops to 30 (Challenge trigger!)
        self.W_FINGERPRINT_SHIFT = 45.0
        self.LAMBDA = 40.0
        self.AI_MODEL = self._load_model()

    def _load_model(self):
        """Loads our trained Isolation Forest model."""
        if os.path.exists(MODEL_PATH):
            try: return joblib.load(MODEL_PATH)
            except: return None
        return None

    def analyze_node(self, node_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Layer 3: Decision Kernel
        Calculates trust value T.
        """
        penalties = 0.0
        flags = []
        
        # p1: Geographic Shift
        geo_shift = node_data.get('geo_jump', False)
        if geo_shift:
            penalties += self.W_GEO_SHIFT
            flags.append("Geo-Jump Discovery")

        # p2: Velocity Shift (>3 std devs)
        vel_shift = node_data.get('velocity_anomaly', False)
        if vel_shift:
            penalties += self.W_VELOCITY_SHIFT
            flags.append("Velocity Anomaly")

        # p3: Device Instability (Fingerprint Shift)
        feat_shift = node_data.get('device_instability', False)
        if feat_shift:
            penalties += self.W_FINGERPRINT_SHIFT
            flags.append("Device Instability")

        # ML Anomaly Score Integration using Isolation Forest
        anomaly_score_raw = 0.0
        if self.AI_MODEL:
            try:
                # Provide expected features for the RF/IF model
                features = [
                    node_data.get('normalized_request_rate', 0.0),
                    node_data.get('diversity_index', 0.0),
                    1.0 if geo_shift else 0.0,
                    node_data.get('session_age_minutes', 0.0),
                    node_data.get('auth_failure_percentage', 0.0)
                ]
                X = pd.DataFrame([features], columns=['normalized_request_rate', 'diversity_index', 'geodistance_change', 'session_age', 'auth_failure_pct'])
                
                # Random Forest predict_proba returns probability for both classes [0, 1]
                # We want the probability of being an anomaly (class 1)
                anomaly_prob = self.AI_MODEL.predict_proba(X)[0][1]
                
                # Normalize anomaly score from 0.0 to 1.0 (it's already a probability)
                anomaly_score_raw = anomaly_prob
                
                # Custom Threshold (0.25) for high-recall security (Sensitivity increased)
                if anomaly_score_raw > 0.25:
                    flags.append("AI Anomaly Detected")
            except Exception as e:
                # Fallback if model hasn't been retrained or has different shape
                pass
        
        # Apply CAPTCHA specific Bonus
        c_bonus = node_data.get('captcha_bonus', 0.0)

        # T = 100 - Sum(wi * pi) - lambda * AnomalyScore + CaptchaBonus
        t_score = 100.0 - penalties - (self.LAMBDA * anomaly_score_raw) + c_bonus
        t_score = max(0.0, min(100.0, t_score)) # Clamp 0-100

        # Step-up Authentication Logic: 
        # Score < THETA_THRESHOLD (40) -> Challenge (Captcha required)
        verdict = SecurityVerdict.ALLOW
        if t_score < THETA_THRESHOLD:
            verdict = "CHALLENGE"
        else:
            verdict = SecurityVerdict.ALLOW

        return {
            "trust_score": t_score,
            "verdict": verdict,
            "flags": flags,
            "timestamp": datetime.now().isoformat()
        }
