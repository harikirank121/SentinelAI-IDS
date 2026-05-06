import joblib
import numpy as np
import os

class ThreatDetector:
    def __init__(self, model_path='ml_model/model.pkl'):
        if os.path.exists(model_path):
            self.model = joblib.load(model_path)
            self.classes = ['Normal', 'Port Scan', 'DDoS', 'Brute Force']
        else:
            print(f"[!] Model file {model_path} not found. Please run train_model.py first.")
            self.model = None

    def predict(self, features):
        """
        features: list or numpy array [packet_rate, conn_freq, syn_count, failed_attempts, avg_pkt_size]
        """
        if self.model is None:
            return "Unknown", 0.0
            
        features = np.array(features).reshape(1, -1)
        prediction = self.model.predict(features)[0]
        probability = np.max(self.model.predict_proba(features))
        
        return self.classes[prediction], probability

    def get_severity(self, attack_type):
        severity_map = {
            'Normal': 'Low',
            'Port Scan': 'Medium',
            'DDoS': 'Critical',
            'Brute Force': 'High'
        }
        return severity_map.get(attack_type, 'Low')
