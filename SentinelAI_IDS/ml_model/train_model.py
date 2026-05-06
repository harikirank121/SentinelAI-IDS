import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib
import os

def generate_synthetic_data(num_samples=1000):
    """
    Generates synthetic network traffic data for training demonstration.
    Features: packet_rate, conn_freq, syn_count, failed_attempts, avg_pkt_size
    Labels: 0 (Normal), 1 (Port Scan), 2 (DDoS), 3 (Brute Force)
    """
    np.random.seed(42)
    
    # Normal traffic
    normal = pd.DataFrame({
        'packet_rate': np.random.uniform(10, 100, num_samples),
        'conn_freq': np.random.uniform(1, 5, num_samples),
        'syn_count': np.random.uniform(0, 2, num_samples),
        'failed_attempts': np.random.uniform(0, 1, num_samples),
        'avg_pkt_size': np.random.uniform(64, 1500, num_samples),
        'label': 0
    })
    
    # Port Scan (High connection frequency, low packet size)
    port_scan = pd.DataFrame({
        'packet_rate': np.random.uniform(500, 2000, num_samples),
        'conn_freq': np.random.uniform(50, 200, num_samples),
        'syn_count': np.random.uniform(50, 150, num_samples),
        'failed_attempts': np.random.uniform(10, 50, num_samples),
        'avg_pkt_size': np.random.uniform(40, 60, num_samples),
        'label': 1
    })
    
    # DDoS (Extremely high packet rate)
    ddos = pd.DataFrame({
        'packet_rate': np.random.uniform(5000, 10000, num_samples),
        'conn_freq': np.random.uniform(10, 50, num_samples),
        'syn_count': np.random.uniform(1000, 5000, num_samples),
        'failed_attempts': np.random.uniform(0, 5, num_samples),
        'avg_pkt_size': np.random.uniform(500, 1500, num_samples),
        'label': 2
    })
    
    # Brute Force (High failed attempts)
    brute_force = pd.DataFrame({
        'packet_rate': np.random.uniform(20, 100, num_samples),
        'conn_freq': np.random.uniform(5, 20, num_samples),
        'syn_count': np.random.uniform(0, 5, num_samples),
        'failed_attempts': np.random.uniform(50, 200, num_samples),
        'avg_pkt_size': np.random.uniform(100, 500, num_samples),
        'label': 3
    })
    
    df = pd.concat([normal, port_scan, ddos, brute_force], ignore_index=True)
    return df

def train():
    print("[*] Generating/Loading training data...")
    dataset_path = 'dataset/network_traffic.csv'
    
    if not os.path.exists('dataset'):
        os.makedirs('dataset')
        
    if not os.path.exists(dataset_path):
        df = generate_synthetic_data()
        df.to_csv(dataset_path, index=False)
    else:
        df = pd.read_csv(dataset_path)
        
    X = df.drop('label', axis=1)
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("[*] Training Random Forest model...")
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)
    
    y_pred = clf.predict(X_test)
    print("\nModel Evaluation:")
    print(classification_report(y_test, y_pred, target_names=['Normal', 'Port Scan', 'DDoS', 'Brute Force']))
    
    print("[*] Saving model to ml_model/model.pkl...")
    joblib.dump(clf, 'ml_model/model.pkl')
    print("[+] Model training complete.")

if __name__ == "__main__":
    train()
