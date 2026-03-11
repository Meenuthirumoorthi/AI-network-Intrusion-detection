# ml_anomaly.py
import pandas as pd
from sklearn.ensemble import IsolationForest

def detect_anomalies(logs_df):
    """
    Detect anomalies in network logs using Isolation Forest algorithm.
    Returns a dataframe containing anomalies only.
    """

    # Select numeric columns for anomaly detection
    features = logs_df[['packet_size', 'failed_logins', 'port']]

    # Train Isolation Forest model
    model = IsolationForest(contamination=0.25, random_state=42)
    model.fit(features)

    # Predict (-1 = anomaly, 1 = normal)
    logs_df['anomaly_flag'] = model.predict(features)

    # Filter anomalies
    anomalies = logs_df[logs_df['anomaly_flag'] == -1]
    return anomalies
