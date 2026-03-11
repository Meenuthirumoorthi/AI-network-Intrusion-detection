import pandas as pd

def detect_anomalies(log_file):
    df = pd.read_csv(log_file)

    for col in ['packet_size', 'failed_logins']:
        if col not in df.columns:
            df[col] = 0

    df['score'] = (
        (df['packet_size'] - df['packet_size'].mean()) / (df['packet_size'].std() + 1e-6) +
        (df['failed_logins'] - df['failed_logins'].mean()) / (df['failed_logins'].std() + 1e-6)
    )

    df['is_anomaly'] = df['score'] > 1
    df['severity'] = df['score'].apply(lambda x: 'High' if x > 2 else 'Medium' if x > 1 else 'Low')
    return df[df['is_anomaly']].copy()
