import pandas as pd

class MyRetriever:
    def __init__(self, df):
        self.df = df

    def retrieve_by_type(self, anomaly_type):
        # If 'type' column is missing, just return some rows
        if 'type' not in self.df.columns:
            return self.df.head(3)
        return self.df[self.df['type'].str.contains(anomaly_type, case=False, na=False)].head(3)

def generate_recommendation(retriever, anomaly_row):
    if anomaly_row.get('failed_logins', 0) > 10:
        docs = retriever.retrieve_by_type('login')
        base = "Unusual login activity detected. Check for brute-force attempts."
    elif anomaly_row.get('packet_size', 0) > 10000:
        docs = retriever.retrieve_by_type('network')
        base = "High network packet size anomaly detected. Possible DDoS or exfiltration."
    else:
        docs = retriever.retrieve_by_type('general')
        base = "Anomaly detected. Investigate affected host and network behavior."

    if len(docs) > 0:
        refs = "; ".join(str(v) for v in docs.iloc[:, 0].values[:3])
        return f"{base} Related CVEs: {refs}"
    return base
