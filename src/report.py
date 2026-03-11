def generate_report(anomalies, recommendations, output_file="incident_report.txt"):
    with open(output_file, "w") as f:
        for i, row in anomalies.iterrows():
            f.write(f"Timestamp: {row['timestamp']}, Host: {row['host']}, Port: {row['port']}\n")
            f.write(f"Failed Logins: {row['failed_logins']}\n")
            f.write(f"Recommendation: {recommendations[i]}\n")
            f.write("------------------------------------------------\n")
    print(f"Report saved to {output_file}")
