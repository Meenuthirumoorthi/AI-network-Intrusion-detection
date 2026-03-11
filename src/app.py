from live_log_collector import collect_live_logs
import time
import os, sys
sys.path.append(os.path.dirname(__file__))

import streamlit as st
import pandas as pd
from anomaly_detection import detect_anomalies
from rag_qa import MyRetriever, generate_recommendation


# -------------------------------------
# 🧠 Streamlit Page Setup
# -------------------------------------
st.set_page_config(page_title="AI Network Security Analyzer", layout="wide")
st.title("🧠 AI Network Security Analyzer")

mode = st.sidebar.radio("Select Mode", ["Manual CSV Upload", "Live Network Monitoring"])

st.markdown("""
Upload your **Network Logs** and **CVE Database**,  
or use **Live Monitoring** to detect network anomalies in real time.
""")


# -------------------------------------
# 🧩 Mode 1: Manual CSV Upload
# -------------------------------------
if mode == "Manual CSV Upload":
    logs_file = st.file_uploader("📂 Upload Network Logs CSV", type="csv")
    cve_file = st.file_uploader("🧩 Upload CVE Database CSV", type="csv")

    if logs_file and cve_file:
        st.info("Processing uploaded files...")

        try:
            cve_df = pd.read_csv(cve_file)
            retriever = MyRetriever(cve_df)

            anomalies = detect_anomalies(logs_file)
            if anomalies.empty:
                st.success("✅ No anomalies detected!")
            else:
                st.warning(f"⚠️ {len(anomalies)} anomalies detected!")

                anomalies["Recommendation"] = [
                    generate_recommendation(retriever, row) for _, row in anomalies.iterrows()
                ]

                st.subheader("📊 Detected Anomalies & Recommendations")
                show_cols = [
                    c for c in ['host','packet_size','failed_logins','port','score','severity','Recommendation']
                    if c in anomalies.columns
                ]
                st.dataframe(anomalies[show_cols])

                # Visualizations
                if "host" in anomalies.columns and "failed_logins" in anomalies.columns:
                    st.subheader("Failed Logins per Host")
                    st.bar_chart(anomalies[['host','failed_logins']].set_index('host'))

                if "host" in anomalies.columns and "packet_size" in anomalies.columns:
                    st.subheader("Packet Size per Host")
                    st.bar_chart(anomalies[['host','packet_size']].set_index('host'))

                # Save report
                anomalies.to_csv("incident_report.csv", index=False)
                st.success("✅ Report saved as `incident_report.csv`")

        except Exception as e:
            st.error(f"Error: {e}")

    else:
        st.info("👆 Please upload both CSV files to start.")


# -------------------------------------
# 🌐 Mode 2: Live Network Monitoring
# -------------------------------------
elif mode == "Live Network Monitoring":
    st.subheader("🌐 Real-Time Network Activity Monitor")

    cve_file = st.file_uploader("🧩 Upload CVE Database CSV", type="csv")

    if cve_file:
        cve_df = pd.read_csv(cve_file)
        retriever = MyRetriever(cve_df)

        st.info("This mode collects *live* network connections using `psutil` and checks for anomalies.")
        loop_mode = st.radio("Select Monitoring Mode:", ["Run 5 Times (Demo)", "Continuous"])

        if st.button("📡 Start Live Monitoring"):
            progress = st.empty()
            placeholder = st.empty()
            graph_placeholder = st.empty()
            i = 0

            try:
                while True:
                    i += 1
                    progress.info(f"🔄 Collecting live network data... iteration {i}")
                    df = collect_live_logs()  # collects & saves network_logs.csv

                    if not df.empty:
                        st.subheader("📡 Active Network Connections")
                        placeholder.dataframe(df[['timestamp', 'process', 'remote_host', 'remote_port', 'status']])

                        # Visualization: number of active connections
                        df['count'] = 1
                        conn_count = df.groupby('process')['count'].sum().sort_values(ascending=False)
                        st.bar_chart(conn_count)

                        # Run anomaly detection
                        anomalies = detect_anomalies("network_logs.csv")
                        if not anomalies.empty:
                            anomalies["Recommendation"] = [
                                generate_recommendation(retriever, row) for _, row in anomalies.iterrows()
                            ]
                            st.warning(f"⚠️ {len(anomalies)} anomalies detected!")
                            st.dataframe(anomalies)
                        else:
                            st.success("✅ No anomalies detected in this cycle.")
                    else:
                        st.info("No active connections found. Try playing a YouTube video or browsing a website.")

                    time.sleep(5)  # wait 5 seconds between scans

                    if loop_mode == "Run 5 Times (Demo)" and i >= 5:
                        break

                st.success("🛑 Live monitoring completed.")

            except Exception as e:
                st.error(f"⚠️ Error during monitoring: {e}")

    else:
        st.warning("Please upload your CVE Database CSV first.")
