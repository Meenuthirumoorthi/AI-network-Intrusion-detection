# collect_live_logs.py
import psutil
import pandas as pd
import socket
from datetime import datetime

def collect_live_logs():
    connections = psutil.net_connections(kind='inet')
    records = []

    for conn in connections:
        if conn.raddr:  # only consider active connections
            try:
                remote_host = conn.raddr.ip
                remote_port = conn.raddr.port
                local_port = conn.laddr.port
                pid = conn.pid
                process_name = psutil.Process(pid).name() if pid else "Unknown"
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                records.append({
                    "timestamp": timestamp,
                    "process": process_name,
                    "local_port": local_port,
                    "remote_host": remote_host,
                    "remote_port": remote_port,
                    "status": conn.status
                })
            except Exception:
                continue

    df = pd.DataFrame(records)

    if not df.empty:
        df.to_csv("network_logs.csv", index=False)

    return df
