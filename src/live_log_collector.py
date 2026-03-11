# src/live_log_collector.py
import psutil
import pandas as pd
from datetime import datetime

def collect_live_logs():
    """
    Collect basic live network connection info using psutil.
    Returns a pandas DataFrame and also saves to 'network_logs.csv'.
    Columns: host, src_ip, dst_ip, src_port, dst_port, protocol, packet_size, failed_logins, timestamp
    Note: packet_size and failed_logins are placeholders (0) for demo; fill from other sources if available.
    """
    rows = []
    try:
        conns = psutil.net_connections(kind="inet")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for c in conns:
            laddr = f"{c.laddr.ip}" if c.laddr else ""
            lport = c.laddr.port if c.laddr else None
            raddr = f"{c.raddr.ip}" if c.raddr else ""
            rport = c.raddr.port if c.raddr else None
            proto = "TCP" if c.type == psutil.SOCK_STREAM else "UDP"
            # minimal placeholder features for anomaly_detection
            rows.append({
                "host": psutil.users()[0].name if psutil.users() else "local",
                "src_ip": laddr,
                "dst_ip": raddr,
                "src_port": lport,
                "dst_port": rport,
                "protocol": proto,
                "packet_size": 0,       # placeholder — could be filled from pcap
                "failed_logins": 0,     # placeholder — requires auth logs
                "port": rport if rport else lport,
                "timestamp": now
            })
    except Exception as e:
        print("collect_live_logs error:", e)

    df = pd.DataFrame(rows)
    if not df.empty:
        df.to_csv("network_logs.csv", index=False)
    return df
