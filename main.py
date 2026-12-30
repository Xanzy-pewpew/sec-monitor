import os
import tkinter as tk
from dotenv import load_dotenv
from app_logger import log_app_error
import network_scanner
import security_monitor
from ui.dashboard import SecMonitorDashboard

load_dotenv()
MAX_FAILED_LOGINS = int(os.getenv("MAX_FAILED_LOGINS", 3))


def collect_system_data() -> dict:
    """Collects all network and security telemetry for the UI."""
    try:
        local_ip = network_scanner.get_local_ip()
    except Exception as exc:
        log_app_error(f"get_local_ip failed: {exc}")
        local_ip = "Unavailable"

    try:
        public_ip = network_scanner.get_public_ip()
    except Exception as exc:
        log_app_error(f"get_public_ip failed: {exc}")
        public_ip = "Offline / Unavailable"

    try:
        firewall = security_monitor.check_firewall_status()
    except Exception as exc:
        log_app_error(f"check_firewall_status failed: {exc}")
        firewall = "Error checking firewall"

    try:
        connections = network_scanner.get_active_connections()
    except Exception as exc:
        log_app_error(f"get_active_connections failed: {exc}")
        connections = []

    try:
        alerts = security_monitor.get_failed_logins()
    except Exception as exc:
        log_app_error(f"get_failed_logins failed: {exc}")
        alerts = []

    return {
        "local_ip": local_ip,
        "public_ip": public_ip,
        "firewall": firewall,
        "connections": connections,
        "alerts": alerts,
    }


if __name__ == "__main__":
    root = tk.Tk()
    app = SecMonitorDashboard(
        root=root,
        scan_callback=collect_system_data,
        max_failed_logins=MAX_FAILED_LOGINS,
    )
    root.mainloop()