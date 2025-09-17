
import nmap
import socket
from urllib.parse import urlparse
from app.database import add_nmap_scan

def run_nmap_scan(target):
    """
    Runs a nmap scan on the given target.
    """
    try:
        # Handle URLs
        if "://" in target:
            hostname = urlparse(target).hostname
        else:
            hostname = target

        # Resolve the target to an IP address
        ip_address = socket.gethostbyname(hostname)
    except (socket.gaierror, TypeError):
        return {"error": f"Could not resolve target: {target}"}

    try:
        nm = nmap.PortScanner()
        # -sV: Probe open ports to determine service/version info
        # -T4: Set timing template to aggressive
        # -O: Enable OS detection
        # -A: Enable OS detection, version detection, script scanning, and traceroute
        nm.scan(ip_address, arguments="-sV -T4 -O -A --host-timeout 300s")
        scan_data = nm.csv()
        add_nmap_scan(target, scan_data)
        return scan_data
    except nmap.PortScannerError:
        return {"error": "Nmap not found. Please make sure it is installed and in your PATH."}
