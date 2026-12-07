# CYB333 - Security Automation
# Project: Automated Network Port Scanner
# Purpose: Identify open TCP ports on authorized systems.

import socket
import datetime
import time
from pathlib import Path
import ipaddress

# Common TCP ports and their associated services.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "Microsoft RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    8080: "Alternate HTTP"
}

print("CYB333 - Automated Network Port Scanner")
print(f"Configured TCP ports: {len(COMMON_PORTS)}")