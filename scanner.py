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

# Validate and resolve the target to an IPv4 address.
def resolve_target(target):
    if not target:
        return None

    try:
        return socket.gethostbyname(target)
    except (OSError, UnicodeError):
        return None

# Scan the predefined TCP ports on the target.
def scan_ports(target_ip):
    results = []

    print("\nStarting TCP port scan...\n")

    for port, service in COMMON_PORTS.items():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1)
                result = sock.connect_ex((target_ip, port))

                if result == 0:
                    status = "Open"
                else:
                    status = "Unsuccessful"

        except OSError:
            status = "Connection error"

        results.append((port, service, status))
        print(f"Port {port:<5} | {service:<15} | {status}")

    return results
# Main program.
def main():
    print("CYB333 - Automated Network Port Scanner")
    print("Only scan systems you are authorized to assess.")
    print(f"Configured TCP ports: {len(COMMON_PORTS)}")

    target = input("Enter target IP address or hostname: ").strip()
    target_ip = resolve_target(target)

    if target_ip is None:
        print("Error: Invalid or unresolvable target.")
        return

    print(f"Target: {target}")
    print(f"Resolved IP address: {target_ip}")
    confirmation = input("Are you authorized to scan this target? (y/n): ")

    if confirmation.strip().lower() != "y":
        print("Scan cancelled.")
        return

    results = scan_ports(target_ip)

if __name__ == "__main__":
    main()