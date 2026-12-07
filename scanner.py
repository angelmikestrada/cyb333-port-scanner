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
# Basic security considerations for commonly associated services.
SECURITY_NOTES = {
    21: "Review FTP usage and consider encrypted alternatives.",
    22: "Review SSH authentication and access restrictions.",
    23: "Telnet is unencrypted. Consider secure alternatives.",
    25: "Review mail relay configuration and access controls.",
    53: "Review DNS configuration and access restrictions.",
    80: "Review web server configuration and HTTPS availability.",
    110: "Review email encryption and authentication settings.",
    135: "Review RPC access and firewall restrictions.",
    139: "Review legacy NetBIOS and file-sharing requirements.",
    143: "Review email encryption and access controls.",
    443: "Review TLS configuration and certificate validity.",
    445: "Review SMB permissions and network exposure.",
    3306: "Restrict database access to authorized systems.",
    3389: "Review remote desktop authentication and access.",
    8080: "Review alternate web service configuration."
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
# Summarize scan results and provide security considerations.
def display_summary(results, duration):
    open_ports = [
        port for port, service, status in results
        if status == "Open"
    ]

    unsuccessful = sum(
        1 for port, service, status in results
        if status == "Unsuccessful"
    )

    errors = sum(
        1 for port, service, status in results
        if status == "Connection error"
    )

    print("\n--- Scan Summary ---")
    print(f"Total ports scanned: {len(results)}")
    print(f"Open ports: {len(open_ports)}")
    print(f"Unsuccessful connections: {unsuccessful}")
    print(f"Connection errors: {errors}")
    print(f"Scan duration: {duration:.2f} seconds")

    print("\n--- Security Considerations ---")

    if not open_ports:
        print("No open ports were identified.")

    for port in open_ports:
        print(f"Port {port}: {SECURITY_NOTES[port]}")

    print("\nOpen ports do not indicate confirmed vulnerabilities.")
    print("Associated services have not been independently verified.")
# Generate and save a text-based scan report.
def generate_report(target, target_ip, scan_date, duration, results):
    report_directory = Path(__file__).resolve().parent / "reports"

    filename = f"scan_report_{scan_date:%Y%m%d_%H%M%S_%f}.txt"
    report_path = report_directory / filename

    open_ports = [
        port for port, service, status in results
        if status == "Open"
    ]

    unsuccessful = sum(
        1 for port, service, status in results
        if status == "Unsuccessful"
    )

    errors = sum(
        1 for port, service, status in results
        if status == "Connection error"
    )

    try:
        report_directory.mkdir(exist_ok=True)

        with report_path.open("w", encoding="utf-8") as report:
            report.write("CYB333 - Automated Network Port Scanner\n")
            report.write("=" * 60 + "\n")

            report.write(f"Target: {target}\n")
            report.write(f"Resolved IP address: {target_ip}\n")
            report.write(f"Scan date: {scan_date:%Y-%m-%d}\n")
            report.write(f"Scan start time: {scan_date:%H:%M:%S}\n")
            report.write(f"Scan duration: {duration:.2f} seconds\n")

            report.write("\n--- Port Scan Results ---\n")

            for port, service, status in results:
                report.write(
                    f"Port {port:<5} | {service:<15} | {status}\n"
                )

            report.write("\n--- Scan Summary ---\n")
            report.write(f"Total ports scanned: {len(results)}\n")
            report.write(f"Open ports: {len(open_ports)}\n")
            report.write(f"Unsuccessful connections: {unsuccessful}\n")
            report.write(f"Connection errors: {errors}\n")

            report.write("\n--- Security Considerations ---\n")

            if not open_ports:
                report.write("No open ports were identified.\n")

            for port in open_ports:
                report.write(f"Port {port}: {SECURITY_NOTES[port]}\n")

            report.write(
                "\nOpen ports do not indicate confirmed vulnerabilities.\n"
            )
            report.write(
                "Associated services have not been independently verified.\n"
            )
            report.write(
                "Only scan systems you are authorized to assess.\n"
            )

        print(f"\nScan report saved to: {report_path}")

    except OSError as error:
        print(f"\nError generating scan report: {error}")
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

        # Record the scan date and start time.
    scan_date = datetime.datetime.now()
    start_time = time.perf_counter()

    print(f"\nScan started: {scan_date:%Y-%m-%d %H:%M:%S}")

    results = scan_ports(target_ip)

    # Calculate elapsed scan time.
    duration = time.perf_counter() - start_time

    display_summary(results, duration)
    generate_report(target, target_ip, scan_date, duration, results)
if __name__ == "__main__":
    main()