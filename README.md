# CYB333 – Automated Network Port Scanner

## Project Overview

This project was developed for CYB333 Security Automation. Its objective is to demonstrate how Python can automate basic network reconnaissance by identifying open TCP ports on authorized systems, displaying security considerations, and generating scan reports.

## Features

- User-defined target IP address or hostname.
- Target validation and IPv4 address resolution.
- Authorization confirmation before scanning.
- Automated scanning of 15 predefined TCP ports.
- One-second timeout per socket connection attempt.
- Individual port results and scan summaries.
- Service-associated security considerations.
- Automated, timestamped text report generation.
- Basic connection and report-generation error handling.

## Prerequisites

- Python 3 (developed and tested using Python 3.12.16).
- Git, if cloning the repository.
- Access to a terminal or command prompt.
- Authorization to scan the intended target.

The scanner uses Python's standard library modules: `socket`, `datetime`, `time`, and `pathlib`. No third-party Python packages are required.

## Installation

Clone the repository:

```bash
git clone https://github.com/angelmikestrada/cyb333-port-scanner.git
cd cyb333-port-scanner
```

Verify that Python is installed:

```bash
python --version
```

## Execution

Run the scanner:

```bash
python scanner.py
```

1. Enter an authorized target IP address or hostname.
2. Review the resolved IPv4 address.
3. Enter `y` to confirm authorization.
4. Allow the scanner to complete.
5. Review the terminal results and generated report.

For local testing, users may enter `127.0.0.1` to scan their own computer.

## Configured TCP Ports

| Port | Associated Service |
|---|---|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 25 | SMTP |
| 53 | DNS |
| 80 | HTTP |
| 110 | POP3 |
| 135 | Microsoft RPC |
| 139 | NetBIOS |
| 143 | IMAP |
| 443 | HTTPS |
| 445 | SMB |
| 3306 | MySQL |
| 3389 | RDP |
| 8080 | Alternate HTTP |

## Example Output

The following is an illustrative excerpt. Actual results depend on the target and network configuration.

```text
CYB333 - Automated Network Port Scanner
Only scan systems you are authorized to assess.
Configured TCP ports: 15

Enter target IP address or hostname: 127.0.0.1
Target: 127.0.0.1
Resolved IP address: 127.0.0.1
Are you authorized to scan this target? (y/n): y

Starting TCP port scan...

Port 21    | FTP             | Unsuccessful
Port 22    | SSH             | Unsuccessful
Port 135   | Microsoft RPC   | Open

--- Scan Summary ---
Total ports scanned: 15
Open ports: 1
Unsuccessful connections: 14
Connection errors: 0
Scan duration: 5.24 seconds
```

## Automated Reports

The scanner automatically creates a `reports/` directory alongside the Python script and generates timestamped text reports containing:

- Original target and resolved IPv4 address.
- Scan date and start time.
- Scan duration.
- Individual port results.
- Summary statistics.
- Security considerations and authorized-use reminders.

Generated reports are excluded from Git tracking to prevent unintended publication of network information.

## Testing and Validation

The project underwent formal testing consisting of 16 test cases.

| Result | Test Cases |
|---|---:|
| Passed | 12 |
| Partially or provisionally accepted | 4 |
| Failed | 0 |
| Total | 16 |

No corrective code modifications were required during the testing phase.

The following verification limitations were documented:

- **TC-10:** Scan start timestamp verified; an explicit end timestamp is not displayed.
- **TC-11:** Scan duration is displayed, but independent timing verification was not performed.
- **TC-14:** Report contents were internally consistent, but an exact comparison against terminal output was not formally documented.
- **TC-15:** Git exclusion verification was provisionally accepted during Phase 04 and subsequently verified successfully during Phase 05 through Git exclusion checks, repository history review, and fresh repository execution.

## Technical Limitations

- Scanning is limited to 15 predefined TCP ports.
- IPv6 and UDP scanning are not supported.
- Ports are scanned sequentially.
- Unsuccessful connections do not distinguish between closed, filtered, or otherwise unreachable ports.
- Associated service names are based on conventional port assignments and are not independently verified.
- Open ports do not establish the presence of vulnerabilities.
- Security considerations are general recommendations rather than confirmed security findings.
- Authorization confirmation relies on user input and does not independently establish permission.

## Authorized Use

This tool is intended exclusively for educational purposes and authorized security assessments. Users must obtain permission before scanning systems they do not own or administer.

## Development Environment

- Windows 11
- Python 3.12.16
- Visual Studio Code
- Git and GitHub

## Project Status

Development and formal functional testing are complete, subject to the documented verification limitations.

Developed as an academic project for CYB333 Security Automation.