# SecuriCore

SecuriCore is an automated web application vulnerability assessment
and reporting tool developed as my final year project for my BSc
Cyber Security and Digital Forensics degree.

The project was created to simplify the process of running multiple
security tools by combining their execution, result filtering and
report generation into a single workflow.

## Features

- Automates multiple security scanning tools
- Filters raw tool output to highlight relevant findings
- Supports additional SQL injection testing of parameterised URLs
- Generates a structured PDF security report
- Provides remediation recommendations alongside scan findings
- Designed for controlled and authorised security testing

## Security Tools

SecuriCore integrates:

- **WhatWeb** – identifies technologies used by the target
- **Nmap** – service, port and vulnerability scanning
- **Gobuster** – directory and file discovery
- **Nikto** – web server security and misconfiguration checks
- **SQLmap** – SQL injection testing

OWASP ZAP was evaluated during development but was not included in
the final implementation.

## How It Works

SecuriCore follows a simple automated workflow:

1. The user enters the target URL.
2. SecuriCore executes the integrated security tools.
3. Raw scan outputs are collected.
4. Results are filtered to identify relevant security findings.
5. Findings are organised into a PDF report.
6. Remediation recommendations are included to help address
   identified security issues.

## Technologies

- Python
- Kali Linux
- Nmap
- Nikto
- SQLmap
- Gobuster
- WhatWeb
- ReportLab

## Testing Environment

Development and testing were performed in an isolated Kali Linux
virtual machine.

The tool was tested only against deliberately vulnerable
applications, including:

- DVWA (Damn Vulnerable Web Application)
- OWASP Juice Shop

## Example Output

### SecuriCore Running
![SecuriCore running](screenshots/securicore_running.png)

### Generated Security Report
![Generated report](screenshots/generated_report.png)

### Nikto Scanner Results
![Nikto results](screenshots/nikto_scanner_results.png)

### Before vs. After SQLmap Filtering
![Before vs. after SQLmap filtering](screenshots/before_vs_after_filtering.png)

## Limitations and Future Improvements

The current implementation uses keyword-based filtering to reduce
the amount of raw scanner output included in the final report.

Potential improvements include:

- More advanced result parsing
- Severity-based vulnerability categorisation
- Improved PDF report formatting
- Improved command-line user experience
- Additional security tool integrations

## Ethical Use

SecuriCore was developed solely for educational and authorised
security testing.

It should only be used against systems that you own or have explicit
permission to test. Development and testing were conducted against
deliberately vulnerable applications in an isolated environment.

## Author

Alaa Ahmed

BSc Cyber Security and Digital Forensics – First Class Honours  
Kingston University
