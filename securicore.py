"""
SecuriCore

Automated web application vulnerability assessment and reporting tool.

SecuriCore integrates several open-source security tools, filters their
outputs, and generates a PDF report containing relevant findings and
remediation recommendations.

Developed as a BSc Cyber Security and Digital Forensics final-year project.

Author: Alaa Ahmed
"""

import subprocess
import os
import re
import datetime
from reportlab.pdfgen import canvas
from textwrap import wrap

# Default Gobuster wordlist path used in Kali Linux.
# Change this if the wordlist is stored elsewhere.
GOBUSTER_WORDLIST = "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"

# Scanning function

def whatwebScan(url):
    print(f"-- Starting WhatWeb scan on: {url}")
    try:
        result = subprocess.run(["whatweb", "--color=never", url], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        clean = re.sub(r'\x1B\[[0-?]*[ -/]*[@-~]', '', result.stdout) 
        print("-- Whatweb scan complete!")
        return clean
    except subprocess.CalledProcessError as e:
        return f"Whatweb scan failed: {e.stderr}"
    except FileNotFoundError:
        return "Whatweb not found"
    except Exception as e:
        return f"Whatweb unexpected error: {str(e)}"
    
def nmapScan(url):
    print(f"-- Starting Nmap scan on: {url}")
    try:
        result = subprocess.run(["nmap", "-sV", "-p-", "--script=vuln", url], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        print("-- Nmap scan complete!")
        return result.stdout
    except subprocess.CalledProcessError as e:
        return f"Nmap scan failed: {e.stderr}"
    except FileNotFoundError:
        return "Nmap not found"
    except Exception as e:
        return f"Nmap unexpected error: {str(e)}"
    
def gobusterScan(url):
    print(f"-- Starting Gobuster scan on: {url}")
    try:
        result = subprocess.run(["gobuster", "dir", "-u", url, "-w", GOBUSTER_WORDLIST, "-x", "php,txt,log,sql,zip,bak"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        print("-- Gobuster scan complete!")
        return result.stdout
    except subprocess.CalledProcessError as e:
        return f"Gobuster scan failed: {e.stderr}"
    except FileNotFoundError:
        return "Gobuster not found"
    except Exception as e:
        return f"Gobuster unexpected error: {str(e)}"
    
def niktoScan(url, cookies):
    print(f"-- Starting Nikto scan on: {url}")
    try:
        result = subprocess.run(["nikto", "-h", url, "-C", cookies, "--no404", "-ask", "auto"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        print("-- Nikto scan complete!")
        return result.stdout
    except subprocess.CalledProcessError as e:
        return f"Nikto scan failed: {e.stderr}"
    except FileNotFoundError:
        return "Nikto not found"
    except Exception as e:
        return f"Nikto unexpected error: {str(e)}"
    
def generalSQLmap(url):
    print(f"-- Starting general SQLmap scan on: {url}")
    try:
        result = subprocess.run(["sqlmap", "-u", url, "--level=2", "--risk=1", "--batch"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        print("-- General SQLmap scan complete!")
        return result.stdout
    except subprocess.CalledProcessError as e:
        return f"SQLmap scan failed: {e.stderr}"
    except FileNotFoundError:
        return "SQLmap not found"
    except Exception as e:
        return f"SQLmap unexpected error: {str(e)}"    
    
def paramSQLmap():
    results = []
    while True:
        choice = input("Do you want to scan a parametrised URL? (y/n): ").lower()
        if choice != "y":
            break
        paramURL = input("Enter parameterised URL:").strip()
        print(f"-- Starting parameterised SQLmap scan on: {paramURL}")
        try:
            result = subprocess.run(["sqlmap", "-u", paramURL, "--level=3", "--risk=3", "--batch"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            print("-- Parameterised SQLmap scan complete!")
            results.append((paramURL, result.stdout))
        except subprocess.CalledProcessError as e:
            results.append((paramURL, f"SQLmap scan failed: {e.stderr}"))
        except FileNotFoundError:
            results.append((paramURL, "SQLmap not found"))
        except Exception as e:
            results.append((paramURL, f"SQLmap unexpected error: {str(e)}"))
    return results

# Results filtering functions

def whatwebResults(unfiltered):
    findings = []

    keywords = re.compile(r"(Apache|Nginx|IIS|HTTPServer|Debian|Linux|Windows|Ubuntu|Cookies|PHPSESSID|Session|HTML5|JavaScript|Script|jQuery|React|Angular|WordPress|Drupal|Joomla|Shopify|Magento|RedirectLocation|PasswordField|X-Powered-By|Title|IP|Country)", re.IGNORECASE)

    for line in unfiltered.splitlines():
        if keywords.search(line):
            findings.append(line)
    if findings:
        return "\n".join(findings)
    else:
        return "No vulnerabilities found."
    
def nmapResults(unfiltered):
    findings = []

    keywords = re.compile(r"(VULNERABLE|CVE-|risk|exploitable|TLS|MitM|XSS|SQL\sInjection| http-server-header|cross-domain|insecure|missing headers| README\.txt|server-status|interesting|configuration\sfile| ssl-dh-params|anonymous|Diffie-Hellman|weak\sencryption|mysql|mariadb|default\scredentials|unauthenticated\saccess)", re.IGNORECASE)

    for line in unfiltered.splitlines():
        if keywords.search(line):
            findings.append(line)
    if findings:
        return "\n".join(findings)
    else:
        return "No vulnerabilities found."
    
def gobusterResults(unfiltered):
    findings = []

    keywords = re.compile(r"(config\.php|install\.php|phpinfo\.php|robots\.txt|README\.txt|message\.txt|backdoor\.php|portal\.zip|portal\.bak|admin|login|connect\.php|reset\.php|secret\.php|captcha\.php| db|passwords|sql|top_security\.php|test\.php|aim\.php)", re.IGNORECASE)
    
    for line in unfiltered.splitlines():
        if keywords.search(line):
            findings.append(line)
    if findings:
        return "\n".join(findings)
    else:
        return "No vulnerabilities found."
    
def niktoResults(unfiltered):
    findings = []

    keywords = re.compile(r"(OSVDB|CVE-|might be vulnerable|interesting|Server:|X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security|Content-Security-Policy|config\.inc|phpinfo\.php|install\.php|backdoor|SQL Injection|XSS|remote execution|passwords|directory indexing)", re.IGNORECASE)

    for line in unfiltered.splitlines():
        if keywords.search(line):
            findings.append(line)
    if findings:
        return "\n".join(findings)
    else:
        return "No vulnerabilities found."
    
def sqlmapResults(unfiltered):
    findings = []

    keywords = re.compile(r"(SQL injection|identified as injectable|injection point|Technique:|Type:|Backend DBMS:|Title:|Vector:|CVE-|be injectable)", re.IGNORECASE)

    for line in unfiltered.splitlines():
        if keywords.search(line):
            findings.append(line)
    if findings:
        return "\n".join(findings)
    else:
        return "No vulnerabilities found."
    
# Report generation functions

def draw_line(c, y):
    c.line(80, y, 530, y)
    
def reportGeneration(whatweb, nmap, gobuster, nikto, sqlmap):
    os.makedirs("TestResults", exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    reportfile = f'report_{timestamp}.pdf'
    path = os.path.join("TestResults",reportfile)
    c = canvas.Canvas(path)

    # Title
    c.setFont("Helvetica-Bold", 24)
    c.drawCentredString(300, 750, "SecuriCore: Scan Report")
    c.setFont("Helvetica", 14)
    c.drawCentredString(300, 680, "Author: Alaa Ahmed")
    c.drawCentredString(300, 660, f"Date: {datetime.datetime.now().strftime('%d %B %Y')}")
    c.drawCentredString(300, 640, f"Time: {datetime.datetime.now().strftime('%H:%M')}")
    c.showPage()

    # Results

    def resultSec(title, output):
        nonlocal c
        y = 750
        c.setFont("Helvetica-Bold", 15)
        c.drawString(100, y, title)
        y -= 10
        draw_line(c,y)
        y -= 20
        c.setFont("Helvetica", 11)
        lines = output.splitlines()[:30]

        for line in lines:
            for wrapped in wrap(line, 95):
                if y<100:
                    c.showPage()
                    y=750
                    c.setFont("Helvetica-Bold", 15)
                    c.drawString(100, y, title)
                    y -= 20
                    c.setFont("Helvetica", 11)
                c.drawString(100, y, wrapped)
                y -= 15
        c.showPage()

    resultSec("WhatWeb", whatweb)
    resultSec("Nmap", nmap)
    resultSec("Gobuster", gobuster)
    resultSec("Nikto", nikto)
    resultSec("SQLMap", sqlmap)

    # Remediation

    c.showPage()
    y = 750
    c.setFont("Helvetica-Bold", 15)
    c.drawString(80, y, "Remediation Recommendations")
    y -= 20
    c.setFont("Helvetica-Bold", 11)
    remediation = {
        "Nmap": [
        "- Close unused ports.",
        "- Restrict access using firewalls.",
        "- Regularly update outdated software and services to patch known vulnerabilities.",
        "- Use encryption protocols like TLS 1.3 and disable weak ones (SSL, TLS 1.0).",
        "- Monitor open ports with intrusion detection systems (IDS) or firewall logs.",
        "- Configure services securely (e.g. hide banner info, enforce least privilege)."
        ],
        "Gobuster": [
        "- Remove unused or test files like backup.zip or test.php",
        "- Do not expose administrative panels (e.g., /admin/, /config/) publicly.",
        "- Use access control lists (ACLs) to lock down areas.",
        "- Avoid using predictable file names like db.sql, login.bak, etc.",
        "- Disable directory listing to stop users from browsing folders."
        ],
        "Nikto": [
        "- Remove or protect sensitive files like phpinfo.php, install.php, etc.",
        "- Update web server software (e.g. Apache) to the latest secure version.",
        "- Use HTTPS with a valid SSL certificate, and redirect HTTP to HTTPS."
        ],
        "SQLmap": [
        "- Use parameterized queries or prepared statements (e.g., in Python, PHP, Java).",
        "- Apply input validation and sanitisation for all user input fields.",
        "- Implement Web Application Firewalls (WAFs) to detect/block SQLi attempts.",
        "- Avoid concatenating SQL strings with untrusted data.",
        "- Log and monitor all database access for unusual behavior.",
        "- Encrypt sensitive data (e.g., passwords) using strong encryption algorithms like AES-256"
        ],
    }

    for tool, tips in remediation.items():
        if y<120:
            c.showPage()
            y=750
        c.setFont("Helvetica-Bold", 12)
        c.drawString(80,y,tool)
        y -=15
        c.setFont("Helvetica", 10)
        for tip in tips:
            for wrapped in wrap(tip,95):
                if y<100:
                    c.showPage()
                    y=750
                c.drawString(100,y,wrapped)
                y-=15
        y -=20

    c.save()

    print ("Report generated successfully!")

    #open soon as it generates
    subprocess.run(["xdg-open", os.path.abspath(path)])

# Main function

def main():
    """Run the SecuriCore vulnerability assessment workflow."""

    targeturl = input(
        "Enter URL for scanning (e.g. http://127.0.0.1): "
    ).strip()

    if not targeturl:
        print("A target URL is required.")
        return

    cookies = input("Enter cookies (or leave blank): ").strip()

    whatwebOutput = whatwebScan(targeturl)
    whatwebFiltered = whatwebResults(whatwebOutput)

    nmapOutput = nmapScan(targeturl)
    nmapFiltered = nmapResults(nmapOutput)

    gobusterOutput = gobusterScan(targeturl)
    gobusterFiltered = gobusterResults(gobusterOutput)

    niktoOutput = niktoScan(targeturl, cookies)
    niktoFiltered = niktoResults(niktoOutput)

    sqlmapOutput = generalSQLmap(targeturl)
    sqlmapFiltered = sqlmapResults(sqlmapOutput)

    param_results = paramSQLmap()

    for url, output in param_results:
        sqlmapFiltered += (
            f"\n*** Parameterised Scan for {url} ***\n"
            + sqlmapResults(output)
        )

    reportGeneration(
        whatwebFiltered,
        nmapFiltered,
        gobusterFiltered,
        niktoFiltered,
        sqlmapFiltered
    )


if __name__ == "__main__":
    main()
