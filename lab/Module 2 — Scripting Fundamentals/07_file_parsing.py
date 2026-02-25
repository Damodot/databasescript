#!/usr/bin/env python3
"""
============================================================================
MODULE 2, LAB 7: File Parsing — Processing Recon Data, Logs, and Dumps
============================================================================

🎯 OBJECTIVE: Learn to parse different file formats that pentesters 
              encounter daily: logs, CSV exports, nmap output, etc.

💡 WHY THIS MATTERS FOR PENTESTERS:
   - Pentesting tools generate TONS of output in different formats
   - You need to parse nmap scans, Burp logs, credential dumps, etc.
   - Combining data from multiple sources gives you the full picture
   - Automation = parsing files → extracting intelligence → storing in DB

📝 HOW TO RUN:
   python3 07_file_parsing.py

============================================================================
"""

import os
import re          # Regular expressions — essential for parsing!
import csv         # CSV file handling
import json        # JSON parsing
import sqlite3
from datetime import datetime
from collections import Counter


def main():
    print("=" * 60)
    print("  📄 File Parsing for Pentesters")
    print("=" * 60)
    print()

    # Set up directories
    script_dir = os.path.dirname(os.path.abspath(__file__))
    sample_dir = os.path.join(script_dir, "sample_data")
    os.makedirs(sample_dir, exist_ok=True)

    # First, create sample files to parse (simulating real pentesting output)
    create_sample_files(sample_dir)

    # Now parse each type of file
    parse_auth_log(sample_dir)
    parse_nmap_output(sample_dir)
    parse_credential_dump(sample_dir)
    parse_csv_data(sample_dir)
    parse_json_data(sample_dir)
    store_parsed_data_in_db(sample_dir, script_dir)

    print()
    print("=" * 60)
    print("  ✅ File Parsing Lab Complete!")
    print("=" * 60)


# ============================================================================
# HELPER: Create Sample Files
# ============================================================================
# In the real world, these files come from your tools.
# Here, we create them so the lab is self-contained.
# ============================================================================

def create_sample_files(sample_dir):
    """Create sample files that simulate real pentesting data."""
    
    print("[*] Creating sample data files...")
    
    # ---- Sample 1: Auth.log (Linux authentication log) ----
    # 🔍 PENTEST NOTE: /var/log/auth.log records all authentication events.
    # Analyzing this reveals brute force attacks, successful logins, 
    # and suspicious activity.
    
    auth_log = """Feb 23 10:15:01 webserver sshd[1234]: Accepted password for admin from 192.168.1.100 port 22 ssh2
Feb 23 10:15:03 webserver sshd[1235]: Failed password for root from 10.0.0.99 port 22 ssh2
Feb 23 10:15:05 webserver sshd[1236]: Failed password for root from 10.0.0.99 port 22 ssh2
Feb 23 10:15:07 webserver sshd[1237]: Failed password for root from 10.0.0.99 port 22 ssh2
Feb 23 10:15:09 webserver sshd[1238]: Failed password for root from 10.0.0.99 port 22 ssh2
Feb 23 10:15:11 webserver sshd[1239]: Failed password for root from 10.0.0.99 port 22 ssh2
Feb 23 10:16:01 webserver sshd[1240]: Accepted password for john from 192.168.1.101 port 22 ssh2
Feb 23 10:17:15 webserver sshd[1241]: Failed password for admin from 10.0.0.99 port 22 ssh2
Feb 23 10:17:17 webserver sshd[1242]: Failed password for admin from 10.0.0.99 port 22 ssh2
Feb 23 10:17:19 webserver sshd[1243]: Accepted password for admin from 10.0.0.99 port 22 ssh2
Feb 23 10:20:00 webserver sshd[1244]: Failed password for invalid user test from 10.0.0.50 port 22 ssh2
Feb 23 10:20:02 webserver sshd[1245]: Failed password for invalid user guest from 10.0.0.50 port 22 ssh2
Feb 23 10:20:04 webserver sshd[1246]: Failed password for invalid user oracle from 10.0.0.50 port 22 ssh2
Feb 23 10:25:00 webserver sudo: admin : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/cat /etc/shadow
Feb 23 10:30:00 webserver sshd[1250]: Accepted publickey for deploy from 192.168.1.200 port 22 ssh2"""

    with open(os.path.join(sample_dir, "auth.log"), "w") as f:
        f.write(auth_log)

    # ---- Sample 2: Nmap scan output (greppable format) ----
    # 🔍 PENTEST NOTE: nmap -oG generates greppable output.
    # This format is specifically designed to be parsed by scripts!
    
    nmap_output = """# Nmap 7.94 scan initiated Mon Feb 23 10:00:00 2026
Host: 192.168.1.1 ()	Status: Up
Host: 192.168.1.1 ()	Ports: 22/open/tcp//ssh//OpenSSH 8.9/, 80/open/tcp//http//Apache httpd 2.4.52/, 443/open/tcp//https//Apache httpd 2.4.52/, 3306/open/tcp//mysql//MySQL 8.0.32/
Host: 192.168.1.2 ()	Status: Up
Host: 192.168.1.2 ()	Ports: 22/open/tcp//ssh//OpenSSH 8.2/, 5432/open/tcp//postgresql//PostgreSQL 14.5/
Host: 192.168.1.3 ()	Status: Up
Host: 192.168.1.3 ()	Ports: 135/open/tcp//msrpc///, 139/open/tcp//netbios-ssn///, 445/open/tcp//microsoft-ds//Windows Server 2019/, 3389/open/tcp//ms-wbt-server//Microsoft Terminal Services/
Host: 192.168.1.10 ()	Status: Up
Host: 192.168.1.10 ()	Ports: 80/open/tcp//http//nginx 1.22/, 8080/open/tcp//http-proxy//Squid http proxy 4.13/
Host: 192.168.1.20 ()	Status: Up
Host: 192.168.1.20 ()	Ports: 21/open/tcp//ftp//vsftpd 3.0.5/, 22/open/tcp//ssh//OpenSSH 8.9/, 80/open/tcp//http//Apache httpd 2.4.52/, 8443/open/tcp//https-alt///
# Nmap done: 5 IP addresses (5 hosts up) scanned"""

    with open(os.path.join(sample_dir, "nmap_scan.gnmap"), "w") as f:
        f.write(nmap_output)

    # ---- Sample 3: Credential dump ----
    # 🔍 PENTEST NOTE: Credential dumps come in many formats:
    # username:password, email:password, username:hash, etc.
    
    cred_dump = """admin:admin123
john:password123
jane:letmein
bob:qwerty123
root:toor
deploy:deploy123
testuser:test
backup:backup2024
dbadmin:mysql@root
webmaster:web!master
alice:alice_pass
charlie:Ch@rlie99
service_account:svc_P@ss!
monitoring:m0n1t0r
ftp_user:ftp_anonymous"""

    with open(os.path.join(sample_dir, "credentials.txt"), "w") as f:
        f.write(cred_dump)

    # ---- Sample 4: CSV vulnerability scan results ----
    csv_data = """IP,Port,Service,Vulnerability,Severity,CVSS
192.168.1.1,80,HTTP,SQL Injection in login form,Critical,9.8
192.168.1.1,80,HTTP,Reflected XSS in search,High,7.5
192.168.1.1,80,HTTP,Directory listing enabled,Low,3.1
192.168.1.1,443,HTTPS,Outdated TLS 1.0 support,Medium,5.3
192.168.1.2,5432,PostgreSQL,Weak password for postgres user,Critical,9.1
192.168.1.3,445,SMB,EternalBlue MS17-010,Critical,9.8
192.168.1.3,3389,RDP,BlueKeep CVE-2019-0708,Critical,9.8
192.168.1.10,8080,HTTP-Proxy,Open proxy allows external access,High,8.1
192.168.1.20,21,FTP,Anonymous FTP login allowed,High,7.5
192.168.1.20,80,HTTP,Default credentials on admin panel,Critical,9.1"""

    with open(os.path.join(sample_dir, "vuln_scan.csv"), "w") as f:
        f.write(csv_data)

    # ---- Sample 5: JSON API response (from a web app scan) ----
    json_data = {
        "scan_info": {
            "scanner": "Custom Web Scanner",
            "target": "https://megacorp.com",
            "date": "2026-02-23",
            "duration": "45 minutes"
        },
        "endpoints": [
            {"url": "/api/v1/users", "method": "GET", "status": 200, "auth_required": False, "sensitive": True},
            {"url": "/api/v1/users/1", "method": "GET", "status": 200, "auth_required": False, "sensitive": True},
            {"url": "/api/v1/admin", "method": "GET", "status": 403, "auth_required": True, "sensitive": True},
            {"url": "/api/v1/login", "method": "POST", "status": 200, "auth_required": False, "sensitive": False},
            {"url": "/api/v1/upload", "method": "POST", "status": 200, "auth_required": True, "sensitive": True},
            {"url": "/backup/db.sql", "method": "GET", "status": 200, "auth_required": False, "sensitive": True},
            {"url": "/.env", "method": "GET", "status": 200, "auth_required": False, "sensitive": True},
            {"url": "/api/v1/debug", "method": "GET", "status": 200, "auth_required": False, "sensitive": True},
        ],
        "findings": [
            {"type": "IDOR", "url": "/api/v1/users/1", "detail": "Can access any user by changing ID"},
            {"type": "Info Disclosure", "url": "/backup/db.sql", "detail": "Database backup publicly accessible"},
            {"type": "Info Disclosure", "url": "/.env", "detail": "Environment file exposed with secrets"},
            {"type": "Debug Endpoint", "url": "/api/v1/debug", "detail": "Debug mode enabled in production"},
        ]
    }

    with open(os.path.join(sample_dir, "web_scan.json"), "w") as f:
        json.dump(json_data, f, indent=2)

    print("[+] Sample files created in:", sample_dir)
    print()


# ============================================================================
# PARSER 1: Auth Log Parsing
# ============================================================================

def parse_auth_log(sample_dir):
    """
    Parse a Linux auth.log file to extract security-relevant events.
    
    🔍 PENTEST NOTE: Auth log analysis reveals:
       - Brute force attacks (many failed logins from one IP)
       - Successful compromises (successful login after many failures)
       - User enumeration attempts (trying invalid usernames)
       - Lateral movement (logins from unexpected IPs)
    """
    
    print("[PARSER 1] Auth Log Analysis")
    print("-" * 40)
    
    log_file = os.path.join(sample_dir, "auth.log")
    
    # Counters for analysis
    failed_logins = Counter()   # Track failed logins per IP
    success_logins = []         # Track successful logins
    invalid_users = []          # Track attempts with invalid usernames
    
    # Regular expressions to match log patterns
    # 🔍 REGEX NOTE: Regular expressions are ESSENTIAL for parsing!
    #
    # Pattern breakdown for failed login:
    # Failed password for (\S+) from (\S+)
    #   (\S+) = capture one or more non-whitespace characters
    #   First capture = username, Second capture = IP address
    
    failed_pattern = re.compile(
        r"Failed password for (?:invalid user )?(\S+) from (\S+)"
    )
    # (?:invalid user )? — optionally matches "invalid user " without capturing it
    
    success_pattern = re.compile(
        r"Accepted (?:password|publickey) for (\S+) from (\S+)"
    )
    
    sudo_pattern = re.compile(
        r"sudo:\s+(\S+)\s+.*COMMAND=(.*)"
    )
    
    # Read and parse the log file
    with open(log_file, "r") as f:
        for line in f:
            line = line.strip()  # Remove leading/trailing whitespace
            
            # Check for failed logins
            failed_match = failed_pattern.search(line)
            if failed_match:
                username = failed_match.group(1)  # First captured group
                ip_addr = failed_match.group(2)   # Second captured group
                failed_logins[ip_addr] += 1
                
                # Check if it was an invalid username
                if "invalid user" in line:
                    invalid_users.append((username, ip_addr))
                continue
            
            # Check for successful logins
            success_match = success_pattern.search(line)
            if success_match:
                username = success_match.group(1)
                ip_addr = success_match.group(2)
                success_logins.append((username, ip_addr))
                continue
            
            # Check for sudo commands
            sudo_match = sudo_pattern.search(line)
            if sudo_match:
                user = sudo_match.group(1)
                command = sudo_match.group(2)
                print(f"    ⚡ SUDO: User '{user}' ran: {command}")
    
    # Display analysis results
    print()
    print("  📊 Failed Login Analysis:")
    for ip, count in failed_logins.most_common():
        indicator = "🔴 BRUTE FORCE DETECTED!" if count >= 5 else "🟡 Suspicious" if count >= 3 else ""
        print(f"    {ip}: {count} failed attempts  {indicator}")
    
    print()
    print("  ✅ Successful Logins:")
    for username, ip in success_logins:
        # Flag if this IP also had failed attempts (possible successful breach!)
        if ip in failed_logins:
            print(f"    🚨 {username} from {ip} — HAD {failed_logins[ip]} "
                  f"FAILURES BEFORE SUCCESS! Possible breach!")
        else:
            print(f"    ✓ {username} from {ip}")
    
    print()
    print("  👤 Invalid Username Attempts (User Enumeration):")
    for username, ip in invalid_users:
        print(f"    ❌ Tried username '{username}' from {ip}")
    
    print()


# ============================================================================
# PARSER 2: Nmap Greppable Output
# ============================================================================

def parse_nmap_output(sample_dir):
    """
    Parse nmap greppable (-oG) output to extract hosts, ports, and services.
    
    🔍 PENTEST NOTE: After running nmap, you need to quickly identify:
       - Which hosts are alive
       - Which ports are open
       - What services are running (and their versions)
       - Which hosts have the most attack surface
    """
    
    print("[PARSER 2] Nmap Scan Results")
    print("-" * 40)
    
    nmap_file = os.path.join(sample_dir, "nmap_scan.gnmap")
    
    hosts = {}  # Dictionary to store parsed host data
    
    with open(nmap_file, "r") as f:
        for line in f:
            line = line.strip()
            
            # Skip comments and empty lines
            if line.startswith("#") or not line:
                continue
            
            # Parse port information lines
            # Format: Host: IP () Ports: port/state/protocol//service//version/
            if "Ports:" in line:
                # Extract IP address
                ip_match = re.search(r"Host: (\S+)", line)
                if not ip_match:
                    continue
                ip = ip_match.group(1)
                
                # Extract ports section
                ports_section = line.split("Ports: ")[1] if "Ports: " in line else ""
                
                # Parse individual ports
                # Each port entry is: port/state/protocol//service//version/
                port_entries = ports_section.split(", ")
                
                parsed_ports = []
                for entry in port_entries:
                    parts = entry.split("/")
                    if len(parts) >= 5:
                        port_info = {
                            "port": parts[0],
                            "state": parts[1],
                            "protocol": parts[2],
                            "service": parts[4] if parts[4] else "unknown",
                            "version": parts[6] if len(parts) > 6 else ""
                        }
                        parsed_ports.append(port_info)
                
                hosts[ip] = parsed_ports
    
    # Display parsed results
    for ip, ports in hosts.items():
        print(f"\n  🖥️  Host: {ip} ({len(ports)} open ports)")
        for p in ports:
            version_str = f" ({p['version']})" if p['version'] else ""
            
            # Flag high-risk services
            risk = ""
            if p['service'] in ('ftp', 'telnet'):
                risk = " ⚠️ CLEARTEXT PROTOCOL"
            elif p['service'] in ('microsoft-ds', 'netbios-ssn'):
                risk = " ⚠️ SMB — CHECK FOR ETERNALBLUE"
            elif p['service'] == 'ms-wbt-server':
                risk = " ⚠️ RDP — CHECK FOR BLUEKEEP"
            elif p['service'] == 'mysql' or p['service'] == 'postgresql':
                risk = " ⚠️ DATABASE — CHECK DEFAULT CREDS"
            
            print(f"    Port {p['port']:>5}/{p['protocol']} — {p['service']}{version_str}{risk}")
    
    print()


# ============================================================================
# PARSER 3: Credential Dump
# ============================================================================

def parse_credential_dump(sample_dir):
    """
    Parse a credential dump file and analyze password quality.
    
    🔍 PENTEST NOTE: After obtaining credentials (from SQLi, hash cracking, etc.),
       you need to analyze them to:
       - Find reused passwords
       - Identify pattern-based passwords
       - Prioritize which accounts to target
       - Generate statistics for the pentest report
    """
    
    print("[PARSER 3] Credential Dump Analysis")
    print("-" * 40)
    
    cred_file = os.path.join(sample_dir, "credentials.txt")
    
    credentials = []       # List of (username, password) tuples
    password_counter = Counter()  # Count password reuse
    
    with open(cred_file, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            
            # Split on the first colon only
            # (passwords might contain colons!)
            if ":" in line:
                parts = line.split(":", 1)  # maxsplit=1
                username = parts[0]
                password = parts[1]
                credentials.append((username, password))
                password_counter[password] += 1
    
    print(f"  Total credentials found: {len(credentials)}")
    print()
    
    # Analyze password quality
    weak_passwords = []    # Short or common passwords
    has_special = []       # Passwords with special characters
    has_numbers = []       # Passwords with numbers
    
    for username, password in credentials:
        # Check various password characteristics
        length = len(password)
        has_upper = bool(re.search(r"[A-Z]", password))
        has_lower = bool(re.search(r"[a-z]", password))
        has_digit = bool(re.search(r"\d", password))
        has_spec = bool(re.search(r"[!@#$%^&*(),.?\":{}|<>]", password))
        
        # Calculate a simple strength score
        strength = 0
        if length >= 8: strength += 1
        if length >= 12: strength += 1
        if has_upper and has_lower: strength += 1
        if has_digit: strength += 1
        if has_spec: strength += 1
        
        # Classify
        if strength <= 1:
            rating = "🔴 VERY WEAK"
        elif strength <= 2:
            rating = "🟠 WEAK"
        elif strength <= 3:
            rating = "🟡 MODERATE"
        else:
            rating = "🟢 STRONG"
        
        print(f"    {username:20s} : {password:20s} | Length: {length:2d} | {rating}")
    
    print()
    
    # Check for password reuse
    reused = {pw: count for pw, count in password_counter.items() if count > 1}
    if reused:
        print("  ⚠️  Password Reuse Detected:")
        for pw, count in reused.items():
            users_with_pw = [u for u, p in credentials if p == pw]
            print(f"    '{pw}' used by {count} accounts: {', '.join(users_with_pw)}")
    else:
        print("  ✓ No password reuse detected")
    
    print()


# ============================================================================
# PARSER 4: CSV Vulnerability Scan Results
# ============================================================================

def parse_csv_data(sample_dir):
    """
    Parse CSV vulnerability scan results.
    
    🔍 PENTEST NOTE: Many vulnerability scanners (Nessus, OpenVAS, Qualys)
       export results as CSV. You need to parse these to:
       - Prioritize remediation
       - Generate executive summaries
       - Feed data into your reporting tools
    """
    
    print("[PARSER 4] CSV Vulnerability Report")
    print("-" * 40)
    
    csv_file = os.path.join(sample_dir, "vuln_scan.csv")
    
    vulnerabilities = []
    severity_count = Counter()
    
    # csv.DictReader reads CSV with headers — each row becomes a dictionary
    with open(csv_file, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            vulnerabilities.append(row)
            severity_count[row["Severity"]] += 1
    
    # Display summary
    print("  📊 Vulnerability Summary:")
    severity_order = ["Critical", "High", "Medium", "Low", "Info"]
    for sev in severity_order:
        count = severity_count.get(sev, 0)
        if count > 0:
            icon = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵"}.get(sev, "⚪")
            print(f"    {icon} {sev}: {count}")
    
    print()
    print("  🎯 Top Priority (Critical + CVSS >= 9.0):")
    for vuln in vulnerabilities:
        if vuln["Severity"] == "Critical" and float(vuln["CVSS"]) >= 9.0:
            print(f"    🔴 [{vuln['CVSS']}] {vuln['IP']}:{vuln['Port']} — {vuln['Vulnerability']}")
    
    print()


# ============================================================================
# PARSER 5: JSON Web Scan Results
# ============================================================================

def parse_json_data(sample_dir):
    """
    Parse JSON web application scan results.
    
    🔍 PENTEST NOTE: Modern APIs return JSON. Web scanners often produce
       JSON reports. Understanding JSON parsing is essential for:
       - Processing API responses
       - Parsing tool output (Burp Suite, OWASP ZAP)
       - Automating web application testing
    """
    
    print("[PARSER 5] JSON Web Scan Report")
    print("-" * 40)
    
    json_file = os.path.join(sample_dir, "web_scan.json")
    
    # Load JSON data
    with open(json_file, "r") as f:
        data = json.load(f)  # Parse JSON into a Python dictionary
    
    # Display scan info
    info = data["scan_info"]
    print(f"  Scanner: {info['scanner']}")
    print(f"  Target:  {info['target']}")
    print(f"  Date:    {info['date']}")
    print()
    
    # Find sensitive endpoints that don't require authentication
    # 🔍 PENTEST NOTE: These are the most dangerous — anyone can access them!
    print("  🚨 Unauthenticated Sensitive Endpoints:")
    for endpoint in data["endpoints"]:
        if endpoint["sensitive"] and not endpoint["auth_required"]:
            print(f"    ⚠️  {endpoint['method']:4s} {endpoint['url']} "
                  f"[HTTP {endpoint['status']}]")
    
    print()
    print("  🔍 Findings:")
    for finding in data["findings"]:
        print(f"    [{finding['type']}] {finding['url']}")
        print(f"      → {finding['detail']}")
    
    print()


# ============================================================================
# FINAL: Store Parsed Data in a Database
# ============================================================================

def store_parsed_data_in_db(sample_dir, script_dir):
    """
    Parse all files and store the results in a unified SQLite database.
    
    🔍 PENTEST NOTE: This is the REAL POWER of combining parsing with databases.
       You take data from multiple tools → parse it → store in one place →
       query across all your data to find attack paths!
    """
    
    print("[FINAL] Storing Parsed Data in Database")
    print("-" * 40)
    
    db_path = os.path.join(script_dir, "parsed_data.db")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Create tables for parsed data
    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS parsed_hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL UNIQUE,
            open_ports TEXT,
            services TEXT,
            source TEXT
        );
        
        CREATE TABLE IF NOT EXISTS parsed_vulns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            port INTEGER,
            service TEXT,
            vuln_name TEXT,
            severity TEXT,
            cvss_score REAL
        );
        
        CREATE TABLE IF NOT EXISTS parsed_creds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            source TEXT
        );
        
        CREATE TABLE IF NOT EXISTS suspicious_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            reason TEXT,
            failed_attempts INTEGER DEFAULT 0,
            detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    
    # Store credential data
    cred_file = os.path.join(sample_dir, "credentials.txt")
    with open(cred_file, "r") as f:
        for line in f:
            line = line.strip()
            if line and ":" in line:
                parts = line.split(":", 1)
                cursor.execute(
                    "INSERT OR IGNORE INTO parsed_creds (username, password, source) VALUES (?, ?, ?)",
                    (parts[0], parts[1], "credential_dump")
                )
    
    # Store vulnerability data
    csv_file = os.path.join(sample_dir, "vuln_scan.csv")
    with open(csv_file, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cursor.execute(
                "INSERT INTO parsed_vulns (ip_address, port, service, vuln_name, severity, cvss_score) VALUES (?, ?, ?, ?, ?, ?)",
                (row["IP"], int(row["Port"]), row["Service"], row["Vulnerability"], row["Severity"], float(row["CVSS"]))
            )
    
    conn.commit()
    
    # Now query across our parsed data!
    print()
    print("  📊 Unified Intelligence Dashboard:")
    print()
    
    cursor.execute("SELECT COUNT(*) FROM parsed_creds")
    print(f"    Credentials in database: {cursor.fetchone()[0]}")
    
    cursor.execute("SELECT COUNT(*) FROM parsed_vulns")
    print(f"    Vulnerabilities tracked: {cursor.fetchone()[0]}")
    
    cursor.execute("SELECT COUNT(*) FROM parsed_vulns WHERE severity = 'Critical'")
    print(f"    Critical vulnerabilities: {cursor.fetchone()[0]}")
    
    # Cross-reference: hosts with critical vulns
    cursor.execute("""
        SELECT DISTINCT ip_address, COUNT(*) as crit_count
        FROM parsed_vulns 
        WHERE severity = 'Critical'
        GROUP BY ip_address
        ORDER BY crit_count DESC
    """)
    print()
    print("  🎯 Priority Targets (Critical Vulns):")
    for row in cursor.fetchall():
        print(f"    {row[0]} — {row[1]} critical vulnerabilities")
    
    conn.close()
    print()
    print(f"  [+] All data stored in: {db_path}")
    print()


# ============================================================================
# ENTRY POINT
# ============================================================================
if __name__ == "__main__":
    main()


# ============================================================================
# 📝 EXERCISES FOR STUDENTS:
# ============================================================================
#
# 1. Modify the auth log parser to also detect:
#    - Password spray attacks (same password tried on multiple users)
#    - After-hours logins (outside 9am-5pm)
#    - Logins from new/unusual IP addresses
#
# 2. Write a parser for Hydra brute force output. Sample format:
#    [22][ssh] host: 192.168.1.1   login: admin   password: admin123
#    Parse and store results in the database.
#
# 3. Enhance the nmap parser to also extract OS detection info
#    and create a network map (which IPs are on which subnet).
#
# 4. Write a parser that reads a /etc/passwd file and extracts:
#    - All user accounts
#    - Which users have /bin/bash as their shell
#    - Which users have UID 0 (root equivalent)
#
# 5. CHALLENGE: Write a unified parser that accepts ANY of the above
#    file types (auto-detects format) and stores everything in the
#    database automatically. Use file extensions and content sniffing
#    to detect the format.
# ============================================================================
