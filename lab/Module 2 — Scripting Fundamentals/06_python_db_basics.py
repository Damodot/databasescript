#!/usr/bin/env python3
"""
============================================================================
MODULE 2, LAB 6: Python + SQLite3 — The Pentester's Best Friend
============================================================================

🎯 OBJECTIVE: Learn how Python interacts with SQLite databases.
              This is the foundation for writing pentesting tools.

💡 WHY THIS MATTERS FOR PENTESTERS:
   - Python is THE scripting language for cybersecurity
   - Most pentesting tools are written in Python (sqlmap, nmap scripts, etc.)
   - You'll write Python scripts that interact with databases daily
   - Exploit scripts, credential extractors, and scanners use these concepts

📝 HOW TO RUN:
   python3 06_python_db_basics.py

============================================================================
"""

# ============================================================================
# IMPORTS
# ============================================================================
# sqlite3 is built into Python — no installation needed!
# This is why SQLite is so popular: it's everywhere.
import sqlite3
import os
import hashlib     # For password hashing (we'll learn this!)
import secrets     # For generating secure random tokens
from datetime import datetime, timedelta


def main():
    """Main function that runs all the demos."""
    
    print("=" * 60)
    print("  🐍 Python + SQLite3 — Database Scripting for Pentesters")
    print("=" * 60)
    print()

    # ========================================================================
    # PART 1: Connecting to a Database
    # ========================================================================
    # sqlite3.connect() opens a database file.
    # If the file doesn't exist, SQLite creates it automatically.
    #
    # 🔍 PENTEST NOTE: When you find .db, .sqlite, or .sqlite3 files
    #    on a compromised system, you can use this exact code to open
    #    and explore them!
    # ========================================================================
    
    print("[PART 1] Connecting to a Database")
    print("-" * 40)
    
    # Define the database path
    db_path = os.path.join(os.path.dirname(__file__), "python_lab.db")
    
    # Connect to the database
    # 'conn' is our connection object — think of it as the phone line
    # between Python and the database
    conn = sqlite3.connect(db_path)
    
    # A 'cursor' is like a pointer that executes commands and fetches results
    # Think of it as your hands on the keyboard — it does the actual work
    cursor = conn.cursor()
    
    print(f"[+] Connected to database: {db_path}")
    print()


    # ========================================================================
    # PART 2: Creating Tables from Python
    # ========================================================================
    # cursor.execute() runs a SQL command.
    # Triple-quoted strings (""") let you write multi-line SQL.
    # ========================================================================
    
    print("[PART 2] Creating Tables")
    print("-" * 40)
    
    # Create a targets table — pentesters track their targets!
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            hostname TEXT,
            os_type TEXT,
            status TEXT DEFAULT 'unknown',
            notes TEXT,
            discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # 🔍 PENTEST NOTE: This table mimics what a real pentester tracks.
    # Tools like Metasploit have their own databases for exactly this!
    
    # Create a vulnerabilities table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id INTEGER NOT NULL,
            vuln_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            cvss_score REAL,
            description TEXT,
            exploit_available INTEGER DEFAULT 0,
            discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (target_id) REFERENCES targets(id)
        )
    """)
    
    # Create a credentials table (for found credentials)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS found_credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id INTEGER,
            service TEXT NOT NULL,
            username TEXT NOT NULL,
            password_hash TEXT,
            password_plain TEXT,
            source TEXT,
            found_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (target_id) REFERENCES targets(id)
        )
    """)
    
    # IMPORTANT: commit() saves changes to the database!
    # Without commit(), your changes are lost when the script ends.
    conn.commit()
    
    print("[+] Tables created: targets, vulnerabilities, found_credentials")
    print()


    # ========================================================================
    # PART 3: Inserting Data — The RIGHT Way vs The WRONG Way
    # ========================================================================
    # This section teaches the MOST IMPORTANT security concept:
    # PARAMETERIZED QUERIES vs STRING CONCATENATION
    #
    # 🔍 THIS IS WHERE SQL INJECTION COMES FROM!
    # ========================================================================
    
    print("[PART 3] Inserting Data — Secure vs Insecure")
    print("-" * 40)
    
    # ---- THE WRONG WAY (VULNERABLE TO SQL INJECTION!) ----
    # ⚠️ NEVER DO THIS IN PRODUCTION CODE!
    # String formatting puts user input directly into the SQL string.
    
    fake_user_input = "192.168.1.1"  # Imagine this comes from a user
    
    # THIS IS VULNERABLE:
    # vulnerable_query = f"INSERT INTO targets (ip_address) VALUES ('{fake_user_input}')"
    # cursor.execute(vulnerable_query)
    #
    # WHY? Because if fake_user_input was:
    #   192.168.1.1'); DROP TABLE targets; --
    #
    # The query becomes:
    #   INSERT INTO targets (ip_address) VALUES ('192.168.1.1'); DROP TABLE targets; --')
    #
    # This DELETES YOUR ENTIRE TABLE! This is called SQL injection.
    
    print("[!] The WRONG way (vulnerable to SQLi):")
    print("    query = f\"INSERT INTO targets VALUES ('{user_input}')\"")
    print("    ⚠️  NEVER concatenate user input into SQL strings!")
    print()
    
    # ---- THE RIGHT WAY (PARAMETERIZED QUERIES) ----
    # Use ? as placeholders, and pass values as a tuple.
    # The database engine handles escaping — SQL injection is IMPOSSIBLE.
    
    print("[+] The RIGHT way (parameterized queries):")
    print("    cursor.execute('INSERT INTO targets VALUES (?)', (user_input,))")
    print("    ✅ Parameters are safely escaped by the database engine!")
    print()
    
    # Insert sample targets using parameterized queries
    targets = [
        ("192.168.1.1", "web-server-01", "Ubuntu 22.04", "alive", "Main web server"),
        ("192.168.1.2", "db-server-01", "CentOS 8", "alive", "MySQL database server"),
        ("192.168.1.3", "file-server", "Windows Server 2019", "alive", "SMB file share"),
        ("192.168.1.10", "workstation-01", "Windows 10", "alive", "HR department"),
        ("192.168.1.20", "dev-server", "Debian 11", "alive", "Development server"),
        ("10.0.0.1", "firewall", "pfSense", "alive", "Network perimeter"),
        ("10.0.0.50", "printer", "HP LaserJet", "alive", "Network printer — often overlooked!"),
    ]
    
    # executemany() inserts multiple rows efficiently
    # The ? placeholders match the number of values in each tuple
    cursor.executemany(
        "INSERT OR IGNORE INTO targets (ip_address, hostname, os_type, status, notes) VALUES (?, ?, ?, ?, ?)",
        targets
    )
    conn.commit()
    
    print(f"[+] Inserted {len(targets)} targets into the database")
    
    # Insert some vulnerabilities
    vulns = [
        (1, "SQL Injection", "Critical", 9.8, "Login form vulnerable to SQLi", 1),
        (1, "Cross-Site Scripting (XSS)", "High", 7.5, "Reflected XSS in search parameter", 1),
        (2, "Default MySQL Credentials", "Critical", 9.1, "root:root still works", 1),
        (3, "EternalBlue (MS17-010)", "Critical", 9.8, "SMB vulnerability — remote code execution", 1),
        (3, "Null Session", "Medium", 5.3, "Anonymous SMB access allowed", 1),
        (4, "Missing Windows Patches", "High", 7.8, "Multiple CVEs unpatched", 0),
        (5, "Exposed Git Repository", "High", 7.5, ".git directory accessible", 1),
        (7, "Default Admin Password", "Critical", 9.1, "Printer admin panel: admin/admin", 1),
    ]
    
    cursor.executemany(
        "INSERT OR IGNORE INTO vulnerabilities (target_id, vuln_name, severity, cvss_score, description, exploit_available) VALUES (?, ?, ?, ?, ?, ?)",
        vulns
    )
    
    # Insert some found credentials
    creds = [
        (2, "MySQL", "root", hash_password("root"), "root", "Default credentials"),
        (3, "SMB", "admin", hash_password("Password1"), "Password1", "Brute force"),
        (7, "HTTP", "admin", hash_password("admin"), "admin", "Default credentials"),
        (1, "SSH", "deploy", hash_password("deploy123"), "deploy123", "Found in .git"),
    ]
    
    cursor.executemany(
        "INSERT OR IGNORE INTO found_credentials (target_id, service, username, password_hash, password_plain, source) VALUES (?, ?, ?, ?, ?, ?)",
        creds
    )
    
    conn.commit()
    print(f"[+] Inserted {len(vulns)} vulnerabilities")
    print(f"[+] Inserted {len(creds)} found credentials")
    print()


    # ========================================================================
    # PART 4: Querying Data — Fetching Results
    # ========================================================================
    # After executing a SELECT, you need to FETCH the results.
    # Three methods:
    #   fetchone()  — Get one row (or None if no results)
    #   fetchall()  — Get ALL rows as a list of tuples
    #   fetchmany(n) — Get n rows
    #
    # 🔍 PENTEST NOTE: fetchall() is what you use when dumping
    #    entire tables from a compromised database.
    # ========================================================================
    
    print("[PART 4] Querying Data")
    print("-" * 40)
    
    # Get all targets
    cursor.execute("SELECT id, ip_address, hostname, os_type FROM targets")
    all_targets = cursor.fetchall()
    # fetchall() returns a list of tuples:
    # [(1, '192.168.1.1', 'web-server-01', 'Ubuntu 22.04'), ...]
    
    print("[*] All discovered targets:")
    for target in all_targets:
        # target is a tuple: (id, ip_address, hostname, os_type)
        print(f"    [{target[0]}] {target[1]:15s} | {target[2]:20s} | {target[3]}")
    print()
    
    # Use row_factory for named column access (much more readable!)
    # 🔍 PENTEST NOTE: This makes your scripts much easier to maintain.
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Get critical vulnerabilities
    cursor.execute("""
        SELECT v.vuln_name, v.severity, v.cvss_score, v.description,
               t.ip_address, t.hostname
        FROM vulnerabilities v
        JOIN targets t ON v.target_id = t.id
        WHERE v.severity = 'Critical'
        ORDER BY v.cvss_score DESC
    """)
    
    critical_vulns = cursor.fetchall()
    
    print("[!] CRITICAL vulnerabilities found:")
    for vuln in critical_vulns:
        # With row_factory=sqlite3.Row, we can access columns by name!
        print(f"    🔴 {vuln['vuln_name']}")
        print(f"       Host: {vuln['ip_address']} ({vuln['hostname']})")
        print(f"       CVSS: {vuln['cvss_score']} — {vuln['description']}")
        print()


    # ========================================================================
    # PART 5: Practical Pentesting Queries
    # ========================================================================
    # Real queries you'd run during a penetration test.
    # ========================================================================
    
    print("[PART 5] Practical Pentesting Queries")
    print("-" * 40)
    
    # Query 1: Find all hosts with exploitable vulns
    cursor.execute("""
        SELECT DISTINCT t.ip_address, t.hostname
        FROM targets t
        JOIN vulnerabilities v ON t.id = v.target_id
        WHERE v.exploit_available = 1
    """)
    print("[*] Hosts with known exploits available:")
    for row in cursor.fetchall():
        print(f"    🎯 {row['ip_address']} — {row['hostname']}")
    print()
    
    # Query 2: Credential summary
    cursor.execute("""
        SELECT t.ip_address, fc.service, fc.username, fc.password_plain, fc.source
        FROM found_credentials fc
        JOIN targets t ON fc.target_id = t.id
    """)
    print("[*] All found credentials:")
    for cred in cursor.fetchall():
        print(f"    🔑 {cred['ip_address']} | {cred['service']:6s} | "
              f"{cred['username']}:{cred['password_plain']} | Source: {cred['source']}")
    print()
    
    # Query 3: Attack priority — hosts ranked by risk
    cursor.execute("""
        SELECT 
            t.ip_address,
            t.hostname,
            COUNT(v.id) AS vuln_count,
            MAX(v.cvss_score) AS highest_cvss,
            SUM(v.exploit_available) AS exploitable_count
        FROM targets t
        LEFT JOIN vulnerabilities v ON t.id = v.target_id
        GROUP BY t.id
        HAVING vuln_count > 0
        ORDER BY highest_cvss DESC, exploitable_count DESC
    """)
    print("[*] Attack Priority (highest risk first):")
    for i, host in enumerate(cursor.fetchall(), 1):
        print(f"    #{i} {host['ip_address']:15s} | {host['hostname']:20s} | "
              f"Vulns: {host['vuln_count']} | Max CVSS: {host['highest_cvss']} | "
              f"Exploitable: {host['exploitable_count']}")
    print()


    # ========================================================================
    # PART 6: Updating and Deleting Data
    # ========================================================================
    
    print("[PART 6] Updating and Deleting Data")
    print("-" * 40)
    
    # Update: Mark a vulnerability as patched
    cursor.execute("""
        UPDATE vulnerabilities 
        SET severity = 'Patched', description = description || ' [VERIFIED PATCHED]'
        WHERE vuln_name = 'Null Session' AND target_id = 3
    """)
    conn.commit()
    print("[+] Updated: Null Session on 192.168.1.3 marked as patched")
    
    # Delete: Remove a false positive
    cursor.execute("""
        DELETE FROM vulnerabilities 
        WHERE vuln_name = 'Missing Windows Patches' AND target_id = 4
    """)
    conn.commit()
    print("[+] Deleted: False positive removed for workstation-01")
    print()


    # ========================================================================
    # PART 7: Error Handling and Transactions
    # ========================================================================
    # 🔍 PENTEST NOTE: Robust error handling is what separates
    #    professional tools from amateur scripts.
    # ========================================================================
    
    print("[PART 7] Error Handling")
    print("-" * 40)
    
    # Use try/except to handle database errors gracefully
    try:
        # This will fail because we're inserting a duplicate
        cursor.execute(
            "INSERT INTO targets (ip_address, hostname) VALUES (?, ?)",
            ("192.168.1.1", "duplicate-test")
        )
        conn.commit()
    except sqlite3.IntegrityError as e:
        # IntegrityError: violation of a constraint (UNIQUE, NOT NULL, etc.)
        print(f"[!] IntegrityError caught: {e}")
        print("    This is expected — we tried to insert a duplicate!")
        conn.rollback()  # Undo the failed operation
    except sqlite3.OperationalError as e:
        # OperationalError: SQL syntax errors, table not found, etc.
        print(f"[!] OperationalError: {e}")
        conn.rollback()
    except sqlite3.Error as e:
        # Catch-all for any database error
        print(f"[!] Database error: {e}")
        conn.rollback()
    
    print()
    
    # Using 'with' statement for automatic commit/rollback
    # This is the BEST PRACTICE for database transactions
    try:
        with conn:
            # If this block completes without error → auto-commit
            # If an error occurs → auto-rollback
            conn.execute(
                "INSERT INTO targets (ip_address, hostname, os_type, status, notes) VALUES (?, ?, ?, ?, ?)",
                ("192.168.1.100", "new-host", "Unknown", "alive", "Found via ARP scan")
            )
            print("[+] New host added successfully (with auto-commit)")
    except sqlite3.Error as e:
        print(f"[!] Failed to add host: {e}")
    
    print()


    # ========================================================================
    # PART 8: Exporting Data
    # ========================================================================
    # After gathering data, you need to export it for reports.
    # ========================================================================
    
    print("[PART 8] Exporting Data")
    print("-" * 40)
    
    output_dir = os.path.join(os.path.dirname(__file__), "output")
    os.makedirs(output_dir, exist_ok=True)
    
    # Export credentials to a file
    cursor.execute("""
        SELECT t.ip_address, fc.service, fc.username, fc.password_plain
        FROM found_credentials fc
        JOIN targets t ON fc.target_id = t.id
    """)
    
    cred_file = os.path.join(output_dir, "credentials.txt")
    with open(cred_file, "w") as f:
        f.write("# Credentials Found During Pentest\n")
        f.write(f"# Generated: {datetime.now().isoformat()}\n")
        f.write("# Format: IP | Service | Username:Password\n")
        f.write("-" * 50 + "\n")
        for cred in cursor.fetchall():
            f.write(f"{cred['ip_address']} | {cred['service']} | "
                   f"{cred['username']}:{cred['password_plain']}\n")
    
    print(f"[+] Credentials exported to: {cred_file}")
    
    # Export vulnerability summary
    cursor.execute("""
        SELECT t.ip_address, t.hostname, v.vuln_name, v.severity, v.cvss_score
        FROM vulnerabilities v
        JOIN targets t ON v.target_id = t.id
        WHERE v.severity != 'Patched'
        ORDER BY v.cvss_score DESC
    """)
    
    vuln_file = os.path.join(output_dir, "vulnerabilities.csv")
    with open(vuln_file, "w") as f:
        f.write("IP Address,Hostname,Vulnerability,Severity,CVSS Score\n")
        for vuln in cursor.fetchall():
            f.write(f"{vuln['ip_address']},{vuln['hostname']},"
                   f"{vuln['vuln_name']},{vuln['severity']},{vuln['cvss_score']}\n")
    
    print(f"[+] Vulnerabilities exported to: {vuln_file}")
    print()

    
    # ========================================================================
    # CLEANUP
    # ========================================================================
    # Always close the connection when you're done!
    conn.close()
    print("[+] Database connection closed.")
    print()
    print("=" * 60)
    print("  ✅ Python + SQLite3 Lab Complete!")
    print("=" * 60)


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def hash_password(password):
    """
    Hash a password using SHA-256.
    
    ⚠️ NOTE: SHA-256 is NOT ideal for passwords (use bcrypt in production).
    We use SHA-256 here for simplicity. In Module 5, we'll use proper hashing.
    
    🔍 PENTEST NOTE: Understanding hashing is crucial because:
       - You'll encounter hashed passwords in databases
       - You need to know which algorithm was used to crack them
       - MD5 and SHA-1 are WEAK — SHA-256 is better but still not ideal for passwords
       - bcrypt, scrypt, and Argon2 are designed for password hashing
    """
    # encode() converts the string to bytes (hash functions need bytes)
    # hexdigest() returns the hash as a hexadecimal string
    return hashlib.sha256(password.encode()).hexdigest()


def generate_session_token():
    """
    Generate a cryptographically secure session token.
    
    🔍 PENTEST NOTE: Compare this to the WEAK tokens in our vulnerable app.
    secrets.token_hex() uses the OS's cryptographic random number generator.
    This is MUCH harder to predict than simple random strings.
    """
    return secrets.token_hex(32)  # 32 bytes = 64 hex characters


# ============================================================================
# ENTRY POINT
# ============================================================================
# This is a Python convention: only run main() if the script is executed
# directly (not imported as a module).
if __name__ == "__main__":
    main()


# ============================================================================
# 📝 EXERCISES FOR STUDENTS:
# ============================================================================
#
# 1. Add a new table called "ports" that tracks open ports for each target.
#    Columns: id, target_id, port_number, service_name, version, state
#    Insert some sample data and write a query that shows all open ports
#    for a specific target.
#
# 2. Write a function called `add_target(conn, ip, hostname, os_type)` 
#    that safely adds a new target to the database.
#    It should check if the IP already exists before inserting.
#
# 3. Write a function that generates a text-based report showing:
#    - Total targets discovered
#    - Vulnerabilities by severity (Critical: X, High: X, etc.)
#    - Total credentials found
#    - Top 3 most vulnerable hosts
#
# 4. Modify the credential export to also include the hash of each password.
#    Format: username:password:sha256hash
#
# 5. CHALLENGE: Write a function that takes an nmap XML output file
#    and automatically populates the targets and ports tables.
#    (Research Python's xml.etree.ElementTree module)
# ============================================================================
