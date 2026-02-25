#!/usr/bin/env python3
"""
============================================================================
MODULE 4, LAB 12: Credential Dumper & Password Analyzer
============================================================================

🎯 OBJECTIVE: Extract credentials from a compromised database, hash/crack
              passwords, and analyze password patterns.

💡 WHY THIS MATTERS:
   - After gaining database access, credential extraction is priority #1
   - Cracked passwords can be used for lateral movement
   - Password reuse means one breach can cascade to many systems
   - Password analysis helps write better pentest reports

📝 HOW TO RUN:
   python3 12_credential_dumper.py

============================================================================
"""

import sqlite3
import hashlib
import os
import re
import string
from collections import Counter
from datetime import datetime


# ============================================================================
# COMMON PASSWORD LIST (subset of rockyou.txt)
# ============================================================================
# 🔍 PENTEST NOTE: In real engagements, you'd use full wordlists:
#    - /usr/share/wordlists/rockyou.txt  (14+ million passwords)
#    - SecLists on GitHub (multiple themed lists)
#    - Custom wordlists built from OSINT on the target
# ============================================================================

COMMON_PASSWORDS = [
    "123456", "password", "password123", "admin", "admin123",
    "letmein", "qwerty", "qwerty123", "abc123", "monkey",
    "monkey123", "dragon", "master", "iloveyou", "trustno1",
    "sunshine", "football", "shadow", "welcome1", "login",
    "passw0rd", "hello", "charlie", "root", "toor",
    "test", "guest", "access", "server", "deploy123",
    "P@ssw0rd!2024", "su_P3r$ecr3t!", "web!master", "mysql@root",
    "ftp_anonymous", "backup2024", "svc_P@ss!", "m0n1t0r",
    "alice_pass", "Ch@rlie99",
]


def main():
    print("""
╔══════════════════════════════════════════════════════╗
║       🔑 Credential Dumper & Password Analyzer       ║
╚══════════════════════════════════════════════════════╝
    """)

    # Locate the vulnerable app database
    script_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(script_dir, "..", "Module 3 — Vulnerable Application", "vulnerable_app.db")
    
    if not os.path.exists(db_path):
        print("[-] Database not found! Run 09_setup_vulnerable_db.py first.")
        return

    print(f"[+] Target database: {db_path}")
    print()

    # ========================================================================
    # PHASE 1: Database Enumeration
    # ========================================================================
    # Before dumping data, enumerate the database structure.
    # 🔍 PENTEST NOTE: Always enumerate first to understand what's available.
    # ========================================================================

    print("=" * 60)
    print("  PHASE 1: Database Enumeration")
    print("=" * 60)

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Get all table names from SQLite's internal metadata
    # sqlite_master is a special table that stores the schema
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
    tables = [row[0] for row in cursor.fetchall()]
    
    print(f"\n[+] Tables found: {len(tables)}")
    for table in tables:
        # Count rows in each table
        cursor.execute(f"SELECT COUNT(*) FROM [{table}]")
        count = cursor.fetchone()[0]
        
        # Get column names
        cursor.execute(f"PRAGMA table_info([{table}])")
        columns = [col[1] for col in cursor.fetchall()]
        
        print(f"    📋 {table} ({count} rows)")
        print(f"       Columns: {', '.join(columns)}")
    
    print()

    # ========================================================================
    # PHASE 2: Credential Extraction
    # ========================================================================
    # Extract all user credentials from the database.
    # ========================================================================

    print("=" * 60)
    print("  PHASE 2: Credential Extraction")
    print("=" * 60)

    cursor.execute("SELECT id, username, password, email, role FROM users")
    users = cursor.fetchall()

    print(f"\n[+] Extracted {len(users)} user credentials:\n")
    print(f"    {'ID':<4} {'Username':<15} {'Password':<20} {'Email':<30} {'Role'}")
    print(f"    {'─'*4} {'─'*15} {'─'*20} {'─'*30} {'─'*10}")
    
    credentials = []
    for user in users:
        uid, username, password, email, role = user
        credentials.append({
            "id": uid,
            "username": username, 
            "password": password,
            "email": email,
            "role": role
        })
        
        flag = " ⭐" if role in ("admin", "superadmin", "manager") else ""
        print(f"    {uid:<4} {username:<15} {password:<20} {email:<30} {role}{flag}")

    print()

    # ========================================================================
    # PHASE 3: Secret Data Extraction
    # ========================================================================

    print("=" * 60)
    print("  PHASE 3: Secret Data Extraction")
    print("=" * 60)

    cursor.execute("SELECT data_type, data_value, owner, classification FROM secret_data")
    secrets = cursor.fetchall()

    print(f"\n[+] Extracted {len(secrets)} secrets:\n")
    for data_type, data_value, owner, classification in secrets:
        class_icon = {
            "top-secret": "🔴",
            "confidential": "🟠",
            "pii": "🟡",
            "pci": "🔵"
        }.get(classification, "⚪")
        print(f"    {class_icon} [{classification.upper():>12}] {data_type}: {data_value}")

    print()

    # ========================================================================
    # PHASE 4: Password Analysis
    # ========================================================================
    # Analyze the extracted passwords for security weaknesses.
    # This information goes into the pentest report.
    # ========================================================================

    print("=" * 60)
    print("  PHASE 4: Password Security Analysis")
    print("=" * 60)

    analyze_passwords(credentials)

    # ========================================================================
    # PHASE 5: Password Hashing Demo
    # ========================================================================
    # Demonstrate different hashing algorithms and why some are weak.
    # ========================================================================

    print("=" * 60)
    print("  PHASE 5: Password Hashing & Cracking Demo")
    print("=" * 60)

    hash_and_crack_demo(credentials)

    # ========================================================================
    # PHASE 6: Export Results
    # ========================================================================

    print("=" * 60)
    print("  PHASE 6: Exporting Results")
    print("=" * 60)

    output_dir = os.path.join(script_dir, "loot")
    os.makedirs(output_dir, exist_ok=True)
    export_results(credentials, secrets, output_dir)

    conn.close()

    print("\n" + "=" * 60)
    print("  ✅ Credential Dump & Analysis Complete!")
    print("=" * 60)


def analyze_passwords(credentials):
    """
    Analyze extracted passwords for common weaknesses.
    
    🔍 PENTEST NOTE: This analysis is what goes into the "Password Policy"
       section of your penetration test report. Clients need to see
       concrete evidence of weak passwords.
    """
    
    print("\n[*] Analyzing password security...\n")
    
    passwords = [c["password"] for c in credentials]
    total = len(passwords)
    
    # ---- Length Analysis ----
    lengths = [len(p) for p in passwords]
    very_short  = sum(1 for l in lengths if l < 6)
    short       = sum(1 for l in lengths if 6 <= l < 8)
    adequate    = sum(1 for l in lengths if 8 <= l < 12)
    strong_len  = sum(1 for l in lengths if l >= 12)
    
    print(f"  📏 Password Length Analysis:")
    print(f"    Very Short (< 6 chars):    {very_short}/{total} ({very_short*100//total}%)")
    print(f"    Short (6-7 chars):          {short}/{total} ({short*100//total}%)")
    print(f"    Adequate (8-11 chars):      {adequate}/{total} ({adequate*100//total}%)")
    print(f"    Strong (12+ chars):         {strong_len}/{total} ({strong_len*100//total}%)")
    print(f"    Average length:             {sum(lengths)/total:.1f} characters")
    print(f"    Shortest:                   {min(lengths)} characters")
    print(f"    Longest:                    {max(lengths)} characters")
    print()
    
    # ---- Complexity Analysis ----
    has_upper   = sum(1 for p in passwords if re.search(r"[A-Z]", p))
    has_lower   = sum(1 for p in passwords if re.search(r"[a-z]", p))
    has_digit   = sum(1 for p in passwords if re.search(r"\d", p))
    has_special = sum(1 for p in passwords if re.search(r"[!@#$%^&*(),.?\":{}|<>]", p))
    alpha_only  = sum(1 for p in passwords if p.isalpha())
    
    print(f"  🔤 Complexity Analysis:")
    print(f"    Has uppercase:   {has_upper}/{total} ({has_upper*100//total}%)")
    print(f"    Has lowercase:   {has_lower}/{total} ({has_lower*100//total}%)")
    print(f"    Has numbers:     {has_digit}/{total} ({has_digit*100//total}%)")
    print(f"    Has special:     {has_special}/{total} ({has_special*100//total}%)")
    print(f"    Letters only:    {alpha_only}/{total} ({alpha_only*100//total}%)")
    print()
    
    # ---- Common Password Check ----
    common_count = sum(1 for p in passwords if p.lower() in [cp.lower() for cp in COMMON_PASSWORDS])
    
    print(f"  📋 Common Password Check:")
    print(f"    Found in common lists: {common_count}/{total} ({common_count*100//total}%)")
    
    for cred in credentials:
        if cred["password"].lower() in [cp.lower() for cp in COMMON_PASSWORDS]:
            print(f"    ⚠️  {cred['username']}: '{cred['password']}' is a common password")
    print()
    
    # ---- Password Reuse ----
    pw_counter = Counter(passwords)
    reused = {pw: count for pw, count in pw_counter.items() if count > 1}
    
    print(f"  🔄 Password Reuse:")
    if reused:
        for pw, count in reused.items():
            users = [c["username"] for c in credentials if c["password"] == pw]
            print(f"    ⚠️  '{pw}' reused by {count} accounts: {', '.join(users)}")
    else:
        print(f"    ✓ No password reuse detected")
    print()
    
    # ---- Pattern Detection ----
    print(f"  🔍 Pattern Detection:")
    
    # Check for username == password
    for cred in credentials:
        if cred["password"].lower() == cred["username"].lower():
            print(f"    ⚠️  {cred['username']}: password equals username!")
    
    # Check for keyboard patterns
    keyboard_patterns = ["qwerty", "asdf", "zxcv", "1234", "abcd"]
    for cred in credentials:
        for pattern in keyboard_patterns:
            if pattern in cred["password"].lower():
                print(f"    ⚠️  {cred['username']}: contains keyboard pattern '{pattern}'")
    
    # Check for year patterns
    for cred in credentials:
        year_match = re.search(r"20[12]\d", cred["password"])
        if year_match:
            print(f"    ⚠️  {cred['username']}: contains year '{year_match.group()}'")
    
    print()
    
    # ---- Overall Score ----
    issues = 0
    if very_short > 0: issues += 2
    if short > 0: issues += 1
    if common_count > total * 0.3: issues += 2
    if alpha_only > total * 0.3: issues += 1
    if has_special < total * 0.3: issues += 1
    if reused: issues += 1
    
    if issues >= 5:
        overall = "🔴 CRITICAL — Password policy is severely lacking"
    elif issues >= 3:
        overall = "🟠 HIGH — Significant password weaknesses found"
    elif issues >= 1:
        overall = "🟡 MEDIUM — Some improvements needed"
    else:
        overall = "🟢 LOW — Password policy appears reasonable"
    
    print(f"  📊 Overall Password Security Rating: {overall}")
    print()


def hash_and_crack_demo(credentials):
    """
    Demonstrate password hashing and dictionary attack cracking.
    
    🔍 PENTEST NOTE: When you find hashed passwords, you need to:
       1. Identify the hash algorithm (MD5, SHA-1, SHA-256, bcrypt, etc.)
       2. Attempt to crack them using wordlists or rainbow tables
       3. Tools: hashcat, john the ripper, or custom scripts like this
    """
    
    print("\n[*] Hashing & Cracking Demonstration\n")
    
    # Show how the same password looks under different algorithms
    sample_pass = "admin123"
    
    print(f"  Password: '{sample_pass}' hashed with different algorithms:")
    print(f"    MD5:      {hashlib.md5(sample_pass.encode()).hexdigest()}")
    print(f"    SHA-1:    {hashlib.sha1(sample_pass.encode()).hexdigest()}")
    print(f"    SHA-256:  {hashlib.sha256(sample_pass.encode()).hexdigest()}")
    print(f"    SHA-512:  {hashlib.sha512(sample_pass.encode()).hexdigest()[:64]}...")
    print()
    
    # 🔍 PENTEST NOTE: Notice how each algorithm produces a different length:
    #    MD5:     32 hex chars (128 bits)  — WEAK, easily cracked
    #    SHA-1:   40 hex chars (160 bits)  — WEAK, collisions found
    #    SHA-256: 64 hex chars (256 bits)  — Better, but too fast for passwords
    #    bcrypt:  60 chars with salt        — BEST for passwords (slow by design)
    
    # ---- Dictionary Attack Simulation ----
    print("[*] Simulating dictionary attack...\n")
    
    # First, create hashes of all passwords (simulating finding hashed passwords)
    hashed_credentials = []
    for cred in credentials:
        md5_hash = hashlib.md5(cred["password"].encode()).hexdigest()
        sha256_hash = hashlib.sha256(cred["password"].encode()).hexdigest()
        hashed_credentials.append({
            **cred,
            "md5": md5_hash,
            "sha256": sha256_hash
        })
    
    # Now crack them using our wordlist
    cracked = 0
    total = len(hashed_credentials)
    
    # Pre-compute hashes for our wordlist (optimization!)
    # 🔍 PENTEST NOTE: This is how rainbow tables work — pre-computed hashes
    #    allow instant lookups instead of computing each hash.
    wordlist_md5 = {}
    wordlist_sha256 = {}
    for word in COMMON_PASSWORDS:
        wordlist_md5[hashlib.md5(word.encode()).hexdigest()] = word
        wordlist_sha256[hashlib.sha256(word.encode()).hexdigest()] = word
    
    print(f"  Wordlist size: {len(COMMON_PASSWORDS)} passwords")
    print(f"  Targets:       {total} hashes")
    print(f"  Algorithms:    MD5, SHA-256")
    print()
    
    for hcred in hashed_credentials:
        # Try MD5 lookup
        if hcred["md5"] in wordlist_md5:
            cracked += 1
            print(f"    ✅ CRACKED [{cracked}/{total}] {hcred['username']}: "
                  f"{hcred['md5'][:16]}... → '{wordlist_md5[hcred['md5']]}'")
        else:
            print(f"    ❌ FAILED  {hcred['username']}: {hcred['md5'][:16]}... — not in wordlist")
    
    print(f"\n  📊 Crack Rate: {cracked}/{total} ({cracked*100//total}%)")
    
    if cracked > total * 0.5:
        print(f"  🔴 Over 50% of passwords cracked with a small wordlist!")
        print(f"     A real attacker with rockyou.txt would crack even more.")
    print()


def export_results(credentials, secrets, output_dir):
    """Export all extracted data to files."""
    
    # Export credentials in different formats
    
    # Format 1: username:password
    cred_file = os.path.join(output_dir, "credentials.txt")
    with open(cred_file, "w") as f:
        f.write(f"# Credential Dump — {datetime.now().isoformat()}\n")
        for c in credentials:
            f.write(f"{c['username']}:{c['password']}\n")
    print(f"\n[+] Credentials saved to: {cred_file}")
    
    # Format 2: Full details (for the report)
    report_file = os.path.join(output_dir, "credential_report.txt")
    with open(report_file, "w") as f:
        f.write("=" * 60 + "\n")
        f.write("  PENETRATION TEST — Credential Dump Report\n")
        f.write(f"  Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 60 + "\n\n")
        
        f.write("EXTRACTED CREDENTIALS:\n")
        f.write(f"{'Username':<15} {'Password':<20} {'Role':<12} {'Email'}\n")
        f.write("-" * 70 + "\n")
        for c in credentials:
            f.write(f"{c['username']:<15} {c['password']:<20} {c['role']:<12} {c['email']}\n")
        
        f.write("\n\nEXTRACTED SECRETS:\n")
        f.write("-" * 70 + "\n")
        for data_type, data_value, owner, classification in secrets:
            f.write(f"[{classification.upper()}] {data_type}: {data_value}\n")
    
    print(f"[+] Full report saved to: {report_file}")
    
    # Format 3: Hash file (for offline cracking with hashcat/john)
    hash_file = os.path.join(output_dir, "hashes.txt")
    with open(hash_file, "w") as f:
        f.write("# Format: username:md5_hash:sha256_hash\n")
        for c in credentials:
            md5 = hashlib.md5(c["password"].encode()).hexdigest()
            sha256 = hashlib.sha256(c["password"].encode()).hexdigest()
            f.write(f"{c['username']}:{md5}:{sha256}\n")
    
    print(f"[+] Hashes saved to: {hash_file}")
    print(f"\n[*] All loot saved to: {output_dir}/")


if __name__ == "__main__":
    main()
