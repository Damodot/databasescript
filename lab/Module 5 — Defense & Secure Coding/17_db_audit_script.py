#!/usr/bin/env python3
"""
============================================================================
MODULE 5, LAB 17: Database Security Audit Script
============================================================================

🎯 OBJECTIVE: Build a tool that audits a SQLite database for security issues.
              This is what AppSec engineers and pentesters use during
              database security assessments.

💡 WHY THIS MATTERS:
   - Databases often contain plaintext passwords, excessive privileges,
     sensitive data, and misconfigurations
   - This is a REAL tool you'd use in a pentest or security review
   - PCI-DSS, HIPAA, SOC2 all require database security reviews

💡 WHAT THIS SCRIPT CHECKS:
   1. Database structure and schema
   2. Plaintext or weak password storage
   3. Sensitive data exposure (SSN, credit cards, API keys)
   4. User privilege analysis
   5. Encryption and hashing assessment
   6. Data retention concerns
   7. Configuration issues
   8. Generates a full audit report

📝 USAGE:
   python3 17_db_audit_script.py                   # Audit default lab DB
   python3 17_db_audit_script.py /path/to/db.sqlite # Audit specific DB

============================================================================
"""

import sqlite3
import re
import os
import sys
import hashlib
from datetime import datetime
from collections import Counter


# ============================================================================
# AUDIT CONFIGURATION
# ============================================================================

# Patterns that indicate sensitive data stored insecurely
SENSITIVE_COLUMN_NAMES = [
    'password', 'passwd', 'pwd', 'pass', 'secret',
    'ssn', 'social_security', 'sin',
    'credit_card', 'card_number', 'cc_number', 'cvv', 'ccv',
    'api_key', 'api_secret', 'token', 'auth_token',
    'private_key', 'encryption_key',
    'pin', 'security_answer',
]

# Regex patterns for sensitive data values
SENSITIVE_DATA_PATTERNS = {
    'SSN':              r'\b\d{3}-\d{2}-\d{4}\b',
    'Credit Card':      r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',
    'Email':            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
    'API Key':          r'\b(sk|pk|api|key)[_-][a-zA-Z0-9]{20,}\b',
    'AWS Key':          r'\bAKIA[0-9A-Z]{16}\b',
    'Private Key':      r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
    'Bearer Token':     r'Bearer [a-zA-Z0-9\-._~+/]+=*',
    'IP Address':       r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
    'Hash (MD5)':       r'\b[a-fA-F0-9]{32}\b',
    'Hash (SHA256)':    r'\b[a-fA-F0-9]{64}\b',
}

# Known weak/common passwords
COMMON_PASSWORDS = [
    'password', 'password123', '123456', '12345678', 'admin',
    'admin123', 'root', 'toor', 'qwerty', 'letmein', 'welcome',
    'monkey', 'dragon', 'master', 'login', 'abc123', 'passw0rd',
    'iloveyou', 'sunshine', 'princess', 'football', 'shadow',
    'superman', 'trustno1', 'hunter2', 'changeme', 'default',
]


# ============================================================================
# AUDIT ENGINE CLASS
# ============================================================================

class DatabaseAuditor:
    """
    Comprehensive database security auditor.
    
    🔍 PENTEST WORKFLOW:
       1. Get access to the database (file or connection string)
       2. Enumerate the schema (tables, columns, types)
       3. Look for sensitive data
       4. Analyze password storage
       5. Check privileges and access controls
       6. Generate findings report
    """

    def __init__(self, db_path):
        """Initialize the auditor with a database path."""
        self.db_path = db_path
        self.findings = []          # List of security findings
        self.stats = {              # Statistics
            'tables': 0,
            'total_rows': 0,
            'sensitive_columns': 0,
            'plaintext_passwords': 0,
            'weak_passwords': 0,
            'sensitive_data_found': 0,
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0,
        }
        
        # Connect to the database
        if not os.path.exists(db_path):
            print(f"[!] Database not found: {db_path}")
            sys.exit(1)
        
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        print(f"[+] Connected to: {db_path}")
        print(f"    File size: {os.path.getsize(db_path):,} bytes")

    def add_finding(self, severity, category, title, details, evidence=""):
        """
        Record a security finding.
        
        Severity levels: CRITICAL, HIGH, MEDIUM, LOW, INFO
        """
        finding = {
            'id': len(self.findings) + 1,
            'severity': severity,
            'category': category,
            'title': title,
            'details': details,
            'evidence': evidence,
            'timestamp': datetime.now().isoformat(),
        }
        self.findings.append(finding)
        self.stats[severity.lower()] += 1
        
        # Color-coded severity for terminal output
        colors = {
            'CRITICAL': '\033[91m',  # Red
            'HIGH':     '\033[93m',  # Yellow
            'MEDIUM':   '\033[33m',  # Orange-ish
            'LOW':      '\033[36m',  # Cyan
            'INFO':     '\033[37m',  # White
        }
        reset = '\033[0m'
        color = colors.get(severity, '')
        print(f"  {color}[{severity}]{reset} {title}")

    # ================================================================
    # AUDIT 1: Schema Enumeration
    # ================================================================

    def audit_schema(self):
        """
        Enumerate all tables, columns, and their types.
        
        🔍 PENTEST STEP: "Know thy target."
        Understanding the schema tells you what data exists.
        """
        print(f"\n{'═' * 60}")
        print(f"  📊 PHASE 1: Schema Enumeration")
        print(f"{'═' * 60}")

        cursor = self.conn.cursor()
        
        # Get all tables
        tables = cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        
        self.stats['tables'] = len(tables)
        print(f"\n  Found {len(tables)} tables:")
        
        for table in tables:
            table_name = table['name']
            
            # Get column info
            columns = cursor.execute(f"PRAGMA table_info({table_name})").fetchall()
            
            # Get row count
            row_count = cursor.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()[0]
            self.stats['total_rows'] += row_count
            
            print(f"\n  📋 {table_name} ({row_count} rows)")
            
            for col in columns:
                col_name = col['name'].lower()
                col_type = col['type']
                nullable = "NULL" if not col['notnull'] else "NOT NULL"
                pk = " [PK]" if col['pk'] else ""
                
                # Flag suspicious columns
                flag = ""
                for sensitive in SENSITIVE_COLUMN_NAMES:
                    if sensitive in col_name:
                        flag = " ⚠️  SENSITIVE"
                        self.stats['sensitive_columns'] += 1
                        break
                
                print(f"    ├── {col['name']:<25} {col_type:<15} {nullable}{pk}{flag}")
        
        # Check for indices (or lack thereof)
        indices = cursor.execute(
            "SELECT name, tbl_name FROM sqlite_master WHERE type='index'"
        ).fetchall()
        
        if len(indices) == 0:
            self.add_finding("LOW", "Configuration",
                "No database indices found",
                "Missing indices may indicate poor database design and can affect "
                "query performance, potentially enabling timing-based attacks.")
        else:
            print(f"\n  Found {len(indices)} indices:")
            for idx in indices:
                print(f"    └── {idx['name']} on {idx['tbl_name']}")

    # ================================================================
    # AUDIT 2: Password Storage Analysis
    # ================================================================

    def audit_passwords(self):
        """
        Check how passwords are stored.
        
        🔍 CRITICAL CHECK: Are passwords stored in plaintext?
        
        What to look for:
          - Plaintext passwords (worst case)
          - Unsalted hashes (can be cracked with rainbow tables)
          - MD5 or SHA-1 (too fast, easily brute-forced)
          - bcrypt/argon2/PBKDF2 with salt (proper)
        """
        print(f"\n{'═' * 60}")
        print(f"  🔑 PHASE 2: Password Storage Analysis")
        print(f"{'═' * 60}")

        cursor = self.conn.cursor()
        tables = cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()

        for table in tables:
            table_name = table['name']
            columns = cursor.execute(f"PRAGMA table_info({table_name})").fetchall()
            
            # Find password-like columns
            pw_columns = [
                col['name'] for col in columns
                if any(kw in col['name'].lower() for kw in ['password', 'passwd', 'pwd', 'pass'])
            ]
            
            for pw_col in pw_columns:
                print(f"\n  Analyzing {table_name}.{pw_col}:")
                
                # Get all password values
                rows = cursor.execute(
                    f"SELECT {pw_col} FROM {table_name} WHERE {pw_col} IS NOT NULL"
                ).fetchall()
                
                plaintext_count = 0
                hashed_count = 0
                weak_count = 0
                hash_types = Counter()
                
                for row in rows:
                    pw = str(row[0])
                    
                    # Check if it looks like a hash
                    if self._is_hash(pw):
                        hashed_count += 1
                        hash_type = self._identify_hash(pw)
                        hash_types[hash_type] += 1
                    else:
                        plaintext_count += 1
                        self.stats['plaintext_passwords'] += 1
                        
                        # Check if it's a common password
                        if pw.lower() in COMMON_PASSWORDS:
                            weak_count += 1
                            self.stats['weak_passwords'] += 1
                
                # Report findings
                if plaintext_count > 0:
                    self.add_finding("CRITICAL", "Password Storage",
                        f"Plaintext passwords in {table_name}.{pw_col}",
                        f"Found {plaintext_count} passwords stored in plaintext. "
                        f"Passwords must ALWAYS be hashed with a strong algorithm "
                        f"(bcrypt, argon2, or PBKDF2) with a unique random salt.",
                        f"Plaintext passwords: {plaintext_count}, Weak/common: {weak_count}")
                
                if hashed_count > 0:
                    for hash_type, count in hash_types.items():
                        if hash_type in ['MD5', 'SHA-1']:
                            self.add_finding("HIGH", "Password Storage",
                                f"Weak hash algorithm ({hash_type}) in {table_name}.{pw_col}",
                                f"Found {count} passwords hashed with {hash_type}. "
                                f"This is too fast and can be brute-forced. "
                                f"Use bcrypt, argon2, or PBKDF2 instead.")
                        elif hash_type == 'SHA-256':
                            self.add_finding("MEDIUM", "Password Storage",
                                f"SHA-256 without apparent salt in {table_name}.{pw_col}",
                                f"Found {count} passwords using SHA-256. "
                                f"While better than MD5, plain SHA-256 without salt "
                                f"is still vulnerable to rainbow tables.")
                        else:
                            self.add_finding("INFO", "Password Storage",
                                f"{hash_type} hashing detected in {table_name}.{pw_col}",
                                f"Found {count} passwords using {hash_type}.")

    def _is_hash(self, value):
        """Check if a value looks like a hash."""
        # Check for common hash formats
        if re.match(r'^[a-fA-F0-9]{32}$', value):     return True  # MD5
        if re.match(r'^[a-fA-F0-9]{40}$', value):     return True  # SHA-1
        if re.match(r'^[a-fA-F0-9]{64}$', value):     return True  # SHA-256
        if re.match(r'^\$2[aby]\$\d+\$.{53}$', value): return True # bcrypt
        if value.count(':') == 1:                       return True  # salt:hash
        return False

    def _identify_hash(self, value):
        """Identify the hash algorithm."""
        if re.match(r'^[a-fA-F0-9]{32}$', value):      return 'MD5'
        if re.match(r'^[a-fA-F0-9]{40}$', value):      return 'SHA-1'
        if re.match(r'^[a-fA-F0-9]{64}$', value):      return 'SHA-256'
        if re.match(r'^\$2[aby]\$', value):             return 'bcrypt'
        if value.count(':') == 1:                        return 'Salted Hash'
        return 'Unknown'

    # ================================================================
    # AUDIT 3: Sensitive Data Exposure
    # ================================================================

    def audit_sensitive_data(self):
        """
        Scan all data for sensitive information.
        
        🔍 PENTEST STEP: After finding the schema, search for:
           - Credit card numbers (PCI-DSS violation)
           - SSNs (privacy violation)
           - API keys and secrets
           - Personal data (GDPR concerns)
        """
        print(f"\n{'═' * 60}")
        print(f"  🔍 PHASE 3: Sensitive Data Exposure Scan")
        print(f"{'═' * 60}")

        cursor = self.conn.cursor()
        tables = cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()

        for table in tables:
            table_name = table['name']
            columns = cursor.execute(f"PRAGMA table_info({table_name})").fetchall()
            
            for col in columns:
                col_name = col['name']
                
                # Check column name for sensitivity
                is_sensitive_name = any(
                    s in col_name.lower() for s in SENSITIVE_COLUMN_NAMES
                )
                
                # Get all values in this column
                try:
                    rows = cursor.execute(
                        f"SELECT DISTINCT {col_name} FROM {table_name} WHERE {col_name} IS NOT NULL LIMIT 1000"
                    ).fetchall()
                except Exception:
                    continue
                
                for row in rows:
                    value = str(row[0])
                    
                    # Scan value against sensitive patterns
                    for pattern_name, pattern in SENSITIVE_DATA_PATTERNS.items():
                        if re.search(pattern, value):
                            self.stats['sensitive_data_found'] += 1
                            
                            # Mask the sensitive data in evidence
                            masked = value[:4] + "****" + value[-4:] if len(value) > 8 else "****"
                            
                            severity = "HIGH"
                            if pattern_name in ['Credit Card', 'SSN', 'Private Key', 'AWS Key']:
                                severity = "CRITICAL"
                            elif pattern_name in ['API Key', 'Bearer Token']:
                                severity = "HIGH"
                            
                            self.add_finding(severity, "Data Exposure",
                                f"{pattern_name} found in {table_name}.{col_name}",
                                f"Sensitive data ({pattern_name}) found stored in the database. "
                                f"This data should be encrypted at rest.",
                                f"Sample (masked): {masked}")
                            break  # One finding per cell is enough

    # ================================================================
    # AUDIT 4: User & Privilege Analysis
    # ================================================================

    def audit_users_and_roles(self):
        """
        Analyze user accounts and privileges.
        
        🔍 CHECK FOR:
           - Admin accounts with weak credentials
           - Excessive admin/superuser accounts
           - Default accounts
           - Inactive accounts that should be deactivated
        """
        print(f"\n{'═' * 60}")
        print(f"  👥 PHASE 4: User & Privilege Analysis")
        print(f"{'═' * 60}")

        cursor = self.conn.cursor()
        
        # Look for user-like tables
        tables = cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        
        for table in tables:
            table_name = table['name']
            columns = cursor.execute(f"PRAGMA table_info({table_name})").fetchall()
            col_names = [c['name'].lower() for c in columns]
            
            # Check if this looks like a users table
            has_username = any('user' in c for c in col_names)
            has_role = any(c in col_names for c in ['role', 'is_admin', 'privilege', 'access_level'])
            
            if not has_username:
                continue
            
            print(f"\n  Analyzing user table: {table_name}")
            
            # Get role column name
            role_col = None
            for c in columns:
                if c['name'].lower() in ['role', 'is_admin', 'privilege', 'access_level']:
                    role_col = c['name']
                    break
            
            if role_col:
                # Count users by role
                roles = cursor.execute(
                    f"SELECT {role_col}, COUNT(*) as cnt FROM {table_name} GROUP BY {role_col}"
                ).fetchall()
                
                print(f"  User roles:")
                total_users = 0
                admin_count = 0
                for role in roles:
                    role_name = str(role[0])
                    count = role[1]
                    total_users += count
                    
                    if 'admin' in role_name.lower() or 'super' in role_name.lower():
                        admin_count += count
                    
                    print(f"    └── {role_name}: {count} users")
                
                # Check admin ratio
                if total_users > 0 and admin_count > 0:
                    admin_pct = (admin_count / total_users) * 100
                    if admin_pct > 20:
                        self.add_finding("MEDIUM", "Access Control",
                            f"High admin ratio in {table_name}",
                            f"{admin_count}/{total_users} users ({admin_pct:.0f}%) have admin privileges. "
                            f"Follow the principle of least privilege.")
            
            # Check for default/test accounts
            username_col = None
            for c in columns:
                if 'user' in c['name'].lower() and 'id' not in c['name'].lower():
                    username_col = c['name']
                    break
            
            if username_col:
                default_accounts = ['admin', 'root', 'test', 'user', 'demo',
                                    'guest', 'default', 'administrator']
                
                for default in default_accounts:
                    found = cursor.execute(
                        f"SELECT * FROM {table_name} WHERE LOWER({username_col}) = ?",
                        (default,)
                    ).fetchone()
                    
                    if found:
                        self.add_finding("MEDIUM", "Access Control",
                            f"Default account '{default}' exists in {table_name}",
                            f"Default accounts should be renamed or disabled in production.")

    # ================================================================
    # AUDIT 5: Configuration Check
    # ================================================================

    def audit_configuration(self):
        """
        Check SQLite configuration for security issues.
        """
        print(f"\n{'═' * 60}")
        print(f"  ⚙️  PHASE 5: Configuration Check")
        print(f"{'═' * 60}")

        cursor = self.conn.cursor()
        
        # Check PRAGMA settings
        checks = {
            'journal_mode':   "WAL or DELETE recommended",
            'secure_delete':  "Should be ON for sensitive data",
            'foreign_keys':   "Should be ON for data integrity",
            'auto_vacuum':    "FULL recommended for security",
        }
        
        for pragma, recommendation in checks.items():
            result = cursor.execute(f"PRAGMA {pragma}").fetchone()
            value = result[0] if result else "N/A"
            print(f"  {pragma}: {value} ({recommendation})")
            
            if pragma == 'secure_delete' and str(value) == '0':
                self.add_finding("LOW", "Configuration",
                    "secure_delete is OFF",
                    "Deleted data can be recovered with forensic tools. "
                    "Enable PRAGMA secure_delete = ON for sensitive databases.")
            
            if pragma == 'foreign_keys' and str(value) == '0':
                self.add_finding("LOW", "Configuration",
                    "Foreign keys enforcement is OFF",
                    "Foreign key constraints prevent orphaned records and maintain "
                    "referential integrity.")

        # Check file permissions
        file_perms = oct(os.stat(self.db_path).st_mode)[-3:]
        print(f"\n  File permissions: {file_perms}")
        
        if file_perms in ['777', '776', '766', '666']:
            self.add_finding("HIGH", "Configuration",
                "Database file has excessive permissions",
                f"File permissions are {file_perms}. Database files should be "
                f"readable only by the application user (recommended: 600 or 640).",
                f"Current: {file_perms}")

    # ================================================================
    # GENERATE REPORT
    # ================================================================

    def generate_report(self, output_file=None):
        """Generate the complete audit report."""
        print(f"\n{'═' * 70}")
        print(f"  📋 DATABASE SECURITY AUDIT REPORT")
        print(f"{'═' * 70}")
        
        report = []
        report.append("=" * 70)
        report.append("  DATABASE SECURITY AUDIT REPORT")
        report.append("=" * 70)
        report.append(f"  Date:     {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"  Target:   {self.db_path}")
        report.append(f"  Size:     {os.path.getsize(self.db_path):,} bytes")
        report.append(f"  Tables:   {self.stats['tables']}")
        report.append(f"  Rows:     {self.stats['total_rows']:,}")
        report.append("")
        
        # Summary
        report.append("─" * 70)
        report.append("  FINDINGS SUMMARY")
        report.append("─" * 70)
        report.append(f"  🔴 CRITICAL: {self.stats['critical']}")
        report.append(f"  🟡 HIGH:     {self.stats['high']}")
        report.append(f"  🟠 MEDIUM:   {self.stats['medium']}")
        report.append(f"  🔵 LOW:      {self.stats['low']}")
        report.append(f"  ⚪ INFO:     {self.stats['info']}")
        report.append(f"  TOTAL:       {len(self.findings)}")
        report.append("")
        
        # Key metrics
        report.append("─" * 70)
        report.append("  KEY METRICS")
        report.append("─" * 70)
        report.append(f"  Sensitive columns found:    {self.stats['sensitive_columns']}")
        report.append(f"  Plaintext passwords:        {self.stats['plaintext_passwords']}")
        report.append(f"  Weak/common passwords:      {self.stats['weak_passwords']}")
        report.append(f"  Sensitive data exposures:   {self.stats['sensitive_data_found']}")
        report.append("")
        
        # Detailed findings
        report.append("─" * 70)
        report.append("  DETAILED FINDINGS")
        report.append("─" * 70)
        
        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        sorted_findings = sorted(self.findings, key=lambda f: severity_order.get(f['severity'], 5))
        
        for f in sorted_findings:
            report.append("")
            report.append(f"  [{f['severity']}] {f['title']}")
            report.append(f"  Category: {f['category']}")
            report.append(f"  Details:  {f['details']}")
            if f['evidence']:
                report.append(f"  Evidence: {f['evidence']}")
        
        # Recommendations
        report.append("")
        report.append("─" * 70)
        report.append("  RECOMMENDATIONS")
        report.append("─" * 70)
        
        if self.stats['plaintext_passwords'] > 0:
            report.append("  1. IMMEDIATELY hash all passwords with bcrypt/argon2/PBKDF2 + salt")
        if self.stats['sensitive_data_found'] > 0:
            report.append("  2. Encrypt sensitive data at rest (AES-256)")
        report.append("  3. Enable PRAGMA secure_delete for sensitive databases")
        report.append("  4. Restrict file permissions to 600 (owner-only)")
        report.append("  5. Implement database access auditing")
        report.append("  6. Regular security reviews of schema and data")
        report.append("  7. Remove or disable default accounts")
        report.append("  8. Enable foreign key enforcement")
        
        # Print to console
        full_report = "\n".join(report)
        print(full_report)
        
        # Save to file
        if output_file:
            with open(output_file, 'w') as f:
                f.write(full_report)
            print(f"\n  📁 Report saved to: {output_file}")
        
        return full_report

    # ================================================================
    # RUN FULL AUDIT
    # ================================================================

    def run_full_audit(self):
        """Run all audit checks."""
        print("\n" + "=" * 70)
        print("  🔐 DATABASE SECURITY AUDIT")
        print(f"  Target: {self.db_path}")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 70)
        
        self.audit_schema()
        self.audit_passwords()
        self.audit_sensitive_data()
        self.audit_users_and_roles()
        self.audit_configuration()
        
        report_name = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            f"audit_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        )
        self.generate_report(report_name)
        
        self.conn.close()


# ============================================================================
# MAIN
# ============================================================================

def main():
    print("=" * 70)
    print("  🔐 Database Security Audit Tool")
    print("  For educational/authorized use only!")
    print("=" * 70)
    
    # Determine which database to audit
    if len(sys.argv) > 1:
        db_path = sys.argv[1]
    else:
        # Default: audit the lab database created by 04_database_setup.sh
        lab_dir = os.path.dirname(os.path.abspath(__file__))
        parent_dir = os.path.dirname(lab_dir)
        
        # Try several possible database locations
        candidates = [
            os.path.join(parent_dir, "Module 3 — Vulnerable Application", "vulnerable_app.db"),
            os.path.join(parent_dir, "pentest_lab.db"),
            os.path.join(parent_dir, "Module 1 — Database Fundamentals", "pentest_lab.db"),
        ]
        
        db_path = None
        for candidate in candidates:
            if os.path.exists(candidate):
                db_path = candidate
                break
        
        if db_path is None:
            # Create a demo database for auditing
            print("[*] No existing database found. Creating a demo database...")
            db_path = os.path.join(lab_dir, "demo_audit_target.db")
            _create_demo_db(db_path)
    
    # Run the audit
    auditor = DatabaseAuditor(db_path)
    auditor.run_full_audit()
    
    print("\n" + "=" * 70)
    print("  🎓 STUDENT EXERCISES")
    print("=" * 70)
    print("""
    1. Run this tool against the vulnerable_app.db from Module 3
    2. Add a check for SQL injection vulnerabilities in stored procedures
    3. Add a check for data that violates GDPR (EU personal data)
    4. Create a "fix" script that automatically hashes plaintext passwords
    5. Add PCI-DSS compliance checks (credit card data at rest)
    6. Extend the report with HTML output and severity charts
    7. Add a check for excessive data retention (old records)
    """)


def _create_demo_db(db_path):
    """Create a demo database with deliberate security issues for testing."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    cursor.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            email TEXT,
            role TEXT,
            ssn TEXT,
            api_key TEXT
        );
        
        INSERT INTO users VALUES (1, 'admin',   'admin123',     'admin@corp.com',  'admin', '123-45-6789', 'FAKE_stripe_key_xxxxxxxxxxxxxxxxxxxx');
        INSERT INTO users VALUES (2, 'john',    'password123',  'john@corp.com',   'user',  '987-65-4321', NULL);
        INSERT INTO users VALUES (3, 'jane',    'letmein',      'jane@corp.com',   'user',  '555-12-3456', NULL);
        INSERT INTO users VALUES (4, 'bob',     'qwerty',       'bob@corp.com',    'admin', '111-22-3333', 'FAKE_pub_key_xxxxxxxxxxxxxxxx');
        INSERT INTO users VALUES (5, 'test',    'test',         'test@test.com',   'user',  NULL,          NULL);
        
        CREATE TABLE credit_cards (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            card_number TEXT,
            expiry TEXT
        );
        
        INSERT INTO credit_cards VALUES (1, 1, '4532-1234-5678-9012', '123', '12/26');
        INSERT INTO credit_cards VALUES (2, 2, '5425-9876-5432-1098', '456', '03/25');
        
        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY,
            name TEXT,
            value TEXT
        );
        
        INSERT INTO secrets VALUES (1, 'db_password', 'SuperSecret123!');
        INSERT INTO secrets VALUES (2, 'aws_key', 'FAKE_AWS_KEY_EXAMPLE_1234567');
        INSERT INTO secrets VALUES (3, 'jwt_secret', 'my-jwt-secret-key-do-not-share');
    """)
    
    conn.commit()
    conn.close()
    print(f"[+] Demo database created at: {db_path}")


if __name__ == "__main__":
    main()
