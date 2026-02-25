# 🛡️ Database & Scripting for Pentesters — Comprehensive Lab

## Welcome, Future Pentesters!

This lab teaches you **databases and scripting** from the ground up, and shows you
exactly how attackers exploit them and how defenders protect against them.

---

## 📂 Lab Structure

```
lab/
│
├── Module 1 — Database Fundamentals/
│   ├── 01_create_database.sql          # Creating databases & tables
│   ├── 02_crud_operations.sql          # INSERT, SELECT, UPDATE, DELETE
│   ├── 03_advanced_queries.sql         # JOINs, subqueries, aggregations
│   └── 04_database_setup.sh            # Bash script to auto-build the lab DB
│
├── Module 2 — Scripting Fundamentals/
│   ├── 05_bash_basics.sh               # Bash scripting for pentesters
│   ├── 06_python_db_basics.py          # Python + SQLite3 basics
│   └── 07_file_parsing.py              # Parsing logs, CSVs, and recon data
│
├── Module 3 — Vulnerable Application/
│   ├── 08_vulnerable_app.py            # A deliberately vulnerable web app
│   ├── templates/
│   │   ├── login.html                  # Login page (vulnerable)
│   │   └── dashboard.html              # Dashboard page
│   └── 09_setup_vulnerable_db.py       # Seeds the vulnerable database
│
├── Module 4 — Attack Scripts/
│   ├── 10_sql_injection_manual.py      # Manual SQL injection demo
│   ├── 11_automated_sqli_scanner.py    # Build your own SQLi scanner
│   ├── 12_credential_dumper.py         # Extract & crack hashes from DBs
│   ├── 13_blind_sqli.py               # Blind SQL injection techniques
│   ├── 14_brute_force_login.py         # Brute force login script
│   └── 15_xss_attack.py               # XSS attack lab (reflected, stored, cookie theft)
│
├── Module 5 — Defense & Secure Coding/
│   ├── 15_secure_app.py                # The FIXED version of the vulnerable app
│   ├── 16_input_validation.py          # Input validation library
│   ├── 17_db_audit_script.py           # Audit a database for security issues
│   ├── 18_log_monitor.py              # Real-time log monitoring script
│   └── 19_xss_defense.py              # XSS defense & prevention (with secure demo server)
│
├── Module 6 — Pentester Toolkit Scripts/
│   ├── 19_recon_db_builder.py          # Build a recon database from scans
│   ├── 20_password_analyzer.py         # Analyze password dumps
│   ├── 21_report_generator.py          # Auto-generate pentest reports
│   └── 22_subdomain_tracker.py         # Track subdomains in a database
│
└── README.md                           # This file
```

---

## 🚀 How to Use This Lab

### Prerequisites
- Linux environment (Kali, Ubuntu, etc.)
- SQLite3 installed (`sudo apt install sqlite3`)
- Python 3.x installed (`sudo apt install python3 python3-pip`)
- Flask installed (`pip3 install flask`)

### Recommended Order
1. **Start with Module 1** — Understand databases first
2. **Move to Module 2** — Learn scripting basics
3. **Module 3** — See how apps use databases (and get it wrong)
4. **Module 4** — Become the attacker — exploit the vulnerabilities
5. **Module 5** — Become the defender — fix the vulnerabilities
6. **Module 6** — Build your own pentester toolkit

### Running the Lab
```bash
# Step 1: Set up the database
cd "Module 1 — Database Fundamentals"
bash 04_database_setup.sh

# Step 2: Set up the vulnerable app
cd "../Module 3 — Vulnerable Application"
python3 09_setup_vulnerable_db.py
python3 08_vulnerable_app.py

# Step 3: Run attack scripts against it
cd "../Module 4 — Attack Scripts"
python3 10_sql_injection_manual.py
```

---

## 🎯 Learning Objectives

By the end of this lab, students will be able to:
- ✅ Create and query SQLite databases
- ✅ Write Bash and Python scripts for automation
- ✅ Understand how web applications interact with databases
- ✅ Perform SQL injection attacks (manual and automated)
- ✅ Perform blind SQL injection
- ✅ Brute force login pages
- ✅ Perform XSS attacks (reflected, stored, cookie theft)
- ✅ Defend against XSS with encoding, CSP, and cookie hardening
- ✅ Dump and analyze credentials from databases
- ✅ Write secure code that prevents SQL injection
- ✅ Build pentesting tools that store and organize data
- ✅ Generate professional pentest reports from script output

---

## ⚠️ Legal Disclaimer

**These tools and techniques are for EDUCATIONAL PURPOSES ONLY.**
Only use them on systems you own or have explicit written permission to test.
Unauthorized access to computer systems is a criminal offense.

---

*Built with ❤️ for cybersecurity students*
