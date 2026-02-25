#!/usr/bin/env python3
"""
============================================================================
MODULE 3, LAB 9: Setup the Vulnerable Database
============================================================================

🎯 OBJECTIVE: Create and seed the database used by the vulnerable web app.
              Run this BEFORE starting 08_vulnerable_app.py.

📝 HOW TO RUN:
   python3 09_setup_vulnerable_db.py

============================================================================
"""

import sqlite3
import os

def main():
    # ========================================================================
    # The database file lives in the same folder as this script
    # ========================================================================
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vulnerable_app.db")

    # Remove old database if it exists — start fresh each time
    if os.path.exists(db_path):
        os.remove(db_path)
        print(f"[*] Removed old database: {db_path}")

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    print("[*] Creating tables...")

    # ========================================================================
    # users table — INTENTIONALLY INSECURE
    # ========================================================================
    # ⚠️  FLAW 1: Passwords stored in PLAINTEXT (no hashing)
    # ⚠️  FLAW 2: No password complexity enforcement
    # ⚠️  FLAW 3: No account lockout mechanism
    # ⚠️  FLAW 4: No rate-limiting column
    #
    # 🔍 PENTEST NOTE: All of these flaws are things you would flag
    #    in a real penetration test report.
    # ========================================================================

    cursor.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ========================================================================
    # products table — used to demonstrate UNION-based SQL injection
    # ========================================================================
    cursor.execute("""
        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            price REAL NOT NULL,
            category TEXT,
            in_stock INTEGER DEFAULT 1
        )
    """)

    # ========================================================================
    # messages table — used to demonstrate stored XSS via the database
    # ========================================================================
    cursor.execute("""
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER,
            recipient_id INTEGER,
            subject TEXT,
            body TEXT,
            is_read INTEGER DEFAULT 0,
            sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (sender_id) REFERENCES users(id),
            FOREIGN KEY (recipient_id) REFERENCES users(id)
        )
    """)

    # ========================================================================
    # secret_data table — the "treasure" attackers are after
    # ========================================================================
    # 🔍 PENTEST NOTE: In real apps, this might be a table with
    #    API keys, internal configs, PII, or financial data.
    cursor.execute("""
        CREATE TABLE secret_data (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            data_type TEXT NOT NULL,
            data_value TEXT NOT NULL,
            owner TEXT,
            classification TEXT DEFAULT 'confidential'
        )
    """)

    print("[+] Tables created!")

    # ========================================================================
    # Seed the database with sample data
    # ========================================================================
    print("[*] Inserting sample data...")

    # Users — passwords are intentionally weak and in plaintext
    users = [
        ("admin",    "admin123",     "admin@megacorp.com",    "admin"),
        ("john",     "password123",  "john@megacorp.com",     "user"),
        ("jane",     "letmein",      "jane@megacorp.com",     "user"),
        ("bob",      "qwerty",       "bob@megacorp.com",      "manager"),
        ("alice",    "iloveyou",     "alice@megacorp.com",    "user"),
        ("charlie",  "trustno1",     "charlie@megacorp.com",  "user"),
        ("dave",     "dragon",       "dave@megacorp.com",     "user"),
        ("eve",      "monkey123",    "eve@megacorp.com",      "user"),
        ("frank",    "abc123",       "frank@megacorp.com",    "user"),
        ("superadmin", "su_P3r$ecr3t!", "superadmin@megacorp.com", "superadmin"),
    ]
    cursor.executemany(
        "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
        users
    )

    # Products — innocent looking data for the search feature
    products = [
        ("Laptop Pro 15",         "High-performance business laptop",   1299.99, "Electronics",  1),
        ("Wireless Mouse",        "Ergonomic Bluetooth mouse",          29.99,   "Accessories",  1),
        ("USB-C Hub",             "7-in-1 USB-C docking station",       49.99,   "Accessories",  1),
        ("Monitor 27 inch",       "4K IPS display",                     399.99,  "Electronics",  1),
        ("Mechanical Keyboard",   "Cherry MX Blue switches",            89.99,   "Accessories",  0),
        ("Network Cable Cat6",    "10m Ethernet cable",                 12.99,   "Networking",   1),
        ("WiFi Router AX",       "WiFi 6 dual-band router",            129.99,  "Networking",   1),
        ("Webcam HD",            "1080p USB webcam with microphone",    59.99,   "Accessories",  1),
        ("External SSD 1TB",     "Portable NVMe storage",              89.99,   "Storage",      1),
        ("Server Rack 42U",      "Enterprise floor-standing cabinet",  699.99,  "Infrastructure",1),
    ]
    cursor.executemany(
        "INSERT INTO products (name, description, price, category, in_stock) VALUES (?, ?, ?, ?, ?)",
        products
    )

    # Secret data — this is what attackers should NOT be able to see
    secrets = [
        ("API Key",       "FAKE-PROD-a1b2c3d4e5f6g7h8i9j0",  "admin",      "top-secret"),
        ("DB Password",   "production_db_P@ssw0rd_2026!",     "admin",      "top-secret"),
        ("AWS Secret",    "FAKE_AWS_3EXAMPLE7KEY89XYZ",        "admin",      "top-secret"),
        ("Encryption Key","aes256-key-0xDEADBEEF1234CAFE",    "superadmin", "top-secret"),
        ("VPN Password",  "corp-vpn-Acc3ss!2026",             "admin",      "confidential"),
        ("Backup Code",   "BACKUP-RESTORE-CODE-7890",         "admin",      "confidential"),
        ("Employee SSN",  "123-45-6789",                       "hr_system",  "pii"),
        ("Credit Card",   "4111-1111-1111-1111 CVV:123",      "finance",    "pci"),
    ]
    cursor.executemany(
        "INSERT INTO secret_data (data_type, data_value, owner, classification) VALUES (?, ?, ?, ?)",
        secrets
    )

    # Messages — including some with "stored XSS" payloads already in place
    messages = [
        (1, 2, "Welcome!", "Welcome to the system, John.", 1),
        (2, 1, "Question",  "How do I reset my password?", 0),
        (4, 1, "Report",    "Monthly sales report attached.", 0),
    ]
    cursor.executemany(
        "INSERT INTO messages (sender_id, recipient_id, subject, body, is_read) VALUES (?, ?, ?, ?, ?)",
        messages
    )

    conn.commit()
    conn.close()

    print(f"[+] Database seeded successfully: {db_path}")
    print(f"    Users:    {len(users)}")
    print(f"    Products: {len(products)}")
    print(f"    Secrets:  {len(secrets)}")
    print(f"    Messages: {len(messages)}")
    print()
    print("[!] This database is INTENTIONALLY INSECURE for educational purposes.")
    print("[*] Next step: python3 08_vulnerable_app.py")


if __name__ == "__main__":
    main()
