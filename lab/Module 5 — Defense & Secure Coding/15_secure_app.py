#!/usr/bin/env python3
"""
============================================================================
MODULE 5, LAB 15: The SECURE Version — How to Fix Every Vulnerability
============================================================================

🎯 OBJECTIVE: This is the FIXED version of the vulnerable app (Lab 08).
              Every vulnerability has been patched with industry best practices.

💡 WHY THIS MATTERS:
   - As a pentester, you must recommend FIXES, not just find bugs
   - As an AppSec professional, you write and review secure code
   - Understanding defense makes you a better attacker, and vice versa

📝 HOW TO RUN:
   python3 15_secure_app.py
   Open http://127.0.0.1:5001

📝 COMPARE: Open this side-by-side with 08_vulnerable_app.py to see
            every fix applied.

============================================================================
"""

import sqlite3
import os
import hashlib
import secrets
import re
import time
from functools import wraps
from datetime import datetime, timedelta
from flask import Flask, request, render_template_string, redirect, session, g, jsonify, abort

# ============================================================================
# APP SETUP — SECURE VERSION
# ============================================================================
app = Flask(__name__)

# ✅ FIX 1: Secret key is generated randomly, not hardcoded!
# In production, this should be loaded from environment variables.
# os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.secret_key = secrets.token_hex(32)
# 🔍 PENTEST COMPARISON: The vulnerable app used "super_secret_key_123"

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secure_app.db")

# ============================================================================
# SECURITY CONFIGURATION
# ============================================================================
MAX_LOGIN_ATTEMPTS = 5           # Lock account after 5 failed attempts
LOCKOUT_DURATION = 300           # 5 minutes lockout
RATE_LIMIT_WINDOW = 60           # 1 minute window for rate limiting
RATE_LIMIT_MAX_REQUESTS = 20     # Max 20 requests per window per IP
SESSION_LIFETIME = 3600          # Sessions expire after 1 hour

# In-memory rate limiter (use Redis in production)
rate_limit_store = {}
failed_login_store = {}


# ============================================================================
# SECURE PASSWORD HASHING
# ============================================================================

def hash_password(password, salt=None):
    """
    ✅ FIX 2: Hash passwords with salt using PBKDF2.
    
    🔍 SECURE PRACTICE:
       - PBKDF2 (Password-Based Key Derivation Function 2)
       - Uses a RANDOM SALT to prevent rainbow table attacks
       - Iterates 100,000 times to be intentionally SLOW
       - Even if two users have the same password, hashes differ (because of salt)
    
    VULNERABLE VERSION: Stored passwords in PLAINTEXT!
    
    In production, use bcrypt or argon2 — even better than PBKDF2.
    """
    if salt is None:
        salt = secrets.token_hex(16)   # Generate a random 16-byte salt
    
    # PBKDF2 with HMAC-SHA256, 100000 iterations
    # iterations=100000 means it takes ~0.1s to hash — too slow for brute force!
    hash_value = hashlib.pbkdf2_hmac(
        'sha256',                       # Hash algorithm
        password.encode('utf-8'),       # Password as bytes
        salt.encode('utf-8'),           # Salt as bytes
        100000                          # Number of iterations
    ).hex()
    
    # Return salt:hash so we can verify later
    return f"{salt}:{hash_value}"


def verify_password(stored_hash, provided_password):
    """Verify a password against a stored hash."""
    try:
        salt, hash_value = stored_hash.split(":")
        new_hash = hashlib.pbkdf2_hmac(
            'sha256',
            provided_password.encode('utf-8'),
            salt.encode('utf-8'),
            100000
        ).hex()
        # Use constant-time comparison to prevent timing attacks!
        return secrets.compare_digest(hash_value, new_hash)
    except (ValueError, AttributeError):
        return False


# ============================================================================
# DATABASE HELPERS
# ============================================================================

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        # ✅ FIX: Enable foreign key enforcement
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Initialize the secure database."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            is_active INTEGER DEFAULT 1,
            failed_login_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        
        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            price REAL NOT NULL,
            category TEXT,
            in_stock INTEGER DEFAULT 1
        );
        
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            subject TEXT,
            body TEXT,
            is_read INTEGER DEFAULT 0,
            sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (sender_id) REFERENCES users(id),
            FOREIGN KEY (recipient_id) REFERENCES users(id)
        );
        
        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    
    # Insert users with HASHED passwords
    users = [
        ("admin",   "Str0ng!Admin#2026", "admin@megacorp.com",  "admin"),
        ("john",    "J0hn$ecure!Pass",   "john@megacorp.com",   "user"),
        ("jane",    "Jan3_S@fe_2026",    "jane@megacorp.com",   "user"),
        ("bob",     "B0b_M@nager!99",    "bob@megacorp.com",    "manager"),
    ]
    
    for username, password, email, role in users:
        pw_hash = hash_password(password)
        cursor.execute(
            "INSERT INTO users (username, password_hash, email, role) VALUES (?, ?, ?, ?)",
            (username, pw_hash, email, role)
        )
    
    # Insert products
    products = [
        ("Laptop Pro 15",       "High-performance business laptop",   1299.99, "Electronics",  1),
        ("Wireless Mouse",      "Ergonomic Bluetooth mouse",          29.99,   "Accessories",  1),
        ("USB-C Hub",           "7-in-1 USB-C docking station",       49.99,   "Accessories",  1),
        ("Monitor 27 inch",     "4K IPS display",                     399.99,  "Electronics",  1),
    ]
    cursor.executemany(
        "INSERT INTO products (name, description, price, category, in_stock) VALUES (?, ?, ?, ?, ?)",
        products
    )
    
    conn.commit()
    conn.close()
    print("[+] Secure database initialized")


# ============================================================================
# SECURITY MIDDLEWARE
# ============================================================================

def rate_limit(f):
    """
    ✅ FIX 3: Rate limiting decorator.
    
    Limits the number of requests from a single IP address.
    
    🔍 SECURE PRACTICE: Prevents brute force and denial-of-service attacks.
    
    VULNERABLE VERSION: No rate limiting at all!
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        client_ip = request.remote_addr
        current_time = time.time()
        
        # Clean old entries
        if client_ip in rate_limit_store:
            rate_limit_store[client_ip] = [
                t for t in rate_limit_store[client_ip]
                if current_time - t < RATE_LIMIT_WINDOW
            ]
        else:
            rate_limit_store[client_ip] = []
        
        # Check rate limit
        if len(rate_limit_store[client_ip]) >= RATE_LIMIT_MAX_REQUESTS:
            log_action(None, "RATE_LIMIT", f"Rate limit exceeded by {client_ip}")
            return jsonify({"error": "Too many requests. Please try again later."}), 429
        
        # Record this request
        rate_limit_store[client_ip].append(current_time)
        
        return f(*args, **kwargs)
    return decorated


def login_required(f):
    """
    ✅ FIX 4: Proper authentication check decorator.
    
    Verifies session is valid before allowing access.
    
    VULNERABLE VERSION: Inconsistent session checking.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        
        # ✅ Verify the session hasn't expired
        if "login_time" in session:
            login_time = datetime.fromisoformat(session["login_time"])
            if datetime.now() - login_time > timedelta(seconds=SESSION_LIFETIME):
                session.clear()
                return redirect("/login")
        
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    """
    ✅ FIX 5: Proper authorization check.
    
    Verifies role from the DATABASE, not just the session.
    
    🔍 SECURE PRACTICE: Always verify authorization server-side.
    
    VULNERABLE VERSION: Only checked session['role'], which could be tampered with.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        
        # ✅ Check role in the DATABASE, not the session!
        db = get_db()
        user = db.execute(
            "SELECT role FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()
        
        if not user or user["role"] not in ("admin", "superadmin"):
            log_action(session.get("user_id"), "UNAUTHORIZED",
                       f"Attempted admin access from user {session.get('username')}")
            abort(403)
        
        return f(*args, **kwargs)
    return decorated


def sanitize_input(text):
    """
    ✅ FIX 6: Input sanitization for XSS prevention.
    
    Escapes HTML special characters to prevent XSS.
    
    🔍 SECURE PRACTICE: ALWAYS sanitize output, never trust user input.
    
    VULNERABLE VERSION: Used Jinja2's | safe filter, rendering raw HTML!
    """
    if text is None:
        return ""
    # Escape HTML special characters
    text = str(text)
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;")
    text = text.replace(">", "&gt;")
    text = text.replace('"', "&quot;")
    text = text.replace("'", "&#x27;")
    return text


def log_action(user_id, action, details):
    """Log security events for audit trail."""
    try:
        db = get_db()
        db.execute(
            "INSERT INTO audit_log (user_id, action, details, ip_address) VALUES (?, ?, ?, ?)",
            (user_id, action, details, request.remote_addr)
        )
        db.commit()
    except Exception:
        pass  # Don't let logging errors break the app


# ============================================================================
# HTML TEMPLATE — Secure version
# ============================================================================

SECURE_STYLE = """
<style>
    body { font-family: 'Segoe UI', Arial, sans-serif; margin:0; padding:0;
           background: #0a1a0a; color: #e0e0e0; }
    .container { max-width: 900px; margin: 0 auto; padding: 20px; }
    .header { background: linear-gradient(135deg, #1a3e1a, #1b4e2d);
              padding: 20px; text-align: center; border-bottom: 2px solid #3fa06c; }
    .header h1 { color: #8bfaa7; margin: 0; }
    .header a { color: #b8ffd4; text-decoration: none; margin: 0 15px; font-size: 14px; }
    .card { background: #1a2e1a; border-radius: 8px; padding: 20px;
            margin: 20px 0; border: 1px solid #2d502d; }
    .secure-badge { background: #2ecc71; color: white; padding: 2px 8px;
                    border-radius: 10px; font-size: 11px; }
    input[type="text"], input[type="password"], textarea {
        width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box;
        background: #0d200d; border: 1px solid #3d603d; border-radius: 4px;
        color: #e0e0e0; font-size: 14px; }
    button { background: #2ecc71; color: white; padding: 10px 20px;
             border: none; border-radius: 4px; cursor: pointer; }
    .error { color: #ff6b6b; background: #2a1a1a; padding: 10px;
             border-radius: 4px; border-left: 4px solid #ff6b6b; }
    .success { color: #69db7c; background: #1a2a1a; padding: 10px;
               border-radius: 4px; border-left: 4px solid #69db7c; }
    table { width: 100%; border-collapse: collapse; margin: 15px 0; }
    th, td { padding: 10px; text-align: left; border-bottom: 1px solid #2d502d; }
    th { background: #162e16; color: #8bfaa7; }
</style>
"""

SECURE_LOGIN = SECURE_STYLE + """
<div class="header">
    <h1>🛡️ MegaCorp Portal — SECURE VERSION</h1>
    <p style="color:#4ade80;">All vulnerabilities from the original app have been fixed.</p>
</div>
<div class="container">
    <div class="card">
        <h2>🔐 Secure Login</h2>
        {% if error %}<div class="error">{{ error }}</div>{% endif %}
        {% if success %}<div class="success">{{ success }}</div>{% endif %}
        <div class="success">
            ✅ This login uses parameterized queries (no SQLi),
            hashed passwords (PBKDF2), rate limiting, and account lockout.
        </div>
        <form method="POST" action="/login">
            <label>Username:</label>
            <input type="text" name="username" required maxlength="50">
            <label>Password:</label>
            <input type="password" name="password" required maxlength="128">
            <br><br>
            <button type="submit">Login</button>
        </form>
        <p style="color:#888; font-size:12px; margin-top:15px;">
            Test credentials: admin / Str0ng!Admin#2026
        </p>
    </div>
    <div class="card">
        <h3>🔒 Security Fixes Applied:</h3>
        <table>
            <tr><th>Fix</th><th>What Changed</th></tr>
            <tr><td><span class="secure-badge">Parameterized Queries</span></td>
                <td>All SQL uses ? placeholders — SQLi impossible</td></tr>
            <tr><td><span class="secure-badge">Password Hashing</span></td>
                <td>PBKDF2 with random salt, 100k iterations</td></tr>
            <tr><td><span class="secure-badge">Rate Limiting</span></td>
                <td>Max 20 requests/minute per IP</td></tr>
            <tr><td><span class="secure-badge">Account Lockout</span></td>
                <td>Locked for 5 min after 5 failed attempts</td></tr>
            <tr><td><span class="secure-badge">Authorization</span></td>
                <td>Admin role verified from DB, not session</td></tr>
            <tr><td><span class="secure-badge">XSS Prevention</span></td>
                <td>All output HTML-escaped</td></tr>
            <tr><td><span class="secure-badge">Generic Errors</span></td>
                <td>No SQL details leaked in errors</td></tr>
            <tr><td><span class="secure-badge">Secure Secret</span></td>
                <td>Random secret key, not hardcoded</td></tr>
        </table>
    </div>
</div>
"""


# ============================================================================
# ROUTES — SECURE VERSIONS
# ============================================================================

@app.route("/")
def home():
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
@rate_limit
def login():
    """
    ✅ SECURE LOGIN — Fixed version
    
    Changes from vulnerable version:
      1. Uses PARAMETERIZED QUERIES (? placeholders)
      2. Compares HASHED passwords, not plaintext
      3. Generic error messages (don't reveal if username exists)
      4. Account lockout after failed attempts
      5. Rate limiting
      6. Audit logging
    """
    if request.method == "GET":
        return render_template_string(SECURE_LOGIN, error=None, success=None)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    # ✅ Input validation — reject obviously bad input
    if not username or not password:
        return render_template_string(SECURE_LOGIN, error="Please enter both fields.", success=None)

    if len(username) > 50 or len(password) > 128:
        return render_template_string(SECURE_LOGIN, error="Input too long.", success=None)

    db = get_db()

    # ✅ PARAMETERIZED QUERY — the ? prevents SQL injection!
    # Compare this to the vulnerable version:
    #   VULNERABLE: f"SELECT * FROM users WHERE username='{username}'"
    #   SECURE:     "SELECT * FROM users WHERE username = ?"
    user = db.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)     # The comma makes it a tuple — required by sqlite3
    ).fetchone()

    if user is None:
        # ✅ Generic error message — don't reveal if username exists!
        # VULNERABLE VERSION: Could distinguish "user not found" from "wrong password"
        log_action(None, "LOGIN_FAILED", f"Unknown username attempt: {sanitize_input(username)}")
        return render_template_string(SECURE_LOGIN, error="Invalid username or password.", success=None)

    # ✅ Check account lockout
    if user["locked_until"]:
        lock_time = datetime.fromisoformat(user["locked_until"])
        if datetime.now() < lock_time:
            remaining = (lock_time - datetime.now()).seconds
            log_action(user["id"], "LOGIN_LOCKED", f"Attempt on locked account")
            return render_template_string(
                SECURE_LOGIN,
                error=f"Account is locked. Try again in {remaining} seconds.",
                success=None
            )

    # ✅ Verify HASHED password (not plaintext comparison!)
    if verify_password(user["password_hash"], password):
        # Successful login
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        session["login_time"] = datetime.now().isoformat()

        # Reset failed attempts
        db.execute(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?",
            (user["id"],)
        )
        db.commit()

        log_action(user["id"], "LOGIN_SUCCESS", "Successful login")
        return redirect("/dashboard")
    else:
        # Failed login — increment counter
        new_attempts = user["failed_login_attempts"] + 1
        
        if new_attempts >= MAX_LOGIN_ATTEMPTS:
            lock_until = (datetime.now() + timedelta(seconds=LOCKOUT_DURATION)).isoformat()
            db.execute(
                "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
                (new_attempts, lock_until, user["id"])
            )
            log_action(user["id"], "ACCOUNT_LOCKED", f"Locked after {new_attempts} failed attempts")
        else:
            db.execute(
                "UPDATE users SET failed_login_attempts = ? WHERE id = ?",
                (new_attempts, user["id"])
            )
            log_action(user["id"], "LOGIN_FAILED", "Wrong password")
        
        db.commit()
        
        # ✅ Same generic error message regardless of failure reason
        return render_template_string(SECURE_LOGIN, error="Invalid username or password.", success=None)


@app.route("/dashboard")
@login_required
def dashboard():
    return f"""
    {SECURE_STYLE}
    <div class="header"><h1>🛡️ MegaCorp Portal — SECURE</h1>
    <div><a href="/dashboard">Dashboard</a> <a href="/search">Search</a> 
    <a href="/profile">Profile</a> <a href="/logout">Logout</a></div></div>
    <div class="container"><div class="card">
    <h2>Welcome, {sanitize_input(session['username'])}!</h2>
    <p>This is the secure version. Try the same attacks — they won't work!</p>
    </div></div>
    """


@app.route("/search")
@login_required
@rate_limit
def search():
    """
    ✅ SECURE SEARCH — Parameterized query prevents UNION injection.
    """
    query = request.args.get("q", "")

    if not query:
        return f"""{SECURE_STYLE}
        <div class="header"><h1>🛡️ Secure Search</h1></div>
        <div class="container"><div class="card">
        <h2>🔍 Product Search</h2>
        <form method="GET"><input type="text" name="q" placeholder="Search...">
        <button>Search</button></form></div></div>"""

    db = get_db()

    # ✅ PARAMETERIZED QUERY — UNION injection is impossible!
    results = db.execute(
        "SELECT id, name, description, price, category, in_stock FROM products WHERE name LIKE ?",
        (f"%{query}%",)
    ).fetchall()

    rows_html = ""
    for r in results:
        rows_html += f"<tr><td>{r['id']}</td><td>{sanitize_input(r['name'])}</td>"
        rows_html += f"<td>{sanitize_input(r['description'])}</td><td>${r['price']}</td>"
        rows_html += f"<td>{sanitize_input(r['category'])}</td><td>{r['in_stock']}</td></tr>"

    return f"""{SECURE_STYLE}
    <div class="header"><h1>🛡️ Secure Search</h1></div>
    <div class="container"><div class="card">
    <h2>Results for: "{sanitize_input(query)}"</h2>
    <table><tr><th>ID</th><th>Name</th><th>Description</th><th>Price</th>
    <th>Category</th><th>Stock</th></tr>{rows_html}</table>
    </div></div>"""


@app.route("/profile")
@login_required
def profile():
    """
    ✅ SECURE PROFILE — Fixed IDOR.
    Users can ONLY see their own profile.
    """
    db = get_db()
    
    # ✅ FIX: Always use the session user_id, ignore any 'id' parameter!
    # VULNERABLE VERSION: Used request.args.get("id") — anyone could view any profile
    user = db.execute(
        "SELECT id, username, email, role, created_at FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    # ✅ FIX: Never show password (even hashed) in the profile!
    return f"""{SECURE_STYLE}
    <div class="header"><h1>🛡️ Secure Profile</h1></div>
    <div class="container"><div class="card">
    <h2>👤 Your Profile</h2>
    <table>
    <tr><th>Field</th><th>Value</th></tr>
    <tr><td>Username</td><td>{sanitize_input(user['username'])}</td></tr>
    <tr><td>Email</td><td>{sanitize_input(user['email'])}</td></tr>
    <tr><td>Role</td><td>{sanitize_input(user['role'])}</td></tr>
    <tr><td>Member Since</td><td>{user['created_at']}</td></tr>
    </table>
    <p style="color:#4ade80;">✅ Password is never displayed. IDOR is prevented by
    always using session user ID.</p>
    </div></div>"""


@app.route("/admin")
@login_required
@admin_required  # ✅ FIX: Proper role check from database!
def admin_panel():
    """✅ SECURE ADMIN — Role verified from database, not session."""
    db = get_db()
    users = db.execute("SELECT id, username, email, role FROM users").fetchall()

    rows = ""
    for u in users:
        rows += f"<tr><td>{u['id']}</td><td>{sanitize_input(u['username'])}</td>"
        rows += f"<td>{sanitize_input(u['email'])}</td><td>{u['role']}</td>"
        rows += f"<td>●●●●●●●●</td></tr>"  # ✅ Never show passwords!

    return f"""{SECURE_STYLE}
    <div class="header"><h1>🛡️ Secure Admin Panel</h1></div>
    <div class="container"><div class="card">
    <h2>⚙️ User Management</h2>
    <table><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Password</th></tr>
    {rows}</table>
    <p style="color:#4ade80;">✅ Passwords are hashed and never displayed.
    Admin access is verified from the database.</p>
    </div></div>"""


@app.route("/logout")
def logout():
    if "user_id" in session:
        log_action(session["user_id"], "LOGOUT", "User logged out")
    session.clear()
    return redirect("/login")


@app.errorhandler(403)
def forbidden(e):
    return f"""{SECURE_STYLE}
    <div class="container"><div class="card">
    <h2>🚫 403 Forbidden</h2><p>You don't have permission.</p>
    <a href="/dashboard">Back to Dashboard</a></div></div>""", 403


@app.errorhandler(500)
def server_error(e):
    # ✅ FIX: Generic error page — never expose internal details!
    return f"""{SECURE_STYLE}
    <div class="container"><div class="card">
    <h2>⚠️ Server Error</h2>
    <p>An internal error occurred. Please try again later.</p>
    </div></div>""", 500


# ============================================================================
# MAIN
# ============================================================================
if __name__ == "__main__":
    print("=" * 60)
    print("  🛡️  MegaCorp SECURE Web Application")
    print("=" * 60)
    print()
    print("  Security features:")
    print("    ✅ Parameterized queries (no SQL injection)")
    print("    ✅ PBKDF2 password hashing with random salt")
    print("    ✅ Rate limiting (20 req/min per IP)")
    print("    ✅ Account lockout (5 failures → 5 min lock)")
    print("    ✅ Server-side authorization checks")
    print("    ✅ XSS prevention (HTML escaping)")
    print("    ✅ Generic error messages")
    print("    ✅ Random secret key")
    print("    ✅ Audit logging")
    print("    ✅ Session expiration")
    print()
    
    init_db()
    
    print("  Starting SECURE server at: http://127.0.0.1:5001")
    print("  Test: admin / Str0ng!Admin#2026")
    print("=" * 60)
    
    # ✅ debug=False in the "secure" version!
    app.run(debug=False, host="127.0.0.1", port=5001)
