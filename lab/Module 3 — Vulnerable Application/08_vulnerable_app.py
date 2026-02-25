#!/usr/bin/env python3
"""
============================================================================
MODULE 3, LAB 8: The Vulnerable Web Application
============================================================================

🎯 OBJECTIVE: A deliberately vulnerable Flask web application that
              demonstrates how databases are used (and MISUSED) in web apps.

              This app contains REAL vulnerabilities for students to exploit
              in Module 4. DO NOT deploy this on a real network.

💡 WHY THIS MATTERS:
   - Most pentesting targets are web applications backed by databases
   - Understanding HOW apps are vulnerable helps you find and exploit bugs
   - Seeing the SOURCE CODE of a vuln app teaches you what to look for

📝 HOW TO RUN:
   1. First set up the database:   python3 09_setup_vulnerable_db.py
   2. Then start this app:         python3 08_vulnerable_app.py
   3. Open browser:                http://127.0.0.1:5000

⚠️  PREREQUISITES:
   pip3 install flask

============================================================================
"""

import sqlite3
import os
from flask import Flask, request, render_template_string, redirect, session, g, jsonify

# ============================================================================
# APP SETUP
# ============================================================================
app = Flask(__name__)

# ⚠️  FLAW: Secret key is hardcoded and predictable!
# In a real app, this should be a long random string stored in environment vars.
# 🔍 PENTEST NOTE: Hardcoded secrets are a COMMON finding. Check source code,
#    config files, .env files, and git history for leaked secrets.
app.secret_key = "super_secret_key_123"

# Database path
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vulnerable_app.db")


# ============================================================================
# DATABASE HELPER FUNCTIONS
# ============================================================================

def get_db():
    """
    Get a database connection. Uses Flask's 'g' object to store one
    connection per request (prevents opening too many connections).
    """
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row  # Return rows as dictionaries
    return g.db


@app.teardown_appcontext
def close_db(exception):
    """Close the database connection when the request ends."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


# ============================================================================
# HTML TEMPLATES (inline for simplicity)
# ============================================================================
# In a real app, these would be in separate template files.
# We keep them here so everything is in one file for learning.

BASE_STYLE = """
<style>
    body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; padding: 0;
           background: #0a0a1a; color: #e0e0e0; }
    .container { max-width: 900px; margin: 0 auto; padding: 20px; }
    .header { background: linear-gradient(135deg, #1a1a3e, #2d1b4e);
              padding: 20px; text-align: center; border-bottom: 2px solid #6c3fa0; }
    .header h1 { color: #a78bfa; margin: 0; }
    .header a { color: #d4b8ff; text-decoration: none; margin: 0 15px; font-size: 14px; }
    .header a:hover { color: #fff; }
    .nav { margin-top: 10px; }
    .card { background: #1a1a2e; border-radius: 8px; padding: 20px;
            margin: 20px 0; border: 1px solid #2d2d50; }
    input[type="text"], input[type="password"], textarea {
        width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box;
        background: #0d0d20; border: 1px solid #3d3d60; border-radius: 4px;
        color: #e0e0e0; font-size: 14px; }
    button, .btn { background: #6c3fa0; color: white; padding: 10px 20px;
                   border: none; border-radius: 4px; cursor: pointer; font-size: 14px;
                   text-decoration: none; display: inline-block; }
    button:hover, .btn:hover { background: #8b5ec0; }
    .error { color: #ff6b6b; background: #2a1a1a; padding: 10px;
             border-radius: 4px; border-left: 4px solid #ff6b6b; }
    .success { color: #69db7c; background: #1a2a1a; padding: 10px;
               border-radius: 4px; border-left: 4px solid #69db7c; }
    .warning { color: #ffd43b; background: #2a2a1a; padding: 10px;
               border-radius: 4px; border-left: 4px solid #ffd43b; margin: 10px 0; }
    table { width: 100%; border-collapse: collapse; margin: 15px 0; }
    th, td { padding: 10px; text-align: left; border-bottom: 1px solid #2d2d50; }
    th { background: #16162e; color: #a78bfa; }
    tr:hover { background: #16162e; }
    .vuln-badge { background: #ff6b6b; color: white; padding: 2px 8px;
                  border-radius: 10px; font-size: 11px; }
    code { background: #0d0d20; padding: 2px 6px; border-radius: 3px; color: #ffd43b; }
</style>
"""

LOGIN_PAGE = BASE_STYLE + """
<div class="header">
    <h1>🛡️ MegaCorp Portal</h1>
    <p style="color:#888; margin-top:5px;">Internal Employee Portal — v1.0</p>
</div>
<div class="container">
    <div class="card">
        <h2>🔐 Login</h2>
        {% if error %}
            <div class="error">{{ error }}</div>
        {% endif %}
        <div class="warning">
            ⚠️ <strong>Lab Note:</strong> This login form is VULNERABLE to SQL Injection.
            Try entering: <code>' OR '1'='1' --</code> as the username.
        </div>
        <form method="POST" action="/login">
            <label>Username:</label>
            <input type="text" name="username" placeholder="Enter your username" required>
            <label>Password:</label>
            <input type="password" name="password" placeholder="Enter your password" required>
            <br><br>
            <button type="submit">Login</button>
        </form>
    </div>
</div>
"""

DASHBOARD_PAGE = BASE_STYLE + """
<div class="header">
    <h1>🛡️ MegaCorp Portal</h1>
    <div class="nav">
        <a href="/dashboard">📊 Dashboard</a>
        <a href="/search">🔍 Search Products</a>
        <a href="/profile">👤 Profile</a>
        <a href="/messages">📧 Messages</a>
        <a href="/admin" style="color: #ff6b6b;">⚙️ Admin</a>
        <a href="/logout">🚪 Logout</a>
    </div>
</div>
<div class="container">
    <div class="card">
        <h2>Welcome, {{ username }}! (Role: {{ role }})</h2>
        <p>You are logged in. Explore the app and try to find vulnerabilities!</p>
    </div>
    <div class="card">
        <h3>🎯 Attack Challenges</h3>
        <table>
            <tr><th>#</th><th>Challenge</th><th>Endpoint</th><th>Vulnerability</th></tr>
            <tr><td>1</td><td>Bypass the login</td><td><code>/login</code></td>
                <td><span class="vuln-badge">SQL Injection</span></td></tr>
            <tr><td>2</td><td>Extract all usernames & passwords</td><td><code>/search</code></td>
                <td><span class="vuln-badge">UNION SQLi</span></td></tr>
            <tr><td>3</td><td>Read the secret_data table</td><td><code>/search</code></td>
                <td><span class="vuln-badge">UNION SQLi</span></td></tr>
            <tr><td>4</td><td>Access another user's profile</td><td><code>/profile?id=</code></td>
                <td><span class="vuln-badge">IDOR</span></td></tr>
            <tr><td>5</td><td>Reach the admin panel as non-admin</td><td><code>/admin</code></td>
                <td><span class="vuln-badge">Broken Access Control</span></td></tr>
            <tr><td>6</td><td>Dump all data via the API</td><td><code>/api/users</code></td>
                <td><span class="vuln-badge">API SQLi</span></td></tr>
        </table>
    </div>
</div>
"""

SEARCH_PAGE = BASE_STYLE + """
<div class="header">
    <h1>🛡️ MegaCorp Portal</h1>
    <div class="nav">
        <a href="/dashboard">📊 Dashboard</a>
        <a href="/search">🔍 Search Products</a>
        <a href="/profile">👤 Profile</a>
        <a href="/logout">🚪 Logout</a>
    </div>
</div>
<div class="container">
    <div class="card">
        <h2>🔍 Product Search</h2>
        <div class="warning">
            ⚠️ <strong>Lab Note:</strong> This search is vulnerable to UNION-based SQL Injection.<br>
            The products table has <strong>6 columns</strong>. Try:<br>
            <code>' UNION SELECT 1,username,password,email,role,1 FROM users --</code>
        </div>
        <form method="GET" action="/search">
            <input type="text" name="q" placeholder="Search for products..." 
                   value="{{ query }}">
            <button type="submit">Search</button>
        </form>
    </div>
    {% if results %}
    <div class="card">
        <h3>Results for: "{{ query }}"</h3>
        <table>
            <tr><th>ID</th><th>Name</th><th>Description</th><th>Price</th><th>Category</th><th>In Stock</th></tr>
            {% for row in results %}
            <tr>
                <td>{{ row[0] }}</td><td>{{ row[1] }}</td><td>{{ row[2] }}</td>
                <td>{{ row[3] }}</td><td>{{ row[4] }}</td><td>{{ row[5] }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}
    {% if error %}
    <div class="card">
        <div class="error">
            <strong>SQL Error:</strong> {{ error }}
        </div>
        <p style="color:#888; font-size:12px; margin-top:10px;">
            💡 The error message above leaks internal information.
            Attackers use error messages to understand the database structure.
        </p>
    </div>
    {% endif %}
</div>
"""

PROFILE_PAGE = BASE_STYLE + """
<div class="header">
    <h1>🛡️ MegaCorp Portal</h1>
    <div class="nav">
        <a href="/dashboard">📊 Dashboard</a>
        <a href="/search">🔍 Search Products</a>
        <a href="/profile">👤 Profile</a>
        <a href="/logout">🚪 Logout</a>
    </div>
</div>
<div class="container">
    <div class="card">
        <h2>👤 User Profile</h2>
        <div class="warning">
            ⚠️ <strong>Lab Note:</strong> This page is vulnerable to IDOR.
            Change the <code>id</code> parameter in the URL to view other users' profiles!
            Try: <code>/profile?id=1</code> through <code>/profile?id=10</code>
        </div>
        {% if user %}
        <table>
            <tr><th>Field</th><th>Value</th></tr>
            <tr><td>ID</td><td>{{ user['id'] }}</td></tr>
            <tr><td>Username</td><td>{{ user['username'] }}</td></tr>
            <tr><td>Email</td><td>{{ user['email'] }}</td></tr>
            <tr><td>Role</td><td>{{ user['role'] }}</td></tr>
            <tr><td>Password</td><td>{{ user['password'] }}</td></tr>
        </table>
        <p style="color:#ff6b6b; font-size:12px;">
            ⚠️ Notice: the password is displayed in PLAINTEXT. This is a major finding!
        </p>
        {% else %}
        <div class="error">User not found.</div>
        {% endif %}
    </div>
</div>
"""

ADMIN_PAGE = BASE_STYLE + """
<div class="header">
    <h1>🛡️ MegaCorp Portal — Admin Panel</h1>
    <div class="nav">
        <a href="/dashboard">📊 Dashboard</a>
        <a href="/logout">🚪 Logout</a>
    </div>
</div>
<div class="container">
    <div class="card">
        <h2>⚙️ Admin Panel</h2>
        <div class="warning">
            ⚠️ <strong>Lab Note:</strong> This admin panel has BROKEN ACCESS CONTROL.
            It only checks the role stored in the <em>session cookie</em>, which can
            be manipulated.
        </div>
        <h3>All Users</h3>
        <table>
            <tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Password</th></tr>
            {% for u in users %}
            <tr>
                <td>{{ u['id'] }}</td><td>{{ u['username'] }}</td>
                <td>{{ u['email'] }}</td><td>{{ u['role'] }}</td>
                <td>{{ u['password'] }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    <div class="card">
        <h3>🔒 Secret Data</h3>
        <table>
            <tr><th>Type</th><th>Value</th><th>Owner</th><th>Classification</th></tr>
            {% for s in secrets %}
            <tr>
                <td>{{ s['data_type'] }}</td><td>{{ s['data_value'] }}</td>
                <td>{{ s['owner'] }}</td><td>{{ s['classification'] }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
</div>
"""

MESSAGES_PAGE = BASE_STYLE + """
<div class="header">
    <h1>🛡️ MegaCorp Portal</h1>
    <div class="nav">
        <a href="/dashboard">📊 Dashboard</a>
        <a href="/search">🔍 Search Products</a>
        <a href="/profile">👤 Profile</a>
        <a href="/messages">📧 Messages</a>
        <a href="/logout">🚪 Logout</a>
    </div>
</div>
<div class="container">
    <div class="card">
        <h2>📧 Messages</h2>
        <div class="warning">
            ⚠️ <strong>Lab Note:</strong> The message form does NOT sanitize input.
            Try sending a message with HTML or script tags to demonstrate Stored XSS.
        </div>
        <h3>Send a Message</h3>
        <form method="POST" action="/messages">
            <label>To (user ID):</label>
            <input type="text" name="recipient_id" placeholder="Enter user ID (e.g., 1)">
            <label>Subject:</label>
            <input type="text" name="subject" placeholder="Subject line">
            <label>Body:</label>
            <textarea name="body" rows="4" placeholder="Write your message..."></textarea>
            <br><br>
            <button type="submit">Send Message</button>
        </form>
    </div>
    {% if messages %}
    <div class="card">
        <h3>Your Messages</h3>
        <table>
            <tr><th>From</th><th>Subject</th><th>Body</th><th>Date</th></tr>
            {% for m in messages %}
            <tr>
                <td>{{ m['sender_id'] }}</td>
                <td>{{ m['subject'] }}</td>
                <td>{{ m['body'] | safe }}</td>
                <td>{{ m['sent_at'] }}</td>
            </tr>
            {% endfor %}
        </table>
        <p style="color:#ff6b6b; font-size:12px;">
            ⚠️ Notice the <code>| safe</code> filter above renders HTML without escaping.
            This is what makes Stored XSS possible!
        </p>
    </div>
    {% endif %}
</div>
"""


# ============================================================================
# ROUTES — Each one demonstrates a different vulnerability
# ============================================================================

# ---------- HOME / LOGIN ----------

@app.route("/")
def home():
    """Redirect to login page."""
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    ⚠️  VULNERABILITY: SQL Injection in login form
    
    The username and password are concatenated directly into the SQL query.
    This is the CLASSIC SQL injection vulnerability.
    
    🔍 HOW IT WORKS:
       Normal query:  SELECT * FROM users WHERE username='admin' AND password='admin123'
       Attack query:  SELECT * FROM users WHERE username='' OR '1'='1' --' AND password='anything'
       
       The -- comments out the rest of the query, and '1'='1' is always TRUE,
       so the query returns ALL users. The app logs you in as the first user.
    """
    if request.method == "GET":
        return render_template_string(LOGIN_PAGE, error=None)

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    db = get_db()

    # ⚠️ VULNERABLE CODE — String concatenation in SQL query!
    # This is the EXACT pattern that causes SQL injection.
    # NEVER build SQL queries by concatenating user input!
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"

    # 🔍 PENTEST NOTE: We intentionally print the query for learning purposes.
    # In a real app, you wouldn't see this — but the vulnerability is still there.
    print(f"[DEBUG] Login query: {query}")

    try:
        result = db.execute(query).fetchone()

        if result:
            # Store user info in the session
            session["user_id"]  = result["id"]
            session["username"] = result["username"]
            session["role"]     = result["role"]
            print(f"[+] Login successful: {result['username']} (role: {result['role']})")
            return redirect("/dashboard")
        else:
            print(f"[-] Login failed for: {username}")
            return render_template_string(LOGIN_PAGE, error="Invalid username or password!")

    except Exception as e:
        # ⚠️ FLAW: Error messages reveal internal SQL details!
        # 🔍 PENTEST NOTE: Verbose error messages help attackers understand
        #    the database structure and refine their injection payloads.
        print(f"[!] SQL Error: {e}")
        return render_template_string(LOGIN_PAGE, error=f"Database error: {e}")


# ---------- DASHBOARD ----------

@app.route("/dashboard")
def dashboard():
    """Dashboard — requires login."""
    if "username" not in session:
        return redirect("/login")

    return render_template_string(
        DASHBOARD_PAGE,
        username=session["username"],
        role=session.get("role", "user")
    )


# ---------- PRODUCT SEARCH (UNION SQLi) ----------

@app.route("/search")
def search():
    """
    ⚠️  VULNERABILITY: UNION-based SQL Injection in product search
    
    The search query is injected directly into a SQL statement.
    Since this returns MULTIPLE COLUMNS, it's perfect for UNION injection.
    
    🔍 HOW TO EXPLOIT:
       1. Determine number of columns: ' ORDER BY 6 --   (works)
                                        ' ORDER BY 7 --   (fails → 6 columns)
       2. Extract data: ' UNION SELECT 1,username,password,email,role,1 FROM users --
       3. Get secrets:  ' UNION SELECT 1,data_type,data_value,owner,classification,1 FROM secret_data --
    """
    if "username" not in session:
        return redirect("/login")

    query_param = request.args.get("q", "")

    if not query_param:
        return render_template_string(SEARCH_PAGE, query="", results=None, error=None)

    db = get_db()

    # ⚠️ VULNERABLE CODE — User input injected directly into SQL!
    sql = f"SELECT id, name, description, price, category, in_stock FROM products WHERE name LIKE '%{query_param}%'"

    print(f"[DEBUG] Search query: {sql}")

    try:
        # We don't use row_factory here so results come as tuples
        # (this makes UNION injection output display correctly)
        cursor = db.execute(sql)
        results = cursor.fetchall()
        return render_template_string(SEARCH_PAGE, query=query_param, results=results, error=None)

    except Exception as e:
        # ⚠️ FLAW: SQL error messages are shown to the user!
        print(f"[!] SQL Error in search: {e}")
        return render_template_string(SEARCH_PAGE, query=query_param, results=None, error=str(e))


# ---------- USER PROFILE (IDOR) ----------

@app.route("/profile")
def profile():
    """
    ⚠️  VULNERABILITY: Insecure Direct Object Reference (IDOR)
    
    The user can specify ANY user ID in the URL parameter, and the app
    will happily display that user's profile — including their password!
    
    🔍 HOW TO EXPLOIT:
       /profile         → shows your own profile
       /profile?id=1    → shows admin's profile (including password!)
       /profile?id=10   → shows superadmin's profile
    
    🔍 PENTEST NOTE: IDOR is one of the OWASP Top 10 vulnerabilities.
       It occurs when an app uses user-supplied input to access objects
       directly without checking if the user is authorized.
    """
    if "username" not in session:
        return redirect("/login")

    db = get_db()

    # ⚠️ VULNERABLE: The 'id' parameter is used without authorization check
    user_id = request.args.get("id", session.get("user_id"))

    # ⚠️ ALSO VULNERABLE TO SQLi: The id is concatenated into the query
    query = f"SELECT * FROM users WHERE id = {user_id}"
    print(f"[DEBUG] Profile query: {query}")

    try:
        user = db.execute(query).fetchone()
        return render_template_string(PROFILE_PAGE, user=user)
    except Exception as e:
        print(f"[!] Profile error: {e}")
        return render_template_string(PROFILE_PAGE, user=None)


# ---------- ADMIN PANEL (Broken Access Control) ----------

@app.route("/admin")
def admin_panel():
    """
    ⚠️  VULNERABILITY: Broken Access Control
    
    The admin check only looks at the session role, which was set at login.
    If you bypass login with SQLi and get admin's row, you get admin access.
    
    Additionally, there's no server-side verification that the session
    hasn't been tampered with (the secret_key is weak and predictable).
    
    🔍 PENTEST NOTE: Always verify that admin endpoints have proper
       authorization checks — not just authentication.
    """
    if "username" not in session:
        return redirect("/login")

    # ⚠️ FLAW: Only checks session role, which can be manipulated
    if session.get("role") not in ("admin", "superadmin"):
        return "<h2>403 Forbidden</h2><p>You don't have admin access.</p><a href='/dashboard'>Back</a>"

    db = get_db()
    users   = db.execute("SELECT * FROM users").fetchall()
    secrets = db.execute("SELECT * FROM secret_data").fetchall()

    return render_template_string(ADMIN_PAGE, users=users, secrets=secrets)


# ---------- MESSAGES (Stored XSS demonstration) ----------

@app.route("/messages", methods=["GET", "POST"])
def messages():
    """
    ⚠️  VULNERABILITY: Stored Cross-Site Scripting (XSS)
    
    Message body is stored in the database and rendered with | safe,
    meaning HTML (including script tags) will execute in the browser.
    
    🔍 HOW TO EXPLOIT:
       Send a message with body: <img src=x onerror="alert('XSS!')">
       When the recipient views their messages, the script executes.
    """
    if "username" not in session:
        return redirect("/login")

    db = get_db()

    if request.method == "POST":
        recipient_id = request.form.get("recipient_id", "")
        subject      = request.form.get("subject", "")
        body         = request.form.get("body", "")

        # ⚠️ FLAW: No input sanitization! HTML/JS is stored as-is.
        db.execute(
            "INSERT INTO messages (sender_id, recipient_id, subject, body) VALUES (?, ?, ?, ?)",
            (session["user_id"], recipient_id, subject, body)
        )
        db.commit()

    # Fetch messages for current user
    user_messages = db.execute(
        "SELECT * FROM messages WHERE recipient_id = ? ORDER BY sent_at DESC",
        (session["user_id"],)
    ).fetchall()

    return render_template_string(MESSAGES_PAGE, messages=user_messages)


# ---------- API ENDPOINT (SQLi via API) ----------

@app.route("/api/users")
def api_users():
    """
    ⚠️  VULNERABILITY: SQL Injection via API endpoint
    
    This JSON API accepts a 'sort' parameter that is injected directly
    into the ORDER BY clause.
    
    🔍 HOW TO EXPLOIT:
       /api/users?sort=username                    → normal sort
       /api/users?sort=password                    → see passwords in order!
       /api/users?sort=1; SELECT * FROM secret_data  → attempt second query
    """
    db = get_db()
    sort_by = request.args.get("sort", "id")

    # ⚠️ VULNERABLE: sort parameter injected into SQL
    query = f"SELECT id, username, email, role FROM users ORDER BY {sort_by}"
    print(f"[DEBUG] API query: {query}")

    try:
        results = db.execute(query).fetchall()
        users_list = [dict(row) for row in results]
        return jsonify({"users": users_list, "count": len(users_list)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------- LOGOUT ----------

@app.route("/logout")
def logout():
    """Clear the session and redirect to login."""
    session.clear()
    return redirect("/login")


# ============================================================================
# RUN THE APP
# ============================================================================
if __name__ == "__main__":
    print("=" * 60)
    print("  🛡️  MegaCorp Vulnerable Web Application")
    print("  ⚠️  FOR EDUCATIONAL PURPOSES ONLY!")
    print("=" * 60)
    print()
    print("  Vulnerabilities present:")
    print("    1. SQL Injection on /login")
    print("    2. UNION-based SQLi on /search")
    print("    3. IDOR on /profile")
    print("    4. Broken Access Control on /admin")
    print("    5. Stored XSS on /messages")
    print("    6. API SQL Injection on /api/users")
    print("    7. Hardcoded secret key")
    print("    8. Plaintext passwords in database")
    print("    9. Verbose SQL error messages")
    print()
    print("  Starting server at: http://127.0.0.1:5000")
    print("=" * 60)
    print()

    # debug=True enables auto-reload and detailed error pages
    # ⚠️ FLAW: debug mode should NEVER be enabled in production!
    app.run(debug=True, host="127.0.0.1", port=5000)
