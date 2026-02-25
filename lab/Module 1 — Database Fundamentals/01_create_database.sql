-- ============================================================================
-- MODULE 1, LAB 1: Creating Databases and Tables in SQLite3
-- ============================================================================
-- 
-- 🎯 OBJECTIVE: Understand how databases store data, and why this matters
--               for penetration testing.
--
-- 💡 WHY THIS MATTERS FOR PENTESTERS:
--    - Every web application you'll ever test has a database behind it
--    - Understanding database structure helps you know WHAT to steal
--    - SQL injection attacks require you to understand SQL syntax
--    - When you breach a system, you need to navigate the database quickly
--
-- 📝 HOW TO RUN THIS FILE:
--    sqlite3 pentest_lab.db < 01_create_database.sql
--
-- Or interactively:
--    sqlite3 pentest_lab.db
--    .read 01_create_database.sql
-- ============================================================================


-- ============================================================================
-- CONCEPT 1: What is a Database?
-- ============================================================================
-- A database is just an organized collection of data stored in TABLES.
-- Think of a table like a spreadsheet — it has COLUMNS (fields) and ROWS (records).
--
-- In the real world, databases store:
--   - User credentials (usernames, passwords, emails)
--   - Financial data (credit cards, transactions)
--   - Personal information (names, addresses, SSNs)
--   - Application data (sessions, tokens, API keys)
--
-- As a pentester, THIS is the gold mine you're trying to reach.
-- ============================================================================


-- ============================================================================
-- CONCEPT 2: Creating Tables
-- ============================================================================
-- The CREATE TABLE statement defines the structure of your data.
-- Each column has a NAME and a DATA TYPE.
--
-- Common SQLite data types:
--   TEXT    — Strings (names, emails, passwords)
--   INTEGER — Whole numbers (IDs, ages, counts)
--   REAL    — Decimal numbers (prices, scores)
--   BLOB    — Binary data (files, images)
--   NULL    — No value / empty
-- ============================================================================


-- Let's create a users table — this is the #1 target in any pentest
-- because it contains CREDENTIALS.

CREATE TABLE IF NOT EXISTS users (
    -- 'id' is the PRIMARY KEY — a unique identifier for each row.
    -- INTEGER PRIMARY KEY in SQLite auto-increments (1, 2, 3, ...)
    -- 🔍 PENTEST NOTE: Auto-increment IDs can reveal how many users exist.
    --    If your account is ID 1547, there are probably ~1547 users.
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    -- 'username' stores the login name
    -- NOT NULL means this field CANNOT be empty
    -- UNIQUE means no two users can have the same username
    username TEXT NOT NULL UNIQUE,

    -- 'password' stores the password
    -- ⚠️  SECURITY FLAW: We're storing passwords in PLAIN TEXT here!
    -- In the real world, passwords should be HASHED (we'll cover this later).
    -- As a pentester, you'd be amazed how often you find plaintext passwords.
    password TEXT NOT NULL,

    -- 'email' stores the user's email address
    email TEXT NOT NULL,

    -- 'role' defines the user's access level
    -- 🔍 PENTEST NOTE: Look for roles like 'admin', 'superuser', 'root'
    --    Privilege escalation = changing your role from 'user' to 'admin'
    role TEXT DEFAULT 'user',

    -- 'created_at' records when the account was created
    -- DEFAULT sets an automatic value if none is provided
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- Create a table for storing sensitive financial data
-- 🔍 PENTEST NOTE: This is PCI DSS territory — credit card data is HIGH VALUE

CREATE TABLE IF NOT EXISTS credit_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    
    -- Foreign key linking to the users table
    -- This creates a RELATIONSHIP between tables
    -- 🔍 PENTEST NOTE: Understanding relationships helps you chain data together.
    --    "Give me all credit cards belonging to admin users" — that's a JOIN.
    user_id INTEGER NOT NULL,
    
    -- Card details — in real apps, these should be ENCRYPTED
    -- ⚠️  SECURITY FLAW: Storing card numbers in plaintext!
    card_number TEXT NOT NULL,
    card_holder TEXT NOT NULL,
    expiry_date TEXT NOT NULL,
    
    -- CVV should NEVER be stored, even encrypted (PCI DSS violation)
    -- ⚠️  SECURITY FLAW: Storing CVV!
    cvv TEXT NOT NULL,

    -- Link this card to a user
    FOREIGN KEY (user_id) REFERENCES users(id)
);


-- Create a session tokens table
-- 🔍 PENTEST NOTE: Session tokens are how apps remember you're logged in.
--    Stealing a session token = stealing someone's logged-in session.
--    This is called SESSION HIJACKING.

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    
    -- The session token — usually a long random string
    -- Example: "a4f8bc3d9e7f1a2b5c8d0e3f6a9b2c5d"
    session_token TEXT NOT NULL UNIQUE,
    
    -- IP address of the user who created this session
    -- 🔍 PENTEST NOTE: If you find session tokens, the IP tells you
    --    who the session belongs to and where they connected from.
    ip_address TEXT,
    
    -- When the session was created and when it expires
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    
    -- Is this session still active?
    is_active INTEGER DEFAULT 1,

    FOREIGN KEY (user_id) REFERENCES users(id)
);


-- Create an audit log table
-- 🔍 PENTEST NOTE: Audit logs track what users do. As a pentester:
--    - Logs can reveal attack patterns and vulnerabilities
--    - Logs might contain sensitive data (passwords in error messages!)
--    - Attackers try to DELETE logs to cover their tracks
--    - Defenders use logs to DETECT attacks

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    
    -- What action was performed?
    -- Examples: 'LOGIN', 'LOGOUT', 'VIEW_PROFILE', 'CHANGE_PASSWORD'
    action TEXT NOT NULL,
    
    -- Additional details about the action
    -- ⚠️  SECURITY FLAW: Sometimes sensitive data ends up in log details!
    details TEXT,
    
    ip_address TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id)
);


-- Create a password reset tokens table
-- 🔍 PENTEST NOTE: Password reset flows are a COMMON attack vector!
--    - Predictable tokens can be guessed
--    - Tokens that don't expire can be reused
--    - Email-based resets can be intercepted

CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    
    -- The reset token sent to the user's email
    reset_token TEXT NOT NULL UNIQUE,
    
    -- When was this token created and does it expire?
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    
    -- Has this token been used already?
    used INTEGER DEFAULT 0,

    FOREIGN KEY (user_id) REFERENCES users(id)
);


-- ============================================================================
-- CONCEPT 3: Viewing Your Database Structure
-- ============================================================================
-- These commands help you explore a database — essential for pentesting!
--
-- .tables              — List all tables in the database
-- .schema              — Show the CREATE TABLE statements for all tables
-- .schema users        — Show structure of a specific table
-- .headers on          — Show column names in query results
-- .mode column         — Format output in neat columns
--
-- 🔍 PENTEST NOTE: When you get access to a database, the FIRST thing
--    you do is run .tables and .schema to understand what data exists.
-- ============================================================================


-- ============================================================================
-- 📝 EXERCISES FOR STUDENTS:
-- ============================================================================
-- 
-- 1. Run this SQL file to create the database:
--    sqlite3 pentest_lab.db < 01_create_database.sql
--
-- 2. Open the database and explore it:
--    sqlite3 pentest_lab.db
--    .tables
--    .schema
--
-- 3. CHALLENGE: Create a new table called "api_keys" with columns:
--    - id (primary key)
--    - user_id (foreign key to users)
--    - api_key (text, unique)
--    - permissions (text)
--    - created_at (timestamp)
--    Think about: Why would API keys be valuable to an attacker?
--
-- 4. DISCUSSION: Look at the security flaws marked with ⚠️ above.
--    List all the security problems you can find. How would you fix them?
-- ============================================================================
