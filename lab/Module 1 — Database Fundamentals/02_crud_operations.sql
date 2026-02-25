-- ============================================================================
-- MODULE 1, LAB 2: CRUD Operations — The Four Pillars of Database Interaction
-- ============================================================================
--
-- 🎯 OBJECTIVE: Master INSERT, SELECT, UPDATE, DELETE — the bread and butter
--               of database interaction and SQL injection.
--
-- 💡 WHY THIS MATTERS FOR PENTESTERS:
--    - SQL injection attacks are built on these exact commands
--    - INSERT injection: Create admin accounts
--    - SELECT injection: Steal data from the database  
--    - UPDATE injection: Change passwords, elevate privileges
--    - DELETE injection: Destroy data, cover tracks
--
-- 📝 HOW TO RUN:
--    sqlite3 pentest_lab.db < 02_crud_operations.sql
--
--    Or copy-paste sections interactively into:
--    sqlite3 pentest_lab.db
-- ============================================================================


-- ============================================================================
-- PART 1: INSERT — Adding Data to the Database
-- ============================================================================
-- INSERT adds new rows to a table.
-- Syntax: INSERT INTO table_name (columns) VALUES (values);
--
-- 🔍 PENTEST NOTE: If you can inject an INSERT statement, you can:
--    - Create a new admin user
--    - Add a backdoor session token  
--    - Insert malicious data that gets executed later (Stored XSS)
-- ============================================================================

-- Let's populate our users table with sample data
-- Notice we're inserting passwords in PLAIN TEXT — this is intentionally insecure!

INSERT INTO users (username, password, email, role) VALUES 
    ('admin', 'admin123', 'admin@company.com', 'admin');
    -- ⚠️ FLAW 1: The admin password is incredibly weak!
    -- ⚠️ FLAW 2: The password is stored in plaintext!

INSERT INTO users (username, password, email, role) VALUES 
    ('john_doe', 'password123', 'john@company.com', 'user');
    -- ⚠️ FLAW: "password123" is one of the most common passwords in the world

INSERT INTO users (username, password, email, role) VALUES 
    ('jane_smith', 'letmein', 'jane@company.com', 'user');

INSERT INTO users (username, password, email, role) VALUES 
    ('bob_wilson', 'qwerty', 'bob@company.com', 'manager');

INSERT INTO users (username, password, email, role) VALUES 
    ('alice_jones', 'iloveyou', 'alice@company.com', 'user');

INSERT INTO users (username, password, email, role) VALUES 
    ('charlie_brown', 'trustno1', 'charlie@company.com', 'user');

INSERT INTO users (username, password, email, role) VALUES 
    ('dave_miller', 'dragon', 'dave@company.com', 'user');

INSERT INTO users (username, password, email, role) VALUES 
    ('eve_davis', 'monkey123', 'eve@company.com', 'user');

-- 🔍 PENTEST NOTE: All of these passwords are from real-world password leaks!
-- The "rockyou.txt" wordlist contains millions of leaked passwords.
-- Pentesters use these lists for brute force and dictionary attacks.


-- Insert some credit card data (obviously fake!)
INSERT INTO credit_cards (user_id, card_number, card_holder, expiry_date, cvv) VALUES
    (1, '4111111111111111', 'Admin User', '12/2027', '123'),
    (2, '5500000000000004', 'John Doe', '06/2026', '456'),
    (3, '340000000000009', 'Jane Smith', '09/2028', '789');


-- Insert some session tokens
INSERT INTO sessions (user_id, session_token, ip_address, expires_at, is_active) VALUES
    (1, 'abc123def456ghi789jkl012mno345pqr', '192.168.1.100', '2026-12-31', 1),
    (2, 'xyz789uvw456rst123opq890nml567ijk', '192.168.1.101', '2026-12-31', 1),
    (3, 'aaa111bbb222ccc333ddd444eee555fff', '10.0.0.50', '2026-06-15', 0);

-- 🔍 PENTEST NOTE: Notice the session tokens above are NOT random enough.
-- Real session tokens should be cryptographically random.
-- Weak tokens can be predicted or brute-forced!


-- Insert audit log entries
INSERT INTO audit_log (user_id, action, details, ip_address) VALUES
    (1, 'LOGIN', 'Admin login successful', '192.168.1.100'),
    (2, 'LOGIN', 'User login successful', '192.168.1.101'),
    (2, 'VIEW_PROFILE', 'Viewed own profile', '192.168.1.101'),
    (1, 'CHANGE_PASSWORD', 'Changed password from admin123 to admin456', '192.168.1.100');
    -- ⚠️ MAJOR FLAW: The old AND new password are stored in the log!
    -- This is more common than you'd think in real applications.


-- ============================================================================
-- PART 2: SELECT — Retrieving Data from the Database
-- ============================================================================
-- SELECT is the most important SQL command for pentesters.
-- This is what you use during SQL injection to EXTRACT data.
--
-- Syntax: SELECT columns FROM table WHERE condition;
--
-- 🔍 PENTEST NOTE: When performing SQL injection, you're essentially
--    injecting a SELECT statement to pull out data the app wasn't
--    supposed to show you.
-- ============================================================================

-- Basic SELECT: Get all users
-- The asterisk (*) means "all columns"
SELECT * FROM users;

-- Select specific columns only
-- 🔍 PENTEST NOTE: During SQLi, you often extract specific columns
--    like username and password, not everything.
SELECT username, password, role FROM users;

-- WHERE clause: Filter results based on conditions
-- This is the basis of LOGIN QUERIES in web apps!
SELECT * FROM users WHERE username = 'admin' AND password = 'admin123';
-- 💡 The query above is EXACTLY what a vulnerable login form does!
-- It takes your input and plugs it directly into the WHERE clause.
-- If the query returns a row → you're logged in.
-- If it returns nothing → login failed.
--
-- 🔍 SQL INJECTION PREVIEW:
-- What if instead of 'admin123', you typed: ' OR '1'='1
-- The query becomes:
-- SELECT * FROM users WHERE username = 'admin' AND password = '' OR '1'='1'
-- Since '1'='1' is ALWAYS TRUE, this returns ALL users!
-- You've just bypassed the login. That's SQL injection.

-- Find all admin users
SELECT username, email FROM users WHERE role = 'admin';

-- Find users with weak passwords (password is shorter than 8 chars)
SELECT username, password FROM users WHERE LENGTH(password) < 8;

-- Count how many users exist
-- 🔍 PENTEST NOTE: Useful for reconnaissance — how big is the target?
SELECT COUNT(*) AS total_users FROM users;

-- Count users by role
SELECT role, COUNT(*) AS count FROM users GROUP BY role;


-- ============================================================================
-- PART 3: UPDATE — Modifying Existing Data
-- ============================================================================
-- UPDATE changes existing rows in a table.
-- Syntax: UPDATE table SET column = value WHERE condition;
--
-- ⚠️ WARNING: UPDATE without WHERE changes ALL rows!
--
-- 🔍 PENTEST NOTE: If you can inject an UPDATE statement, you can:
--    - Change the admin's password to something you know
--    - Elevate your own role from 'user' to 'admin'
--    - Modify financial data
-- ============================================================================

-- Change a user's password
-- 🔍 PENTEST SCENARIO: You've found an UPDATE injection point
--    and you change the admin's password to gain access.
UPDATE users SET password = 'hacked_password' WHERE username = 'admin';

-- Privilege escalation via UPDATE
-- 🔍 PENTEST SCENARIO: Changing your own role from 'user' to 'admin'
UPDATE users SET role = 'admin' WHERE username = 'john_doe';
-- Now john_doe has admin privileges! This is PRIVILEGE ESCALATION.

-- Let's reset john_doe back to normal for the rest of the labs
UPDATE users SET role = 'user' WHERE username = 'john_doe';
UPDATE users SET password = 'admin123' WHERE username = 'admin';


-- ============================================================================
-- PART 4: DELETE — Removing Data from the Database
-- ============================================================================
-- DELETE removes rows from a table.
-- Syntax: DELETE FROM table WHERE condition;
--
-- ⚠️ WARNING: DELETE without WHERE removes ALL rows!
--
-- 🔍 PENTEST NOTE: Attackers use DELETE to:
--    - Cover their tracks (delete audit logs)
--    - Destroy data (ransomware/sabotage)
--    - Remove competing backdoor accounts
-- ============================================================================

-- Delete a specific audit log entry (covering tracks)
-- 🔍 PENTEST NOTE: This is what attackers do after breaking in.
--    They delete the log entries that show their activity.
DELETE FROM audit_log WHERE details LIKE '%Changed password%';

-- ⚠️ DANGEROUS: This would delete EVERYTHING!
-- DELETE FROM users;  -- NEVER run this without WHERE (unless that's the goal)


-- ============================================================================
-- PART 5: Useful Reconnaissance Queries
-- ============================================================================
-- These are queries a pentester would run after gaining database access.
-- Think of this as "post-exploitation database enumeration."
-- ============================================================================

-- 🔍 RECON QUERY 1: Get all usernames and passwords
-- First thing to grab after compromising a database
SELECT username, password, email, role FROM users;

-- 🔍 RECON QUERY 2: Find admin/privileged accounts
SELECT * FROM users WHERE role IN ('admin', 'manager', 'superuser', 'root');

-- 🔍 RECON QUERY 3: Grab all credit card data
SELECT u.username, c.card_number, c.card_holder, c.expiry_date, c.cvv
FROM credit_cards c
JOIN users u ON c.user_id = u.id;

-- 🔍 RECON QUERY 4: Find active sessions (for session hijacking)
SELECT u.username, s.session_token, s.ip_address 
FROM sessions s 
JOIN users u ON s.user_id = u.id 
WHERE s.is_active = 1;

-- 🔍 RECON QUERY 5: Check the audit log for sensitive info
SELECT * FROM audit_log WHERE details LIKE '%password%';

-- 🔍 RECON QUERY 6: Find the most recent logins
SELECT u.username, a.ip_address, a.timestamp 
FROM audit_log a 
JOIN users u ON a.user_id = u.id 
WHERE a.action = 'LOGIN' 
ORDER BY a.timestamp DESC;


-- ============================================================================
-- 📝 EXERCISES FOR STUDENTS:
-- ============================================================================
--
-- 1. Write a query to find all users whose email ends with '@company.com'
--    Hint: Use the LIKE operator with a wildcard (%)
--
-- 2. Write a query to find the user with the LONGEST password.
--    Hint: Use ORDER BY LENGTH(password) DESC LIMIT 1
--
-- 3. Insert a new user called 'hacker' with the role 'admin'.
--    Then write a query to prove it worked.
--    This simulates creating a backdoor account!
--
-- 4. Write a DELETE statement that removes all expired sessions.
--    Hint: WHERE expires_at < CURRENT_TIMESTAMP AND is_active = 0
--
-- 5. CHALLENGE: Write a single query that shows:
--    - Each user's name
--    - How many credit cards they have
--    - Whether they have any active sessions
--    Hint: You'll need JOINs and GROUP BY
--
-- 6. DISCUSSION: If you were a pentester who just compromised this database,
--    what would be the most valuable data to extract first? Why?
-- ============================================================================
