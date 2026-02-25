-- ============================================================================
-- MODULE 1, LAB 3: Advanced Queries — JOINs, Subqueries, and Aggregations
-- ============================================================================
--
-- 🎯 OBJECTIVE: Learn advanced SQL techniques that are essential for
--               extracting complex data during penetration tests.
--
-- 💡 WHY THIS MATTERS FOR PENTESTERS:
--    - UNION-based SQL injection uses these exact techniques
--    - JOINs help you correlate data across tables
--    - Subqueries let you nest attacks inside attacks
--    - Understanding these helps you write better SQLi payloads
--
-- 📝 HOW TO RUN:
--    sqlite3 pentest_lab.db < 03_advanced_queries.sql
-- ============================================================================


-- ============================================================================
-- PART 1: JOINs — Combining Data from Multiple Tables
-- ============================================================================
-- JOINs let you combine rows from two or more tables based on a related column.
--
-- Types of JOINs:
--   INNER JOIN — Only rows that match in BOTH tables
--   LEFT JOIN  — All rows from left table + matching rows from right
--   RIGHT JOIN — All rows from right table + matching rows from left (not in SQLite)
--   CROSS JOIN — Every combination of rows from both tables
--
-- 🔍 PENTEST NOTE: JOINs are how you extract RELATED data.
--    "Show me admin usernames AND their credit card numbers"
--    That requires joining the users table with the credit_cards table.
-- ============================================================================

-- INNER JOIN: Get all users and their credit cards
-- Only shows users who HAVE credit cards
SELECT 
    u.username,        -- From the users table
    u.email,
    c.card_number,     -- From the credit_cards table
    c.expiry_date
FROM users u                           -- 'u' is an ALIAS (shortcut) for users
INNER JOIN credit_cards c ON u.id = c.user_id;  -- 'c' is alias for credit_cards
-- The ON clause defines HOW the tables are related:
-- users.id must equal credit_cards.user_id

-- LEFT JOIN: Get ALL users, even those without credit cards
-- Users without cards will show NULL for card columns
SELECT 
    u.username,
    u.role,
    c.card_number
FROM users u
LEFT JOIN credit_cards c ON u.id = c.user_id;
-- 🔍 PENTEST NOTE: LEFT JOIN is useful to find accounts WITHOUT certain data.
-- "Which admin users DON'T have 2FA enabled?" — gaps in security.

-- Multiple JOINs: Get user info + their sessions + their credit cards
-- This is a FULL PICTURE of each user
SELECT 
    u.username,
    u.role,
    s.session_token,
    s.ip_address,
    c.card_number
FROM users u
LEFT JOIN sessions s ON u.id = s.user_id AND s.is_active = 1
LEFT JOIN credit_cards c ON u.id = c.user_id;


-- ============================================================================
-- PART 2: UNION — Combining Results from Multiple Queries
-- ============================================================================
-- UNION combines the results of two or more SELECT statements.
-- Each SELECT must have the SAME number of columns.
--
-- 🔍 PENTEST NOTE: UNION is the SECRET WEAPON of SQL injection!
--    UNION-based SQLi works by appending YOUR query to the app's query.
--    
--    Example: A vulnerable search that does:
--    SELECT name, price FROM products WHERE id = [USER_INPUT]
--    
--    Attacker inputs: 1 UNION SELECT username, password FROM users
--    
--    The result combines product data WITH stolen credentials!
--    But it only works if you match the number of columns — that's why
--    understanding UNION is critical.
-- ============================================================================

-- Basic UNION: Combine two result sets
-- Both queries must return the SAME number of columns
SELECT username AS info, role AS detail FROM users
UNION
SELECT card_number AS info, card_holder AS detail FROM credit_cards;
-- 🔍 PENTEST NOTE: See how we combined users and credit card data?
-- This is exactly what happens in a UNION-based SQL injection attack!

-- UNION ALL keeps duplicates (UNION removes them)
SELECT role FROM users
UNION ALL
SELECT role FROM users;
-- UNION ALL is faster because it doesn't check for duplicates


-- ============================================================================
-- PART 3: Subqueries — Queries Inside Queries
-- ============================================================================
-- A subquery is a query nested inside another query.
-- The inner query runs first, and its result is used by the outer query.
--
-- 🔍 PENTEST NOTE: Subqueries enable complex data extraction.
--    "Get all sessions belonging to admin users" requires knowing
--    which user IDs are admins first, then finding their sessions.
-- ============================================================================

-- Subquery in WHERE: Find sessions belonging to admin users
SELECT session_token, ip_address 
FROM sessions 
WHERE user_id IN (
    -- This inner query runs first: find all admin user IDs
    SELECT id FROM users WHERE role = 'admin'
);
-- 🔍 PENTEST NOTE: This is how you chain data extraction.
-- Step 1: Find who the admins are
-- Step 2: Grab their sessions
-- Now you can hijack an admin session!

-- Subquery in SELECT: Show each user's total credit cards
SELECT 
    username,
    role,
    (SELECT COUNT(*) FROM credit_cards WHERE user_id = users.id) AS num_cards
FROM users;

-- Subquery in FROM: Treat a query result as a temporary table
SELECT role, avg_password_length
FROM (
    SELECT 
        role,
        AVG(LENGTH(password)) AS avg_password_length
    FROM users
    GROUP BY role
) AS password_stats
WHERE avg_password_length < 10;
-- 🔍 PENTEST NOTE: This tells you which user roles have the shortest
-- passwords on average — those are your easiest brute force targets!


-- ============================================================================
-- PART 4: Aggregation Functions — Summarizing Data
-- ============================================================================
-- Aggregation functions calculate a single value from a set of rows.
--
-- COUNT() — How many rows
-- SUM()   — Add up values
-- AVG()   — Calculate average
-- MIN()   — Smallest value
-- MAX()   — Largest value
-- GROUP_CONCAT() — Combine text from multiple rows
--
-- 🔍 PENTEST NOTE: Aggregations help you do RECONNAISSANCE.
--    "How many admin users?" "What's the shortest password?" 
--    "List ALL usernames in one line?"
-- ============================================================================

-- COUNT: How many users of each role?
SELECT role, COUNT(*) AS user_count 
FROM users 
GROUP BY role 
ORDER BY user_count DESC;

-- GROUP_CONCAT: Get all usernames in one comma-separated string
SELECT GROUP_CONCAT(username, ', ') AS all_usernames FROM users;
-- 🔍 PENTEST NOTE: GROUP_CONCAT is incredibly useful in SQLi!
-- When the app only shows ONE result, GROUP_CONCAT lets you
-- extract ALL data in a single row!

-- Example: Get all passwords in one go
SELECT GROUP_CONCAT(username || ':' || password, ' | ') AS credentials 
FROM users;
-- Output: admin:admin123 | john_doe:password123 | jane_smith:letmein | ...
-- 🔍 PENTEST NOTE: One query, ALL credentials. This is what attackers do.

-- MIN/MAX: Find the shortest and longest passwords
SELECT 
    MIN(LENGTH(password)) AS shortest_password,
    MAX(LENGTH(password)) AS longest_password,
    AVG(LENGTH(password)) AS average_password_length
FROM users;


-- ============================================================================
-- PART 5: HAVING — Filter Groups (not individual rows)
-- ============================================================================
-- WHERE filters BEFORE grouping, HAVING filters AFTER grouping.
-- ============================================================================

-- Find IP addresses that have more than 1 login attempt
-- 🔍 PENTEST NOTE: This detects potential brute force attacks!
SELECT 
    ip_address, 
    COUNT(*) AS login_attempts 
FROM audit_log 
WHERE action = 'LOGIN' 
GROUP BY ip_address 
HAVING login_attempts > 1;


-- ============================================================================
-- PART 6: LIKE and Pattern Matching — Searching for Specific Data
-- ============================================================================
-- LIKE lets you search for patterns in text.
-- % = matches any number of characters (wildcard)
-- _ = matches exactly one character
--
-- 🔍 PENTEST NOTE: Pattern matching helps you find sensitive data
--    hidden in large databases.
-- ============================================================================

-- Find all users with 'password' in their password (terrible security!)
SELECT username, password FROM users WHERE password LIKE '%password%';

-- Find emails from a specific domain
SELECT username, email FROM users WHERE email LIKE '%@company.com';

-- Find audit entries mentioning passwords
SELECT * FROM audit_log WHERE details LIKE '%password%';
-- 🔍 PENTEST NOTE: Search logs for sensitive keywords like:
-- 'password', 'token', 'secret', 'key', 'credit', 'ssn', 'admin'


-- ============================================================================
-- PART 7: ORDER BY and LIMIT — Controlling Output
-- ============================================================================

-- Get the 3 most recently created users
SELECT username, created_at FROM users ORDER BY created_at DESC LIMIT 3;

-- OFFSET: Skip the first N results (useful for pagination attacks)
-- 🔍 PENTEST NOTE: Some apps use LIMIT/OFFSET for pagination.
-- You can manipulate these to access pages you shouldn't see.
SELECT username FROM users ORDER BY id LIMIT 3 OFFSET 2;


-- ============================================================================
-- PART 8: CASE Statements — Conditional Logic in Queries
-- ============================================================================

-- Classify password strength directly in SQL
SELECT 
    username,
    password,
    CASE
        WHEN LENGTH(password) < 6 THEN '🔴 CRITICAL — Too Short!'
        WHEN LENGTH(password) < 8 THEN '🟠 WEAK — Below Minimum'
        WHEN LENGTH(password) < 12 THEN '🟡 MODERATE — Could Be Better'
        ELSE '🟢 ACCEPTABLE — Decent Length'
    END AS password_strength
FROM users;
-- 🔍 PENTEST NOTE: This kind of analysis helps you prioritize which
-- accounts to target. The weakest passwords get attacked first!


-- ============================================================================
-- 📝 EXERCISES FOR STUDENTS:
-- ============================================================================
--
-- 1. Write a JOIN query that shows all audit log entries with the
--    username (not user_id) of who performed each action.
--
-- 2. Write a UNION query that combines all usernames and all email
--    addresses into a single column called "data_extracted".
--    (Simulating a UNION-based SQL injection data dump)
--
-- 3. Using a subquery, find all credit cards belonging to users
--    whose passwords are shorter than 8 characters.
--
-- 4. Use GROUP_CONCAT to create a single string containing all
--    session tokens. Why would an attacker want this?
--
-- 5. Write a query that finds users who have BOTH a credit card
--    AND an active session. These are the highest-value targets.
--
-- 6. CHALLENGE: Write a query that creates a "risk score" for each
--    user based on: password length, role, number of credit cards,
--    and whether they have an active session. Higher = more at risk.
-- ============================================================================
