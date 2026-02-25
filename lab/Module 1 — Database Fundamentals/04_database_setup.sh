#!/bin/bash
# ============================================================================
# MODULE 1, LAB 4: Automated Database Setup Script
# ============================================================================
#
# 🎯 OBJECTIVE: Learn how Bash scripts can automate database operations.
#               This script builds the entire lab database in one command.
#
# 💡 WHY THIS MATTERS FOR PENTESTERS:
#    - Automation is KEY in pentesting — you can't do everything manually
#    - Bash scripts help you quickly set up test environments
#    - Post-exploitation scripts automate database extraction
#    - You'll write scripts like this for your pentesting toolkit
#
# 📝 HOW TO RUN:
#    chmod +x 04_database_setup.sh   # Make it executable (first time only)
#    ./04_database_setup.sh           # Run it
#
# ============================================================================

# ---- COLOR CODES FOR PRETTY OUTPUT ----
# These ANSI escape codes add colors to terminal output.
# As a pentester, making your tools look professional matters!
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # NC = No Color (resets to default)

# ---- CONFIGURATION ----
# Store the database name in a variable so it's easy to change
DB_NAME="pentest_lab.db"

# Get the directory where this script is located
# This ensures the script works no matter where you run it from
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo -e "${CYAN}============================================${NC}"
echo -e "${CYAN}  🛡️  Pentest Lab — Database Setup Script  ${NC}"
echo -e "${CYAN}============================================${NC}"
echo ""

# ---- STEP 1: CHECK PREREQUISITES ----
# Before doing anything, verify that sqlite3 is installed.
# The 'command -v' checks if a command exists on the system.
# 🔍 PENTEST NOTE: Always check prerequisites in your scripts!
#    A script that fails silently is worse than useless.

echo -e "${YELLOW}[*] Checking prerequisites...${NC}"

if ! command -v sqlite3 &> /dev/null; then
    # 'command -v sqlite3' checks if sqlite3 exists
    # '&> /dev/null' suppresses output (we just want the exit code)
    echo -e "${RED}[!] ERROR: sqlite3 is not installed!${NC}"
    echo -e "${RED}[!] Install it with: sudo apt install sqlite3${NC}"
    exit 1  # Exit code 1 = error
fi
echo -e "${GREEN}[+] sqlite3 found: $(sqlite3 --version)${NC}"

# Check if Python3 is available (we'll need it for later modules)
if ! command -v python3 &> /dev/null; then
    echo -e "${YELLOW}[!] WARNING: python3 not found. Some labs require Python 3.${NC}"
else
    echo -e "${GREEN}[+] python3 found: $(python3 --version)${NC}"
fi

echo ""

# ---- STEP 2: CLEAN UP OLD DATABASE ----
# If the database already exists, remove it to start fresh.
# The -f flag in rm means "force" — don't ask for confirmation.

echo -e "${YELLOW}[*] Setting up database...${NC}"

if [ -f "$SCRIPT_DIR/$DB_NAME" ]; then
    # -f checks if the file exists
    echo -e "${YELLOW}[*] Removing existing database...${NC}"
    rm -f "$SCRIPT_DIR/$DB_NAME"
    echo -e "${GREEN}[+] Old database removed.${NC}"
fi

# ---- STEP 3: CREATE TABLES ----
# We use a 'heredoc' (<<EOF ... EOF) to pass multiple SQL commands to sqlite3.
# This is a cleaner way to execute SQL than running separate commands.

echo -e "${YELLOW}[*] Creating tables...${NC}"

sqlite3 "$SCRIPT_DIR/$DB_NAME" <<'EOF'
-- Enable foreign key support (SQLite doesn't enforce them by default!)
-- 🔍 PENTEST NOTE: Many SQLite databases don't enforce foreign keys.
-- This means you can insert invalid references — useful for injection!
PRAGMA foreign_keys = ON;

-- Create users table
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT DEFAULT 'user',
    is_active INTEGER DEFAULT 1,
    failed_login_attempts INTEGER DEFAULT 0,
    last_login TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create credit cards table
CREATE TABLE IF NOT EXISTS credit_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    card_number TEXT NOT NULL,
    card_holder TEXT NOT NULL,
    expiry_date TEXT NOT NULL,
    cvv TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Create sessions table
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    session_token TEXT NOT NULL UNIQUE,
    ip_address TEXT,
    user_agent TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    is_active INTEGER DEFAULT 1,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Create audit log table
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action TEXT NOT NULL,
    details TEXT,
    ip_address TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Create password resets table
CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    reset_token TEXT NOT NULL UNIQUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    used INTEGER DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Create API keys table (bonus)
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    api_key TEXT NOT NULL UNIQUE,
    description TEXT,
    permissions TEXT DEFAULT 'read',
    is_active INTEGER DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
EOF

echo -e "${GREEN}[+] Tables created successfully!${NC}"

# ---- STEP 4: INSERT SAMPLE DATA ----
echo -e "${YELLOW}[*] Inserting sample data...${NC}"

sqlite3 "$SCRIPT_DIR/$DB_NAME" <<'EOF'
-- Insert users with intentionally weak passwords
-- These represent common real-world security failures
INSERT INTO users (username, password, email, role) VALUES 
    ('admin', 'admin123', 'admin@megacorp.com', 'admin'),
    ('john_doe', 'password123', 'john@megacorp.com', 'user'),
    ('jane_smith', 'letmein', 'jane@megacorp.com', 'user'),
    ('bob_wilson', 'qwerty', 'bob@megacorp.com', 'manager'),
    ('alice_jones', 'iloveyou', 'alice@megacorp.com', 'user'),
    ('charlie_brown', 'trustno1', 'charlie@megacorp.com', 'user'),
    ('dave_miller', 'dragon', 'dave@megacorp.com', 'user'),
    ('eve_davis', 'monkey123', 'eve@megacorp.com', 'user'),
    ('frank_white', 'abc123', 'frank@megacorp.com', 'user'),
    ('grace_lee', 'sunshine', 'grace@megacorp.com', 'user'),
    ('hank_taylor', 'master', 'hank@megacorp.com', 'manager'),
    ('iris_chen', 'welcome1', 'iris@megacorp.com', 'user'),
    ('jack_ryan', 'P@ssw0rd!2024', 'jack@megacorp.com', 'security'),
    ('karen_hall', 'football', 'karen@megacorp.com', 'user'),
    ('leo_garcia', 'shadow', 'leo@megacorp.com', 'user');

-- Insert credit card data
INSERT INTO credit_cards (user_id, card_number, card_holder, expiry_date, cvv) VALUES
    (1, '4111111111111111', 'Admin User', '12/2027', '123'),
    (2, '5500000000000004', 'John Doe', '06/2026', '456'),
    (3, '340000000000009', 'Jane Smith', '09/2028', '789'),
    (4, '6011111111111117', 'Bob Wilson', '03/2027', '321'),
    (11, '4222222222222', 'Hank Taylor', '11/2026', '654');

-- Insert session tokens
INSERT INTO sessions (user_id, session_token, ip_address, user_agent, expires_at, is_active) VALUES
    (1, 'admin_sess_abc123def456', '192.168.1.100', 'Mozilla/5.0 (Linux)', '2026-12-31', 1),
    (2, 'user_sess_xyz789uvw456', '192.168.1.101', 'Mozilla/5.0 (Windows)', '2026-12-31', 1),
    (3, 'user_sess_aaa111bbb222', '10.0.0.50', 'Mozilla/5.0 (macOS)', '2025-06-15', 0),
    (4, 'mgr_sess_ccc333ddd444', '172.16.0.25', 'Mozilla/5.0 (Linux)', '2026-12-31', 1),
    (13, 'sec_sess_eee555fff666', '10.10.10.50', 'Mozilla/5.0 (Kali Linux)', '2026-12-31', 1);

-- Insert audit log entries
INSERT INTO audit_log (user_id, action, details, ip_address) VALUES
    (1, 'LOGIN', 'Admin login successful', '192.168.1.100'),
    (2, 'LOGIN', 'User login successful', '192.168.1.101'),
    (2, 'LOGIN_FAILED', 'Wrong password for john_doe', '10.0.0.99'),
    (2, 'LOGIN_FAILED', 'Wrong password for john_doe', '10.0.0.99'),
    (2, 'LOGIN_FAILED', 'Wrong password for john_doe', '10.0.0.99'),
    (NULL, 'LOGIN_FAILED', 'Username not found: administrator', '10.0.0.99'),
    (1, 'CHANGE_PASSWORD', 'Password changed from admin123 to admin456', '192.168.1.100'),
    (3, 'VIEW_PROFILE', 'Viewed own profile', '10.0.0.50'),
    (4, 'VIEW_USERS', 'Manager viewed user list', '172.16.0.25'),
    (1, 'CREATE_USER', 'Created new user: intern_mike', '192.168.1.100');

-- Insert API keys
INSERT INTO api_keys (user_id, api_key, description, permissions) VALUES
    (1, 'ak_admin_SUPERSECRETKEY123', 'Admin full access key', 'read,write,delete'),
    (4, 'ak_mgr_MANAGERKEY456', 'Manager reporting key', 'read,write'),
    (13, 'ak_sec_SECURITYKEY789', 'Security scanner key', 'read');

-- Insert password reset tokens
INSERT INTO password_resets (user_id, reset_token, expires_at) VALUES
    (5, 'reset_12345', '2026-03-01'),
    (7, 'reset_67890', '2025-01-01');
EOF

echo -e "${GREEN}[+] Sample data inserted!${NC}"

# ---- STEP 5: VERIFY THE DATABASE ----
echo ""
echo -e "${YELLOW}[*] Verifying database setup...${NC}"
echo ""

# Show all tables in the database
echo -e "${BLUE}--- Tables in database ---${NC}"
sqlite3 "$SCRIPT_DIR/$DB_NAME" ".tables"
echo ""

# Count records in each table
echo -e "${BLUE}--- Record counts ---${NC}"
for table in users credit_cards sessions audit_log api_keys password_resets; do
    # This loop iterates over each table name and counts its rows
    count=$(sqlite3 "$SCRIPT_DIR/$DB_NAME" "SELECT COUNT(*) FROM $table;")
    echo -e "  ${GREEN}$table${NC}: $count records"
done
echo ""

# Show a preview of the users table
echo -e "${BLUE}--- Users Preview (first 5) ---${NC}"
sqlite3 -header -column "$SCRIPT_DIR/$DB_NAME" \
    "SELECT id, username, role, email FROM users LIMIT 5;"
echo ""

# ---- STEP 6: DISPLAY SUCCESS MESSAGE ----
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}  ✅ Database setup complete!               ${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo -e "Database location: ${CYAN}$SCRIPT_DIR/$DB_NAME${NC}"
echo ""
echo -e "To open the database:"
echo -e "  ${CYAN}sqlite3 $SCRIPT_DIR/$DB_NAME${NC}"
echo ""
echo -e "Quick commands once inside sqlite3:"
echo -e "  ${CYAN}.tables${NC}              — List all tables"
echo -e "  ${CYAN}.schema${NC}              — Show table structures"
echo -e "  ${CYAN}.headers on${NC}           — Show column headers"
echo -e "  ${CYAN}.mode column${NC}          — Pretty column output"
echo -e "  ${CYAN}SELECT * FROM users;${NC}  — View all users"
echo ""
echo -e "${YELLOW}Happy hacking! 🎯${NC}"
