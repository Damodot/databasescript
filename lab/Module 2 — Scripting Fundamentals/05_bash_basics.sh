#!/bin/bash
# ============================================================================
# MODULE 2, LAB 5: Bash Scripting Basics for Pentesters
# ============================================================================
#
# 🎯 OBJECTIVE: Learn Bash scripting fundamentals that every pentester needs.
#               Bash is the language of Linux, and Linux is the OS of hacking.
#
# 💡 WHY THIS MATTERS FOR PENTESTERS:
#    - Most pentesting tools run on Linux (Kali, Parrot OS)
#    - Bash scripts automate repetitive tasks during engagements
#    - Post-exploitation often requires writing quick Bash scripts
#    - You'll chain tools together using Bash pipes and scripts
#
# 📝 HOW TO RUN:
#    chmod +x 05_bash_basics.sh
#    ./05_bash_basics.sh
# ============================================================================


# ============================================================================
# PART 1: Variables and User Input
# ============================================================================
# Variables store data that your script can use later.
# In Bash, you assign with = (NO SPACES around =!)
# You access a variable with $ prefix.
# ============================================================================

echo "============================================"
echo "  🔧 Bash Scripting Basics for Pentesters"
echo "============================================"
echo ""

# Define variables (no spaces around the = sign!)
TARGET="192.168.1.1"          # Target IP — always define your target
WORDLIST="/usr/share/wordlists/rockyou.txt"  # Standard wordlist path
OUTPUT_DIR="./scan_results"   # Where to save output

# Print variables using echo and $
echo "[*] Target: $TARGET"
echo "[*] Wordlist: $WORDLIST"
echo "[*] Output Dir: $OUTPUT_DIR"
echo ""

# Read input from the user
# 🔍 PENTEST NOTE: Interactive scripts are great for engagement tools.
#    You can build menus that let you select attacks quickly.
echo -n "[?] Enter a target IP to scan (or press Enter for default): "
read USER_TARGET

# If the user didn't type anything, use the default
# -z checks if a string is empty
if [ -z "$USER_TARGET" ]; then
    USER_TARGET="$TARGET"
    echo "[*] Using default target: $USER_TARGET"
else
    echo "[*] Target set to: $USER_TARGET"
fi
echo ""


# ============================================================================
# PART 2: Conditional Statements (if/elif/else)
# ============================================================================
# Conditionals let your script make decisions.
#
# 🔍 PENTEST NOTE: You'll use conditionals to:
#    - Check if a target is alive before scanning
#    - Verify tools are installed before running them
#    - Parse command output and react to findings
# ============================================================================

echo "--- Checking environment ---"

# Check if a file exists (-f flag)
if [ -f "/etc/passwd" ]; then
    echo "[+] /etc/passwd exists (as expected on Linux)"
    # Count users — subtract system accounts
    TOTAL_USERS=$(wc -l < /etc/passwd)
    echo "[+] Total entries in /etc/passwd: $TOTAL_USERS"
else
    echo "[-] /etc/passwd not found (are you on Linux?)"
fi

# Check if a directory exists (-d flag)
if [ -d "$OUTPUT_DIR" ]; then
    echo "[+] Output directory already exists"
else
    echo "[*] Creating output directory: $OUTPUT_DIR"
    mkdir -p "$OUTPUT_DIR"
    # mkdir -p creates parent directories if needed
    echo "[+] Directory created!"
fi

# Check if a command/tool is installed
# 🔍 PENTEST NOTE: Always verify tools before trying to use them!
TOOLS=("sqlite3" "python3" "curl" "nmap" "grep" "awk")

echo ""
echo "--- Checking installed tools ---"
for tool in "${TOOLS[@]}"; do
    # 'command -v' returns the path of a command, or nothing if not found
    if command -v "$tool" &> /dev/null; then
        echo "[+] $tool — INSTALLED ✓"
    else
        echo "[-] $tool — NOT FOUND ✗"
    fi
done
echo ""


# ============================================================================
# PART 3: Loops — Automating Repetitive Tasks
# ============================================================================
# Loops let you repeat actions. Essential for:
#    - Scanning multiple targets
#    - Testing multiple passwords
#    - Processing multiple files
# ============================================================================

# FOR loop: Iterate over a list of items
echo "--- For Loop: Scanning Multiple Ports ---"
COMMON_PORTS=(21 22 23 25 53 80 110 143 443 445 3306 3389 5432 8080 8443)

echo "[*] Common ports to check:"
for port in "${COMMON_PORTS[@]}"; do
    echo "    Port $port"
done
echo ""

# FOR loop with range: Check a range of numbers
echo "--- For Loop: Checking IP Range ---"
echo "[*] Checking 192.168.1.1 through 192.168.1.5"
for i in $(seq 1 5); do
    # We're just printing here, but you could ping each IP
    echo "    [*] Would check: 192.168.1.$i"
done
echo ""

# WHILE loop: Keep running until a condition is false
echo "--- While Loop: Simulated Login Attempts ---"
# 🔍 PENTEST NOTE: Brute force attacks are essentially while loops!
#    Keep trying passwords until one works.
ATTEMPT=1
MAX_ATTEMPTS=5
PASSWORDS=("admin" "password" "123456" "letmein" "correct_password")

while [ $ATTEMPT -le $MAX_ATTEMPTS ]; do
    # Array index is 0-based, so subtract 1
    CURRENT_PASS="${PASSWORDS[$((ATTEMPT-1))]}"
    echo "    [Attempt $ATTEMPT/$MAX_ATTEMPTS] Trying password: $CURRENT_PASS"
    
    # Simulate checking the password
    if [ "$CURRENT_PASS" = "correct_password" ]; then
        echo "    [+] PASSWORD FOUND: $CURRENT_PASS"
        break  # Exit the loop — we found it!
    fi
    
    ATTEMPT=$((ATTEMPT + 1))
done
echo ""


# ============================================================================
# PART 4: Functions — Reusable Code Blocks
# ============================================================================
# Functions let you organize and reuse code.
# 🔍 PENTEST NOTE: Build a library of functions for common tasks:
#    - Port scanning, service detection, credential testing
# ============================================================================

# Define a function to check if a port is commonly exploitable
check_port_risk() {
    # $1 is the first argument passed to the function
    local port=$1
    
    case $port in
        21)   echo "[!] FTP — Check for anonymous login, known exploits" ;;
        22)   echo "[*] SSH — Try brute force, check for weak keys" ;;
        23)   echo "[!] Telnet — Cleartext protocol! Sniff credentials" ;;
        25)   echo "[*] SMTP — Check for open relay, user enumeration" ;;
        80)   echo "[*] HTTP — Web app testing! SQLi, XSS, etc." ;;
        443)  echo "[*] HTTPS — Same as HTTP but check SSL/TLS config" ;;
        445)  echo "[!] SMB — EternalBlue, null sessions, share enum" ;;
        3306) echo "[!] MySQL — Try default creds, check for remote access" ;;
        3389) echo "[*] RDP — Brute force, BlueKeep vulnerability" ;;
        *)    echo "[*] Port $port — Research required" ;;
    esac
}

echo "--- Function Demo: Port Risk Assessment ---"
for port in 21 22 80 445 3306; do
    check_port_risk $port
done
echo ""


# ============================================================================
# PART 5: Working with Files and Text Processing
# ============================================================================
# File manipulation and text processing are CORE pentesting skills.
# You'll constantly parse output from tools, logs, and data dumps.
# ============================================================================

echo "--- File Operations Demo ---"

# Write data to a file (> overwrites, >> appends)
echo "[*] Creating sample scan results..."
cat > "$OUTPUT_DIR/scan_results.txt" << 'SCANEOF'
192.168.1.1:22:open:SSH
192.168.1.1:80:open:HTTP
192.168.1.1:443:open:HTTPS
192.168.1.2:22:open:SSH
192.168.1.2:3306:open:MySQL
192.168.1.3:21:open:FTP
192.168.1.3:80:open:HTTP
192.168.1.3:445:open:SMB
192.168.1.4:22:closed:SSH
192.168.1.4:80:open:HTTP
192.168.1.5:3389:open:RDP
SCANEOF
echo "[+] Scan results saved to $OUTPUT_DIR/scan_results.txt"
echo ""

# GREP: Search for patterns in files
# 🔍 PENTEST NOTE: grep is your best friend for finding sensitive data!
echo "--- Grep Demo: Finding Open Ports ---"
echo "[*] Hosts with open HTTP (port 80):"
grep ":80:open" "$OUTPUT_DIR/scan_results.txt"
echo ""

echo "[*] Hosts with high-risk services (FTP, SMB, RDP):"
grep -E "(FTP|SMB|RDP)" "$OUTPUT_DIR/scan_results.txt"
# -E enables extended regex for the | (OR) operator
echo ""

# AWK: Extract specific fields from structured data
# 🔍 PENTEST NOTE: awk is incredibly powerful for parsing tool output
echo "--- Awk Demo: Extracting IP Addresses ---"
echo "[*] Unique IPs with open ports:"
grep ":open:" "$OUTPUT_DIR/scan_results.txt" | awk -F: '{print $1}' | sort -u
# -F: sets the field delimiter to colon
# {print $1} prints the first field (IP address)
# sort -u sorts and removes duplicates
echo ""

# SED: Find and replace in text
# 🔍 PENTEST NOTE: sed is great for cleaning up tool output
echo "--- Sed Demo: Formatting Output ---"
echo "[*] Reformatted scan results:"
sed 's/:/ | /g' "$OUTPUT_DIR/scan_results.txt" | head -5
# s/:/ | /g replaces all colons with " | "
echo ""

# CUT: Extract columns from delimited data
echo "--- Cut Demo: Extracting Services ---"
echo "[*] All detected services:"
cut -d: -f4 "$OUTPUT_DIR/scan_results.txt" | sort -u
# -d: sets delimiter to colon
# -f4 extracts the 4th field
echo ""


# ============================================================================
# PART 6: Piping and Chaining Commands
# ============================================================================
# The pipe (|) sends output of one command as input to the next.
# This is the UNIX philosophy: small tools that do one thing well,
# chained together to do complex things.
#
# 🔍 PENTEST NOTE: Piping is how you build one-liners that:
#    - Parse nmap output → extract IPs → feed to another tool
#    - Search log files → filter for attacks → count occurrences
# ============================================================================

echo "--- Piping Demo ---"

# Chain: find open ports → extract IPs → count unique IPs
UNIQUE_HOSTS=$(grep ":open:" "$OUTPUT_DIR/scan_results.txt" | \
               awk -F: '{print $1}' | \
               sort -u | \
               wc -l)
echo "[*] Total unique hosts with open ports: $UNIQUE_HOSTS"

# Chain: find open ports → extract service names → count each service
echo "[*] Service frequency:"
grep ":open:" "$OUTPUT_DIR/scan_results.txt" | \
    awk -F: '{print $4}' | \
    sort | \
    uniq -c | \
    sort -rn
# sort first, then uniq -c counts consecutive identical lines
# sort -rn sorts by number in reverse (highest first)
echo ""


# ============================================================================
# PART 7: Database Queries from Bash
# ============================================================================
# You can run SQL queries directly from Bash scripts!
# This is how you automate database extraction in post-exploitation.
# ============================================================================

echo "--- Database Queries from Bash ---"

# First, check if our lab database exists
LAB_DB="$(cd "$(dirname "$0")" && pwd)/../Module 1 — Database Fundamentals/pentest_lab.db"

if [ -f "$LAB_DB" ]; then
    echo "[*] Found lab database! Extracting data..."
    echo ""
    
    # Extract all usernames
    echo "[*] Extracting usernames:"
    sqlite3 "$LAB_DB" "SELECT username FROM users;" | while read username; do
        echo "    Found user: $username"
    done
    echo ""
    
    # Extract credentials and save to file
    echo "[*] Dumping credentials to file..."
    sqlite3 "$LAB_DB" "SELECT username || ':' || password FROM users;" \
        > "$OUTPUT_DIR/credentials_dump.txt"
    echo "[+] Credentials saved to $OUTPUT_DIR/credentials_dump.txt"
    
    # Count entries
    CRED_COUNT=$(wc -l < "$OUTPUT_DIR/credentials_dump.txt")
    echo "[+] Total credentials extracted: $CRED_COUNT"
else
    echo "[-] Lab database not found. Run 04_database_setup.sh first!"
    echo "    Expected location: $LAB_DB"
fi
echo ""


# ============================================================================
# PART 8: Creating a Simple Menu System
# ============================================================================
# Interactive menus make your tools user-friendly.
# 🔍 PENTEST NOTE: Many professional pentesting frameworks use menus.
#    Think of Metasploit, SET (Social Engineering Toolkit), etc.
# ============================================================================

echo "--- Menu Demo ---"
echo ""

show_menu() {
    echo "╔════════════════════════════════════╗"
    echo "║   🛡️  Mini Pentest Toolkit Menu    ║"
    echo "╠════════════════════════════════════╣"
    echo "║  1. Scan for open ports            ║"
    echo "║  2. Extract database credentials   ║"
    echo "║  3. Search logs for passwords      ║"
    echo "║  4. Generate report                ║"
    echo "║  5. Exit                           ║"
    echo "╚════════════════════════════════════╝"
}

# Display the menu (but don't wait for input in this demo)
show_menu
echo ""
echo "[*] (In a real tool, this would wait for user input with 'read')"
echo "[*] See the exercises below to build this into a working menu!"
echo ""


# ============================================================================
# CLEAN UP
# ============================================================================
echo "============================================"
echo "  ✅ Bash Basics Lab Complete!"
echo "============================================"
echo ""
echo "Files created in $OUTPUT_DIR/:"
ls -la "$OUTPUT_DIR/"
echo ""

# ============================================================================
# 📝 EXERCISES FOR STUDENTS:
# ============================================================================
#
# 1. Write a Bash script that takes an IP address as a command-line argument
#    ($1) and checks if common ports (22, 80, 443) are open using:
#    timeout 1 bash -c "echo >/dev/tcp/$IP/$PORT" 2>/dev/null
#
# 2. Write a script that reads a file of usernames (one per line) and
#    checks each one against the lab database to see if it exists.
#
# 3. Complete the menu system: Make each option actually DO something.
#    Use a while loop + case statement for the menu logic.
#
# 4. Write a script that parses the scan_results.txt file and generates
#    a summary report showing:
#    - Total hosts scanned
#    - Total open ports
#    - Most common service
#    - Hosts with high-risk ports (21, 23, 445, 3389)
#
# 5. CHALLENGE: Write a script that monitors a log file in real-time
#    (using 'tail -f') and alerts when it detects:
#    - More than 3 failed logins from the same IP
#    - Any login attempt to the 'admin' account
#    - Any access from a suspicious IP range (e.g., 10.0.0.*)
# ============================================================================
