# 're' allows us to search for complex text patterns (Regular Expressions)
import re
# 'json' lets us save our results in a clean, organized data file
import json
# 'defaultdict' makes counting things easier by automatically initializing new items to 0
from collections import defaultdict

# 1. Define the rules for what an "attack" looks like
# This pattern looks for common hacker keywords like UNION or SELECT, handling both spaces and web-encoded spaces (%20)
SQLI_PATTERN = r"(UNION|SELECT|OR(\s+|%20)+['\"]?\d+['\"]?(\s+|%20)*=(\s+|%20)*['\"]?\d+)"
# In web traffic, a status code of "401" means a user tried to log in but typed the wrong password
FAILED_LOGIN_STATUS = "401"
# If an IP address fails to log in 5 times, we flag it as an attack
BRUTE_FORCE_THRESHOLD = 5

def analyze_logs(log_file_path):
    # This acts like a digital tally sheet to keep track of how many times each IP address fails to log in
    failed_logins = defaultdict(int)
    # This empty list will hold any security alerts we discover
    detected_alerts = []

    print("[*] Starting Log Security Analysis...")
    
    try:
        # Open the server log file safely. 'r' means "read-only" mode.
        with open(log_file_path, 'r') as file:
            # Look at the log file line-by-line (efficient for large files)
            for line in file:
                # Split the line into individual pieces based on spaces
                parts = line.split()
                # If the line is corrupted or too short to have real data, skip it
                if len(parts) < 7:
                    continue
                    
                # The first piece of the log line is always the IP Address
                ip_address = parts[0]
                # The very last piece of the log line is always the HTTP status code (like 200 or 401)
                http_status = parts[-1]
                # Keep the whole raw line together so we can check it for hacker payloads
                request_string = line

                # ---- SECURITY CHECK #1: Look for SQL Injection ----
                # If our SQL pattern matches anything inside the log line...
                if re.search(SQLI_PATTERN, request_string, re.IGNORECASE):
                    # ...add a new alert to our list detailing who did it and what they typed
                    detected_alerts.append({
                        "type": "SQL Injection Attempt",
                        "ip": ip_address,
                        "evidence": request_string.strip()
                    })

                # ---- SECURITY CHECK #2: Look for Brute Force Password Guessing ----
                # If the web status code is a 401 (Failed Login)...
                if http_status == FAILED_LOGIN_STATUS:
                    # Add 1 to the tally mark for this specific IP address
                    failed_logins[ip_address] += 1
                    # If they hit exactly our threshold (5 failed attempts)...
                    if failed_logins[ip_address] == BRUTE_FORCE_THRESHOLD:
                        # ...add a Brute Force alert to our list
                        detected_alerts.append({
                            "type": "Possible Brute Force Attack",
                            "ip": ip_address,
                            "evidence": f"Threshold reached: {BRUTE_FORCE_THRESHOLD} failed login attempts."
                        })

        # 2. Save the findings out to a new file
        # Create (or overwrite) a file called 'alerts.json' in write mode ('w')
        with open('alerts.json', 'w') as alert_file:
            # Turn our list of alerts into cleanly formatted JSON text so humans can read it easily
            json.dump(detected_alerts, alert_file, indent=4)
            
        print(f"[+] Analysis Complete. {len(detected_alerts)} security alerts written to alerts.json.")

    # If the file 'server.log' doesn't exist, stop the script safely and print a helpful message
    except FileNotFoundError:
        print(f"[-] Error: The file {log_file_path} was not found. Please create it first.")

# This line just tells Python to automatically start running our function when the script opens
if __name__ == "__main__":
    analyze_logs("server.log")