import re
from collections import defaultdict

LOG_FILE = "sample.log"
THRESHOLD = 2

def analyze_failed_logins(log_file: str) -> None:
    failed_login_counts = defaultdict(int)

    pattern = re.compile(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)")

    try:
        with open(log_file, "r") as file:
            for line in file:
                match = pattern.search(line)
                if match:
                    ip = match.group(1)
                    failed_login_counts[ip] += 1

        print("Failed Login Summary")
        print("-" * 30)

        if not failed_login_counts:
            print("No failed login attempts found.")
            return

        for ip, count in failed_login_counts.items():
            print(f"{ip}: {count} failed attempt(s)")

        print("\nSuspicious IPs")
        print("-" * 30)

        suspicious_found = False
        for ip, count in failed_login_counts.items():
            if count > THRESHOLD:
                print(f"{ip} flagged as suspicious with {count} failed attempts")
                suspicious_found = True

        if not suspicious_found:
            print("No suspicious IPs exceeded the threshold.")

    except FileNotFoundError:
        print(f"Error: File '{log_file}' not found.")

if __name__ == "__main__":
    analyze_failed_logins(LOG_FILE)
