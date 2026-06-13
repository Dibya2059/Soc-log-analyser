import subprocess
import re

log_data = subprocess.check_output(
    ["journalctl", "-u", "ssh"],
    text=True
)

ip_failures = {}

for line in log_data.splitlines():
    line = line.lower()

    if "failed password" in line:
        # extract IP address
        match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
        if match:
            ip = match.group(1)

            if ip in ip_failures:
                ip_failures[ip] += 1
            else:
                ip_failures[ip] = 1

# ALERT section
print("SOC Brute Force Report")
print("- - - - - - - - - - -")

for ip, count in ip_failures.items():
    print(f"{ip} -> {count} failed attempts")

    if count >= 3:
        print(f"🚨 ALERT: Possible brute force attack from {ip}")
