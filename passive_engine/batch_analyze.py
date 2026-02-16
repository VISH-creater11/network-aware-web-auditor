import os
import subprocess
import sys

# ======================================
# BASE PATH (important)
# ======================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

PCAP_DIR = os.path.join(BASE_DIR, "pcaps")
SITES_FILE = os.path.abspath(
    os.path.join(BASE_DIR, "..", "shared_schema", "sites.txt")
)
OUTPUT_DIR = os.path.abspath(
    os.path.join(BASE_DIR, "..", "passive_output")
)

LIMIT = 20   # number of domains to process


# ======================================
# PREPARE OUTPUT FOLDER
# ======================================

if not os.path.exists(OUTPUT_DIR):
    os.makedirs(OUTPUT_DIR)


# ======================================
# LOAD DOMAIN LIST
# ======================================

if not os.path.exists(SITES_FILE):
    print("Sites file not found:", SITES_FILE)
    sys.exit(1)

with open(SITES_FILE, "r", encoding="utf-8") as f:
    domains = [line.strip() for line in f if line.strip()]

domains = domains[:LIMIT]

print("Total domains to process:", len(domains))


# ======================================
# RUN ANALYSIS
# ======================================

processed = 0
missing = 0

for domain in domains:

    pcap_filename = f"{domain}.pcapng"
    pcap_path = os.path.join(PCAP_DIR, pcap_filename)

    if not os.path.exists(pcap_path):
        print("⚠ PCAP missing for:", domain)
        missing += 1
        continue

    print("\n---------------------------------")
    print("Analyzing:", domain)
    print("Using file:", pcap_path)

    cmd = [
        sys.executable,          # safer than "python"
        os.path.join(BASE_DIR, "main.py"),
        pcap_path,
        domain
    ]

    subprocess.run(cmd)
    processed += 1


print("\n=================================")
print("Batch analysis completed.")
print("Processed:", processed)
print("Missing PCAPs:", missing)
print("=================================")
