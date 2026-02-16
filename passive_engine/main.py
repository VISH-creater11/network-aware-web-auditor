import sys
import os
import json
import pyshark
import sqlite3
from datetime import datetime


# =========================================
# CONFIG
# =========================================

OUTPUT_DIR = "../passive_output"
BASELINE_DIR = "baselines"
DB_FILE = "trust_history.db"


# =========================================
# INPUT VALIDATION
# =========================================

if len(sys.argv) < 3:
    print("Usage: python main.py <pcap_file> <domain>")
    sys.exit(1)

PCAP_FILE = os.path.abspath(sys.argv[1])
DOMAIN = sys.argv[2]

if not os.path.exists(PCAP_FILE):
    print("PCAP file not found:", PCAP_FILE)
    sys.exit(1)


# =========================================
# CONTEXT DETECTION
# =========================================

def detect_context(packet_count, dns_count):
    dns_ratio = dns_count / packet_count if packet_count else 0

    if packet_count > 30000:
        return "high_traffic"

    if dns_ratio > 0.15:
        return "dns_heavy"

    return "general"


# =========================================
# LOAD BASELINE (CONTEXT-AWARE)
# =========================================

def load_baseline(context):
    baseline_path = os.path.join(BASELINE_DIR, f"{context}.json")

    if not os.path.exists(baseline_path):
        print(f"Baseline for '{context}' not found. Falling back to general.")
        baseline_path = os.path.join(BASELINE_DIR, "general.json")

    if not os.path.exists(baseline_path):
        print("No baseline model found.")
        sys.exit(1)

    with open(baseline_path, "r") as f:
        return json.load(f)


def compute_z(value, mean, std):
    if std == 0:
        return 0
    return (value - mean) / std


# =========================================
# TRUST DATABASE
# =========================================

def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS trust (
            domain TEXT,
            score REAL,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()


def update_trust(domain, current_score):

    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()

    c.execute(
        "SELECT score FROM trust WHERE domain=? ORDER BY timestamp DESC LIMIT 1",
        (domain,)
    )

    row = c.fetchone()

    if row:
        old_score = row[0]
        updated_score = 0.8 * old_score + 0.2 * current_score
    else:
        updated_score = current_score

    c.execute(
        "INSERT INTO trust VALUES (?, ?, ?)",
        (domain, updated_score, datetime.now().isoformat())
    )

    conn.commit()
    conn.close()

    return updated_score


# =========================================
# PACKET ANALYSIS
# =========================================

print("Analyzing:", DOMAIN)

cap = pyshark.FileCapture(PCAP_FILE)

packet_count = 0
protocols = {}
total_size = 0

for pkt in cap:
    packet_count += 1

    proto = pkt.highest_layer
    protocols[proto] = protocols.get(proto, 0) + 1

    if hasattr(pkt, "length"):
        total_size += int(pkt.length)

cap.close()

avg_size = total_size / packet_count if packet_count else 0
dns_count = protocols.get("DNS", 0)

# Detect behavior context
context = detect_context(packet_count, dns_count)
print("Detected context:", context)

baseline = load_baseline(context)


# =========================================
# Z-SCORE CALCULATION
# =========================================

z_packet = compute_z(
    packet_count,
    baseline["packet_count"]["mean"],
    baseline["packet_count"]["std"]
)

z_size = compute_z(
    avg_size,
    baseline["avg_packet_size"]["mean"],
    baseline["avg_packet_size"]["std"]
)

z_dns = compute_z(
    dns_count,
    baseline["dns_count"]["mean"],
    baseline["dns_count"]["std"]
)


# =========================================
# ANOMALY MODEL
# =========================================

anomaly_score = (
    abs(z_packet) * 0.4 +
    abs(z_size) * 0.3 +
    abs(z_dns) * 0.3
)

raw_passive_score = max(0, min(100, 100 - anomaly_score * 20))


# =========================================
# TEMPORAL TRUST EVOLUTION
# =========================================

init_db()
final_passive_score = update_trust(DOMAIN, raw_passive_score)


# =========================================
# BUILD RESULT
# =========================================

result = {

    "domain": DOMAIN,
    "timestamp": datetime.now().isoformat(),

    "context": context,

    "passive_score": round(final_passive_score, 2),

    "passive_features": {
        "packet_count": packet_count,
        "avg_packet_size": round(avg_size, 2),
        "dns_count": dns_count,
        "protocol_distribution": protocols,
        "z_scores": {
            "packet_count": round(z_packet, 3),
            "avg_packet_size": round(z_size, 3),
            "dns_count": round(z_dns, 3)
        }
    }
}


# =========================================
# SAVE OUTPUT
# =========================================

if not os.path.exists(OUTPUT_DIR):
    os.mkdir(OUTPUT_DIR)

output_file = os.path.join(OUTPUT_DIR, DOMAIN + ".json")

with open(output_file, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=4)

print("Passive analysis complete.")
print("Raw Score:", round(raw_passive_score, 2))
print("Final Trust Score:", round(final_passive_score, 2))
print("Saved to:", output_file)
