import os
import json
import statistics


INPUT_DIR = "../passive_output"
OUTPUT_FILE = "baseline_model.json"

packet_counts = []
avg_sizes = []
dns_counts = []


files = [f for f in os.listdir(INPUT_DIR) if f.endswith(".json")]

print("Processing", len(files), "files for baseline...")


for file in files:
    path = os.path.join(INPUT_DIR, file)

    with open(path, "r") as f:
        data = json.load(f)

        features = data["passive_features"]

        packet_counts.append(features["packet_count"])
        avg_sizes.append(features["avg_packet_size"])
        dns_counts.append(features["protocol_distribution"].get("DNS", 0))


baseline = {

    "packet_count": {
        "mean": statistics.mean(packet_counts),
        "std": statistics.stdev(packet_counts) if len(packet_counts) > 1 else 0
    },

    "avg_packet_size": {
        "mean": statistics.mean(avg_sizes),
        "std": statistics.stdev(avg_sizes) if len(avg_sizes) > 1 else 0
    },

    "dns_count": {
        "mean": statistics.mean(dns_counts),
        "std": statistics.stdev(dns_counts) if len(dns_counts) > 1 else 0
    }

}


with open(OUTPUT_FILE, "w") as f:
    json.dump(baseline, f, indent=4)


print("Baseline model created.")
print(json.dumps(baseline, indent=4))
