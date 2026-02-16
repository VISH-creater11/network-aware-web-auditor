import os
import time
import webbrowser

SITES_FILE = "../shared_schema/sites.txt"
PCAP_FOLDER = "pcaps"

# Create folder for pcaps
if not os.path.exists(PCAP_FOLDER):
    os.mkdir(PCAP_FOLDER)

# Read sites
with open(SITES_FILE) as f:
    sites = [line.strip() for line in f.readlines()]

print("Total sites:", len(sites))


for i, site in enumerate(sites, 1):

    print(f"[{i}] Opening {site}")

    url = "https://" + site
    webbrowser.open(url)

    print("Please capture traffic in Wireshark now...")
    print("Wait 30 seconds...")

    time.sleep(30)

    print("Close the site and save capture as:")
    print(f"{PCAP_FOLDER}/{site}.pcapng")

    input("Press Enter after saving...")

print("All sites processed.")
