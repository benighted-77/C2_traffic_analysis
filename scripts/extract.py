import subprocess
import csv 
import os

PCAP_FILE = "data/raw/2026-01-31-traffic-analysis-exercise.pcap"
OUTPUT_HTTP = "data/extracted/http_iocs.csv"
OUTPUT_DNS = "data/extracted/dns_iocs.csv"

os.makedirs("data/extracted", exist_ok=True)

def extract_http():
    print("[*] Extracting HTTP ...\n")

    cmd = [
        "tshark",
        "-r", PCAP_FILE,
        "-Y", "http.request",
        "-T", "fields",
        "-e", "ip.dst",
        "-e", "http.host",
        "-e", "http.request.method",
        "-e", "http.request.uri",
        "-e", "http.user_agent"

    ]

    result = subprocess.run(cmd, capture_output= True, text = True)

    with open(OUTPUT_HTTP, "w", newline = "") as f:
        writer = csv.writer(f)
        writer.writerow(["Dest_IP", "Host", "Method", "URI","user_agent"])
        for line in result.stdout.strip().split("\n"):
            if line:
                row_data = line.split("\t")

                writer.writerow(row_data)


    print(f"[*] Saving into {OUTPUT_HTTP}")


def extract_dns():
    print("[*] Extracting DNS ... \n")

    cmd = [
        "tshark",
        "-r", PCAP_FILE,
        "-Y", "dns",
        "-T", "fields",
        "-e", "dns.qry.name",
        "-e", "dns.a"
    ]

    result = subprocess.run(cmd, capture_output = True, text = True)

    with open(OUTPUT_DNS, "w", newline = "") as f:
        writer = csv.writer(f)
        writer.writerow(["Domain_Query", "Resolved_IP"])

        for line in result.stdout.strip().split("\n"):
            if line:
                row_data = line.split("\t")

                writer.writerow(row_data)

    print(f"[*] Saving into {OUTPUT_DNS}")




if __name__ == "__main__":
    extract_http()
    extract_dns()


