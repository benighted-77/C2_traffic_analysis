
import argparse
import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES_CSV = ROOT / "data" / "samples.csv"
RAW_DIR = ROOT / "data" / "raw"
OUT_DIR = ROOT / "data" / "extracted"

# One entry per output file: display filter, fields to export, extra tshark args.
EXTRACTIONS = {
    # One row per new TCP connection (SYN without ACK).
    "conn": {
        "filter": "tcp.flags.syn==1 && tcp.flags.ack==0",
        "fields": ["frame.number", "frame.time_epoch", "ip.src", "ip.dst",
                   "tcp.srcport", "tcp.dstport", "tcp.stream"],
    },
    # One row per HTTP request.
    # "-d tcp.port==443,http" makes tshark also parse port 443 as HTTP, so plain-HTTP
    # C2 on 443 (NetSupport) is visible. Real TLS on 443 never looks like an HTTP
    # request, so it produces no rows here.
    "http": {
        "filter": "http.request",
        "fields": ["frame.number", "frame.time_epoch", "ip.src", "ip.dst",
                   "tcp.dstport", "tcp.stream", "http.host", "http.request.method",
                   "http.request.uri", "http.user_agent", "http.content_length"],
        "args": ["-d", "tcp.port==443,http"],
    },
    # One row per DNS answer.
    "dns": {
        "filter": "dns.flags.response==1",
        "fields": ["frame.number", "frame.time_epoch", "dns.qry.name",
                   "dns.qry.type", "dns.a"],
    },
    # One row per TLS Client Hello: who the client wants to reach + its fingerprint.
    "tls_client": {
        "filter": "tls.handshake.type==1",
        "fields": ["frame.number", "frame.time_epoch", "ip.src", "ip.dst",
                   "tcp.dstport", "tcp.stream", "tls.handshake.extensions_server_name",
                   "tls.handshake.ja3", "tls.handshake.ja4"],
    },
    # One row per TLS Server Hello: the server's fingerprint.
    "tls_server": {
        "filter": "tls.handshake.type==2",
        "fields": ["frame.number", "frame.time_epoch", "ip.src", "ip.dst",
                   "tcp.srcport", "tcp.stream", "tls.handshake.ja3s"],
    },
}


def load_samples():
    with open(SAMPLES_CSV, newline="") as f:
        return {row["sample"]: row for row in csv.DictReader(f)}


def run_tshark(pcap, spec, out_file):
    cmd = ["tshark", "-r", str(pcap), "-Y", spec["filter"], *spec.get("args", []),
           "-T", "fields",
           "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
           "-E", "occurrence=a", "-E", "aggregator=;"]
    for field in spec["fields"]:
        cmd += ["-e", field]

    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"[!] tshark failed on {pcap.name}:\n{result.stderr}")

    out_file.write_text(result.stdout)
    rows = max(result.stdout.count("\n") - 1, 0)  # minus the header line
    return rows


def extract_sample(name):
    pcap = RAW_DIR / f"{name}.pcap"
    if not pcap.exists():
        sys.exit(f"[!] missing {pcap} (see data/raw/README.md)")

    out = OUT_DIR / name
    out.mkdir(parents=True, exist_ok=True)
    print(f"[*] {name}")
    for kind, spec in EXTRACTIONS.items():
        rows = run_tshark(pcap, spec, out / f"{kind}.csv")
        print(f"    {kind:<11} {rows:>6} rows")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sample", help="name of one sample from data/samples.csv")
    group.add_argument("--all", action="store_true", help="extract every sample")
    args = parser.parse_args()

    samples = load_samples()
    names = list(samples) if args.all else [args.sample]
    for name in names:
        if name not in samples:
            sys.exit(f"[!] unknown sample '{name}', known: {', '.join(samples)}")
        extract_sample(name)


if __name__ == "__main__":
    main()
