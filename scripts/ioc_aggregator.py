
import subprocess
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
LABELS_CSV = ROOT / "data" / "labels.csv"
RAW_DIR = ROOT / "data" / "raw"
EXTRACTED = ROOT / "data" / "extracted"
OUT_CSV = ROOT / "data" / "iocs" / "ioc_table.csv"


def load(sample, kind):
    """Read one extracted CSV as strings (empty table if missing)."""
    path = EXTRACTED / sample / f"{kind}.csv"
    if not path.exists():
        raise SystemExit(f"[!] missing {path}: run scripts/extract.py first")
    return pd.read_csv(path, dtype=str).fillna("")


def capture_start(sample):
    """Timestamp of the first packet, so first_seen matches Wireshark's relative time."""
    out = subprocess.run(["tshark", "-r", str(RAW_DIR / f"{sample}.pcap"), "-c", "1",
                          "-T", "fields", "-e", "frame.time_epoch"],
                         capture_output=True, text=True, check=True)
    return float(out.stdout.strip())


def iocs_for_flow(sample, ip, port, conn, http, tls, dns):
    """Return a list of (type, value, first_seen, count) seen on one labelled flow."""
    found = []

    # The IP itself, with how many connections went to it on this port.
    flows = conn[(conn["ip.dst"] == ip) & (conn["tcp.dstport"] == port)]
    if not flows.empty:
        found.append(("ip", ip, flows["frame.time_epoch"].min(), len(flows)))

    # Domains: from TLS SNI, from the HTTP Host header, and from DNS answers.
    sni = tls[(tls["ip.dst"] == ip) & (tls["tcp.dstport"] == port)]
    for name, rows in sni.groupby("tls.handshake.extensions_server_name"):
        if name:
            found.append(("domain", name, rows["frame.time_epoch"].min(), len(rows)))

    reqs = http[(http["ip.dst"] == ip) & (http["tcp.dstport"] == port)]
    for host, rows in reqs.groupby("http.host"):
        if host and host != ip:  # a Host header that is just the IP is not a domain
            found.append(("domain", host, rows["frame.time_epoch"].min(), len(rows)))

    answers = dns[dns["dns.a"].str.split(";").apply(lambda ips: ip in ips)]
    for name, rows in answers.groupby("dns.qry.name"):
        found.append(("domain", name, rows["frame.time_epoch"].min(), len(rows)))

    # URI paths (query string removed: the path is the stable part) and User-Agents.
    if not reqs.empty:
        paths = reqs["http.request.uri"].str.replace(r"^https?://[^/]+", "", regex=True)
        paths = paths.str.split("?").str[0]
        for path, rows in reqs.groupby(paths):
            found.append(("uri", path, rows["frame.time_epoch"].min(), len(rows)))
        for ua, rows in reqs.groupby("http.user_agent"):
            if ua:
                found.append(("user_agent", ua, rows["frame.time_epoch"].min(), len(rows)))

    return found


def main():
    labels = pd.read_csv(LABELS_CSV, dtype=str)
    rows = []

    for sample, flows in labels.groupby("sample"):
        conn, http = load(sample, "conn"), load(sample, "http")
        tls, dns = load(sample, "tls_client"), load(sample, "dns")
        start = capture_start(sample)

        for flow in flows.itertuples():
            for ioc_type, value, first_seen, count in iocs_for_flow(
                    sample, flow.dst_ip, flow.dst_port, conn, http, tls, dns):
                rows.append({
                    "sample": sample,
                    "label": flow.label,
                    "role": flow.role,
                    "type": ioc_type,
                    "value": value,
                    "first_seen_s": round(float(first_seen) - start, 1),
                    "count": count,
                })

    # The same IOC can appear on several labelled flows (e.g. one IP on ports 80 and 443):
    # merge them into one row, keeping the earliest sighting and the total count.
    table = (pd.DataFrame(rows)
             .groupby(["sample", "type", "value"], as_index=False)
             .agg(label=("label", "first"), role=("role", "first"),
                  first_seen_s=("first_seen_s", "min"), count=("count", "sum"))
             .sort_values(["sample", "first_seen_s", "type"])
             [["sample", "label", "role", "type", "value", "first_seen_s", "count"]])
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    table.to_csv(OUT_CSV, index=False)
    print(f"[*] {len(table)} IOCs written to {OUT_CSV.relative_to(ROOT)}")
    print(table.groupby(["sample", "type"]).size().to_string())


if __name__ == "__main__":
    main()
