
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
EXTRACTED = ROOT / "data" / "extracted"
SAMPLES_CSV = ROOT / "data" / "samples.csv"
LABELS_CSV = ROOT / "data" / "labels.csv"
OUT_CSV = ROOT / "analysis" / "tls_fingerprints.csv"


def load_tls(sample, victim, labels):
    """Client Hellos sent by the victim, each tagged with its flow label."""
    df = pd.read_csv(EXTRACTED / sample / "tls_client.csv", dtype=str).fillna("")
    df = df[df["ip.src"] == victim].rename(columns={
        "ip.dst": "dst_ip", "tcp.dstport": "dst_port",
        "tls.handshake.extensions_server_name": "sni",
        "tls.handshake.ja3": "ja3", "tls.handshake.ja4": "ja4"})
    lab = labels[labels["sample"] == sample][["dst_ip", "dst_port", "label"]]
    df = df.merge(lab, on=["dst_ip", "dst_port"], how="left")
    df["label"] = df["label"].fillna("benign")
    df["sample"] = sample
    return df[["sample", "dst_ip", "dst_port", "sni", "ja3", "ja4", "label"]]


def main():
    samples = pd.read_csv(SAMPLES_CSV, dtype=str)
    labels = pd.read_csv(LABELS_CSV, dtype=str)
    tls = pd.concat([load_tls(s.sample, s.victim_ip, labels) for s in samples.itertuples()],
                    ignore_index=True)
    tls = tls[tls["ja4"] != ""]

    # One row per (sample, JA4): how it is used and by what kind of traffic.
    rows = []
    for (sample, ja4), g in tls.groupby(["sample", "ja4"]):
        other = tls[(tls["ja4"] == ja4) & (tls["sample"] != sample)]
        rows.append({
            "sample": sample,
            "ja4": ja4,
            "connections": len(g),
            "distinct_ja3": g["ja3"].nunique(),
            "labels": ",".join(sorted(g["label"].unique())),
            "benign_connections": int((g["label"] == "benign").sum()),
            "seen_in_other_samples": ",".join(sorted(other["sample"].unique())),
            "snis": ";".join(sorted(s for s in g["sni"].unique() if s)[:6]),
        })
    table = pd.DataFrame(rows).sort_values(["sample", "connections"], ascending=[True, False])
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    table.to_csv(OUT_CSV, index=False)

    # Q1 + Q2: fingerprints on malicious flows, and whether benign traffic shares them.
    print("[*] Fingerprints on C2 / malicious flows")
    bad = tls[tls["label"].isin(["c2", "malicious", "suspicious"])]
    if bad.empty:
        print("    none")
    for (sample, label, sni, ja4), g in bad.groupby(["sample", "label", "sni", "ja4"]):
        info = table[(table["sample"] == sample) & (table["ja4"] == ja4)].iloc[0]
        shared = (f"SHARED with {info.benign_connections} benign conn"
                  if info.benign_connections else "unique to malicious flows")
        if info.seen_in_other_samples:
            shared += f", also in {info.seen_in_other_samples}"
        print(f"    {sample:<11} {label:<10} {sni:<36} {ja4}  x{len(g):<3} {shared}")

    # Samples whose C2 has no TLS at all (plain HTTP C2).
    for s in samples.itertuples():
        c2 = labels[(labels["sample"] == s.sample) & (labels["label"] == "c2")]
        has_tls = not tls[(tls["sample"] == s.sample) & (tls["label"] == "c2")].empty
        if not c2.empty and not has_tls:
            print(f"    {s.sample:<11} c2         no TLS on the C2 (plain HTTP) -> JA3/JA4 not applicable")

    # Q3: JA3 instability: how many JA3 values hide behind each JA4.
    print("\n[*] JA3 vs JA4 stability (JA4 values with more than one JA3)")
    unstable = table[table["distinct_ja3"] > 1].sort_values("distinct_ja3", ascending=False)
    if unstable.empty:
        print("    none")
    for r in unstable.head(8).itertuples():
        print(f"    {r.sample:<11} {r.ja4}  {r.connections:>3} conn -> {r.distinct_ja3:>3} different JA3  ({r.labels})")

    print(f"\n[*] {len(table)} (sample, JA4) rows written to {OUT_CSV.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
