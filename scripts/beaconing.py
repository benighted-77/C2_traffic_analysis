
import argparse
import subprocess
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
EXTRACTED = ROOT / "data" / "extracted"
SAMPLES_CSV = ROOT / "data" / "samples.csv"
LABELS_CSV = ROOT / "data" / "labels.csv"
OUT_CSV = ROOT / "analysis" / "beaconing_scores.csv"
FIG_DIR = ROOT / "analysis" / "figures"

# Figure colours: one accent for C2, a second for other malicious flows, grey for the rest.
COLOURS = {"c2": "#f47230", "malicious": "#257de0", "suspicious": "#6a4ce2", "benign": "#9c9c9c"}
TEXT, TEXT_2 = "#191919", "#666666"


def capture_start(sample, fallback):
    """Time of the first packet, so plotted times match Wireshark's relative time."""
    pcap = RAW_DIR / f"{sample}.pcap"
    if not pcap.exists():
        return fallback
    out = subprocess.run(["tshark", "-r", str(pcap), "-c", "1", "-T", "fields",
                          "-e", "frame.time_epoch"], capture_output=True, text=True)
    return float(out.stdout.strip()) if out.returncode == 0 else fallback


def load_events(sample, victim):
    """Return one row per check-in event: dst_ip, dst_port, event type, time."""
    def read(kind):
        df = pd.read_csv(EXTRACTED / sample / f"{kind}.csv", dtype=str).fillna("")
        df = df[(df["ip.src"] == victim) & (df["tcp.dstport"] != "")]  # TCP only
        return pd.DataFrame({"dst_ip": df["ip.dst"], "dst_port": df["tcp.dstport"],
                             "stream": df["tcp.stream"],
                             "t": df["frame.time_epoch"].astype(float)})

    # One event per TCP stream: a retransmitted SYN is the same connection, not a new check-in.
    conn = (read("conn").sort_values("t").drop_duplicates("stream")
            .assign(event="conn"))
    http = read("http").assign(event="http")

    # Per pair, keep HTTP requests if there are at least as many as connections
    # (keep-alive C2 hides its beacons inside one connection), else connections.
    n_conn = conn.groupby(["dst_ip", "dst_port"]).size()
    n_http = http.groupby(["dst_ip", "dst_port"]).size()
    use_http = set(n_http[n_http >= n_conn.reindex(n_http.index, fill_value=0)].index)

    keep_http = http[http.set_index(["dst_ip", "dst_port"]).index.isin(use_http)]
    keep_conn = conn[~conn.set_index(["dst_ip", "dst_port"]).index.isin(use_http)]
    return pd.concat([keep_conn, keep_http], ignore_index=True)


def score_pair(times):
    """Regularity metrics for one pair's sorted event times."""
    times = times.sort_values().to_numpy()
    gaps = pd.Series(times[1:] - times[:-1])
    if len(gaps) < 2:
        return None
    median = gaps.median()
    mad = (gaps - median).abs().median()
    return {
        "n": len(times),
        "span_s": round(times[-1] - times[0], 1),
        "median_gap_s": round(median, 2),
        "mean_gap_s": round(gaps.mean(), 2),
        "cv": round(gaps.std() / gaps.mean(), 3) if gaps.mean() > 0 else None,
        "mad_ratio": round(mad / median, 3) if median > 0 else None,
    }


def label_of(labels, sample, ip, port):
    hit = labels[(labels["sample"] == sample) & (labels["dst_ip"] == ip) &
                 (labels["dst_port"] == port)]
    return hit["label"].iloc[0] if not hit.empty else "benign"


def plot_sample(sample, events, scores, start, top=10):
    """Timeline of check-ins (left) and gap distribution (right) for the busiest pairs."""
    pairs = scores.sort_values("n", ascending=False).head(top).iloc[::-1]
    fig, (ax_t, ax_g) = plt.subplots(1, 2, figsize=(12, 0.45 * len(pairs) + 1.6),
                                     sharey=True, gridspec_kw={"width_ratios": [3, 2]})
    for y, row in enumerate(pairs.itertuples()):
        ev = events[(events["dst_ip"] == row.dst_ip) & (events["dst_port"] == row.dst_port)]
        t = (ev["t"].sort_values() - start).to_numpy()
        colour = COLOURS[row.label]
        ax_t.scatter(t, [y] * len(t), s=10, color=colour, linewidths=0)
        gaps = (t[1:] - t[:-1]).clip(min=0.01)  # log scale: show sub-10 ms gaps at 0.01 s
        ax_g.scatter(gaps, [y] * len(gaps), s=10, color=colour, alpha=0.6, linewidths=0)
        flag = "  BEACON" if row.beacon else ""
        ax_g.annotate(f"mad {row.mad_ratio}{flag}", xy=(1.01, y), xycoords=("axes fraction", "data"),
                      va="center", fontsize=8, color=TEXT if row.beacon else TEXT_2)

    labels = [f"{r.dst_ip}:{r.dst_port} ({r.event}, n={r.n})" for r in pairs.itertuples()]
    ax_t.set_yticks(range(len(pairs)), labels, fontsize=8, color=TEXT)
    ax_t.set_xlabel("time since capture start (s)", color=TEXT_2)
    ax_g.set_xscale("log")
    ax_g.set_xlim(left=0.008)
    ax_g.set_xlabel("gap between check-ins (s, log scale)", color=TEXT_2)
    for ax in (ax_t, ax_g):
        ax.grid(axis="x", color="#e5e5e5", linewidth=0.6)
        ax.set_axisbelow(True)
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.tick_params(colors=TEXT_2, length=0)

    handles = [plt.Line2D([], [], marker="o", linestyle="", color=c, label=l)
               for l, c in COLOURS.items() if l in set(pairs["label"])]
    ax_t.legend(handles=handles, loc="upper left", bbox_to_anchor=(0, 1.02 + 0.6 / len(pairs)),
                ncol=len(handles), frameon=False, fontsize=8)
    fig.suptitle(f"{sample}: check-in timeline and gap regularity (top {len(pairs)} pairs)",
                 x=0.01, ha="left", fontsize=11, color=TEXT)
    fig.tight_layout()
    out = FIG_DIR / f"beacon_{sample}.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--threshold", type=float, default=0.2, help="max mad_ratio for a beacon")
    p.add_argument("--min-events", type=int, default=10, help="min check-ins per pair")
    p.add_argument("--min-span", type=float, default=300, help="min seconds the pattern must last")
    p.add_argument("--min-gap", type=float, default=1.0, help="min median seconds between check-ins")
    args = p.parse_args()

    samples = pd.read_csv(SAMPLES_CSV, dtype=str)
    labels = pd.read_csv(LABELS_CSV, dtype=str)
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    all_scores = []

    for s in samples.itertuples():
        events = load_events(s.sample, s.victim_ip)
        rows = []
        for (ip, port), ev in events.groupby(["dst_ip", "dst_port"]):
            if len(ev) < args.min_events:
                continue
            m = score_pair(ev["t"])
            if m:
                rows.append({"sample": s.sample, "dst_ip": ip, "dst_port": port,
                             "event": ev["event"].iloc[0], **m,
                             "label": label_of(labels, s.sample, ip, port)})
        scores = pd.DataFrame(rows)
        scores["beacon"] = ((scores["span_s"] >= args.min_span) &
                            (scores["median_gap_s"] >= args.min_gap) &
                            (scores["mad_ratio"] <= args.threshold))
        start = capture_start(s.sample, events["t"].min())
        fig = plot_sample(s.sample, events, scores, start)
        all_scores.append(scores)

        print(f"\n[*] {s.sample}: {len(scores)} pairs with >= {args.min_events} events -> {fig.relative_to(ROOT)}")
        cols = ["dst_ip", "dst_port", "event", "n", "span_s", "median_gap_s", "cv", "mad_ratio", "label"]
        flagged = scores[scores["beacon"]]
        print("    flagged as beacon:" if len(flagged) else "    flagged as beacon: none")
        if len(flagged):
            print(flagged[cols].to_string(index=False))
        missed = scores[(scores["label"] == "c2") & ~scores["beacon"]]
        if len(missed):
            print("    C2 pairs NOT flagged:")
            print(missed[cols].to_string(index=False))

    result = pd.concat(all_scores, ignore_index=True)
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    result.to_csv(OUT_CSV, index=False)

    # Detection summary: c2 = must be flagged; benign flagged = false positive;
    # malicious/suspicious are not counted either way.
    c2 = result[result["label"] == "c2"]
    benign = result[result["label"] == "benign"]
    print(f"\n[*] C2 pairs flagged: {int(c2['beacon'].sum())}/{len(c2)}"
          f"   benign pairs flagged (false positives): {int(benign['beacon'].sum())}/{len(benign)}")
    print(f"[*] scores written to {OUT_CSV.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
