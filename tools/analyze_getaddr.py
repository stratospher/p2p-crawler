#!/usr/bin/env python3
"""Analyse GETADDR responses from the crawler's *.raw.jsonl output.

Questions answered:
  1. How many peers undershoot (GETADDR response < 1000 addresses)? (per network)
  2. Are undershooters further behind the chain tip -- i.e. syncing/young nodes
     (sparse addrman) rather than something else?

Background: a Bitcoin Core node caps its GETADDR reply at min(1000, 23% of its
addrman). So a reply < 1000 means a small addrman, which usually means a young /
still-syncing node. We test that by comparing each peer's chain tip
(responder_latest_block) against the contemporaneous network tip.

Works on BOTH output schemas:
  - new (per-message): GETADDR size = largest packet in `messages`
  - old (flat):        GETADDR size = `count`

Pure stdlib -- run with any python3 (no nix / pandas needed):
  python3 tools/analyze_getaddr.py [path/to/file.raw.jsonl]
If no path is given, the most recent results/**/*.raw.jsonl is used.
"""
import glob
import json
import os
import sys
from collections import Counter, defaultdict

CAP = 1000        # GETADDR is capped at 1000 addresses
BUCKET = 600      # seconds; window for estimating the contemporaneous tip
TIP_Q = 0.95      # quantile of peers' heights used as the tip estimate


def pctile(xs, q):
    """Simple nearest-rank percentile."""
    if not xs:
        return None
    s = sorted(xs)
    i = min(len(s) - 1, int(q * (len(s) - 1) + 0.5))
    return s[i]


def getaddr_size(r):
    """GETADDR response size: largest packet (new schema) or count (old schema).

    Core sends its reply as a single <=1000 packet; gossip arrives as small
    separate packets, so the largest packet is the GETADDR response.
    """
    if "messages" in r:
        return max((m["size"] for m in r["messages"]), default=0)
    return r.get("count", 0)


def load(path):
    rows = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def main():
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        cands = sorted(glob.glob("results/**/*.raw.jsonl", recursive=True),
                       key=os.path.getmtime)
        if not cands:
            sys.exit("no *.raw.jsonl found under results/ -- pass a path")
        path = cands[-1]

    rows = load(path)
    print(f"file: {path}")
    print(f"responders: {len(rows)}\n")

    recs = [{
        "net": r.get("responder_network"),
        "ua": r.get("responder_user_agent") or "",
        "tip": r.get("responder_latest_block"),
        "ts": r.get("responder_handshake_timestamp"),
        "size": getaddr_size(r),
    } for r in rows]

    # 1) per-network undershoot rate
    by_net = Counter(x["net"] for x in recs)
    print("responders by network:", dict(by_net))
    print(f"\n-- GETADDR response size  (< {CAP} = undershoot) --")
    for net in sorted(by_net, key=str):
        g = [x for x in recs if x["net"] == net]
        sizes = [x["size"] for x in g]
        under = sum(s < CAP for s in sizes)
        print(f"  {str(net):10} n={len(g):6}  undershoot: {under:6} "
              f"({100 * under / len(g):4.1f}%)  size median={pctile(sizes, 0.5)} "
              f"min={min(sizes)} max={max(sizes)}")

    # 2) contemporaneous tip estimate: high quantile of heights per time bucket
    valid = [x for x in recs if x["tip"] is not None and x["ts"] is not None]
    by_bucket = defaultdict(list)
    for x in valid:
        by_bucket[x["ts"] // BUCKET].append(x["tip"])
    tip_est = {b: pctile(v, TIP_Q) for b, v in by_bucket.items()}
    for x in valid:
        x["behind"] = tip_est[x["ts"] // BUCKET] - x["tip"]

    # 3) Core-only: the 23% cap is Core behaviour, so isolate it
    core = [x for x in valid if "Satoshi" in x["ua"]]
    under = [x for x in core if x["size"] < CAP]
    full = [x for x in core if x["size"] >= CAP]
    print(f"\n-- Bitcoin Core peers (n={len(core)}) --")
    if core:
        print(f"  undershoot < {CAP}: {len(under)} "
              f"({100 * len(under) / len(core):.1f}%)")

    def lag(group, label):
        b = [x["behind"] for x in group]
        if not b:
            print(f"  {label:14}: (no data)")
            return
        print(f"  {label:14} n={len(b):6}  blocks-behind  "
              f"median={pctile(b, 0.5):>9}  p90={pctile(b, 0.9):>11}  max={max(b):>11}")

    print("\n-- blocks behind the estimated tip (Core) --")
    lag(under, f"size < {CAP}")
    lag(full, f"size >= {CAP}")

    tips = sorted(x["tip"] for x in under)
    if tips:
        print(f"\nundershooter chaintips: min={tips[0]} "
              f"median={pctile(tips, 0.5)} max={tips[-1]}")
    print("\n(hypothesis holds if 'size < 1000' peers are markedly more "
          "blocks-behind than 'size >= 1000' peers)")


if __name__ == "__main__":
    main()
