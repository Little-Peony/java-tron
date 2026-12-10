#!/usr/bin/env python3
"""Summarises block fetch and delay times from java-tron tron.log for one A/B arm.

BlockMsgHandler writes one line for every broadcast block a node receives:

  Receive block/interval <num>/<interval> from <peer> fetch/delay <F>/<D>ms,
  txs/process <T>/<P>ms, witness: <hex>

  fetch    time from sending FETCH to that peer until the block is decoded (0 when
           no FETCH was recorded, for example a block pushed by a relay)
  delay    time from the block timestamp (its slot time) until the block is decoded
  process  time to apply the block after it arrived

The script keeps the blocks in --from/--to (and optionally from one peer), groups them
by transaction count and prints Markdown tables. Pass log files oldest first; .gz files
from log rotation are read directly.

Usage:
  python3 block_latency.py --label arm1 --from 1200 --to 1800 tron.log
  python3 block_latency.py --label arm3 --from 3000 --to 3600 --peer 13.251.206.62 \\
      --csv arm3.csv logs/tron-2026-12-08.0.log.gz tron.log
"""

import argparse
import csv
import gzip
import math
import re
import statistics
import sys

RECEIVE = re.compile(
    r"^(?P<time>\d{2}:\d{2}:\d{2}\.\d{3})?.*?"
    r"Receive block/interval (?P<num>\d+)/(?P<interval>-?\d+) from (?P<peer>\S+) "
    r"fetch/delay (?P<fetch>-?\d+)/(?P<delay>-?\d+)ms, "
    r"txs/process (?P<txs>\d+)/(?P<process>-?\d+)ms, witness: (?P<witness>[0-9a-fA-F]*)")
FORK_SWITCH = "Switch fork!"
FORK_RECEIVE = "Receive a fork block"
FORK_NUM = {
    FORK_SWITCH: re.compile(r"Switch fork! new head num = (\d+)"),
    FORK_RECEIVE: re.compile(r"Receive a fork block Num:(\d+)"),
}
SLOT_MS = 3000

BUCKETS = [(0, 49), (50, 149), (150, 299), (300, 449), (450, None)]


def bucket_name(low, high):
    return f"{low}+" if high is None else f"{low}-{high}"


def in_bucket(txs, low, high):
    return txs >= low and (high is None or txs <= high)


def percentile(values, pct):
    """Nearest-rank percentile; values must be non-empty."""
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100.0 * len(ordered)))
    return ordered[rank - 1]


def fmt(values, func):
    return str(int(round(func(values)))) if values else "-"


def open_log(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def read_logs(paths, first_block, last_block, peer_filter):
    """Returns the matching block rows and the fork lines whose block number is in range.

    Fork lines are counted by the block number they name, so the result does not depend on
    the order of the files. The peer filter applies to block rows only: a fork is a node
    event, not a per-peer one.
    """
    rows = []
    fork_nums = {FORK_SWITCH: [], FORK_RECEIVE: []}
    for path in paths:
        with open_log(path) as handle:
            for line in handle:
                kind = (FORK_SWITCH if FORK_SWITCH in line
                        else FORK_RECEIVE if FORK_RECEIVE in line else None)
                if kind:
                    found = FORK_NUM[kind].search(line)
                    if found:
                        fork_nums[kind].append(int(found.group(1)))
                    continue
                if "Receive block/interval" not in line:
                    continue
                match = RECEIVE.search(line)
                if not match:
                    continue
                num = int(match.group("num"))
                if first_block is not None and num < first_block:
                    continue
                if last_block is not None and num > last_block:
                    continue
                if peer_filter and peer_filter not in match.group("peer"):
                    continue
                rows.append({
                    "time": match.group("time") or "",
                    "block": num,
                    "interval": int(match.group("interval")),
                    "peer": match.group("peer"),
                    "fetch_ms": int(match.group("fetch")),
                    "delay_ms": int(match.group("delay")),
                    "txs": int(match.group("txs")),
                    "process_ms": int(match.group("process")),
                    "witness": match.group("witness"),
                })
    low = first_block if first_block is not None else min((r["block"] for r in rows), default=None)
    high = last_block if last_block is not None else max((r["block"] for r in rows), default=None)
    forks = {}
    for kind, nums in fork_nums.items():
        kept = ([n for n in nums if low <= n <= high]
                if low is not None and high is not None else [])
        forks[kind] = (len(kept), len(set(kept)))
    return rows, forks


def bucket_table(rows):
    header = ("| txs | blocks | fetch n | fetch median ms | fetch P90 ms | fetch max ms "
              "| delay median ms | delay P90 ms | delay max ms | process median ms "
              "| delay+process >= 3 s |")
    lines = [header, "| " + " | ".join(["---"] * 11) + " |"]
    for low, high in BUCKETS:
        chosen = [r for r in rows if in_bucket(r["txs"], low, high)]
        if not chosen:
            continue
        fetch = [r["fetch_ms"] for r in chosen if r["fetch_ms"] > 0]
        delay = [r["delay_ms"] for r in chosen]
        process = [r["process_ms"] for r in chosen]
        late = sum(1 for r in chosen if r["delay_ms"] + r["process_ms"] >= SLOT_MS)
        lines.append("| " + " | ".join([
            bucket_name(low, high), str(len(chosen)), str(len(fetch)),
            fmt(fetch, statistics.median), fmt(fetch, lambda v: percentile(v, 90)),
            fmt(fetch, max),
            fmt(delay, statistics.median), fmt(delay, lambda v: percentile(v, 90)),
            fmt(delay, max), fmt(process, statistics.median), str(late),
        ]) + " |")
    return lines


def peer_table(rows, min_txs):
    full = [r for r in rows if r["txs"] >= min_txs]
    lines = ["| peer | blocks | fetch median ms | fetch P90 ms | delay median ms | delay P90 ms |",
             "| --- | --- | --- | --- | --- | --- |"]
    for peer in sorted({r["peer"] for r in full}):
        chosen = [r for r in full if r["peer"] == peer]
        fetch = [r["fetch_ms"] for r in chosen if r["fetch_ms"] > 0]
        delay = [r["delay_ms"] for r in chosen]
        lines.append("| " + " | ".join([
            peer, str(len(chosen)),
            fmt(fetch, statistics.median), fmt(fetch, lambda v: percentile(v, 90)),
            fmt(delay, statistics.median), fmt(delay, lambda v: percentile(v, 90)),
        ]) + " |")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("logs", nargs="+", help="tron.log files, oldest first (.gz allowed)")
    parser.add_argument("--from", dest="first", type=int, help="first block number to keep")
    parser.add_argument("--to", dest="last", type=int, help="last block number to keep")
    parser.add_argument("--peer", help="keep only blocks received from peers containing this text")
    parser.add_argument("--label", default="", help="arm name printed in the title")
    parser.add_argument("--full-txs", type=int, default=450,
                        help="transaction count from which a block counts as full (default 450)")
    parser.add_argument("--csv", help="also write the parsed rows to this CSV file")
    args = parser.parse_args()

    rows, forks = read_logs(args.logs, args.first, args.last, args.peer)
    if not rows:
        print("no 'Receive block/interval' lines match the given range and peer", file=sys.stderr)
        return 1

    blocks = [r["block"] for r in rows]
    title = f"## {args.label} " if args.label else "## "
    print(f"{title}blocks {min(blocks)}-{max(blocks)}, {len(rows)} received"
          + (f", peer filter {args.peer}" if args.peer else ""))
    print()
    print("\n".join(bucket_table(rows)))
    print()
    print(f"Full blocks ({args.full_txs}+ txs) by peer:")
    print()
    print("\n".join(peer_table(rows, args.full_txs)))
    print()
    behind = sum(1 for r in rows if r["interval"] != 1)
    print(f"- interval != 1 (node was not at head - 1 when the block arrived): {behind}")
    for kind in (FORK_SWITCH, FORK_RECEIVE):
        lines, heights = forks[kind]
        print(f"- '{kind}' lines for blocks in range: {lines} ({heights} distinct heights)")

    if args.csv:
        fields = ["time", "block", "interval", "peer", "fetch_ms", "delay_ms", "txs",
                  "process_ms", "witness"]
        with open(args.csv, "w", newline="", encoding="utf-8") as out:
            writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
        print(f"- rows written to {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
