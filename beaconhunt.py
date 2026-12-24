"""Find malware beacons in connection logs: programs that call the same server on a steady timer."""

import argparse
import csv
import json
import os
import sys
import time
from collections import defaultdict
from datetime import datetime
from statistics import median

__version__ = "1.0.0"

ALIASES = {
    "time": ("time", "ts", "timestamp"), "src": ("src", "id.orig_h", "src_ip", "source"),
    "dst": ("dst", "id.resp_h", "dst_ip", "destination"), "port": ("port", "id.resp_p", "dst_port", "dport"),
    "bytes": ("bytes", "orig_bytes", "bytes_out", "sent"),
}


def parse_time(value):
    try:
        return float(value)
    except ValueError:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


class Reader:
    """Turns log lines into (time, src, dst, port, bytes). Accepts CSV, Zeek TSV and Zeek JSON."""

    def __init__(self):
        self.columns = None
        self.tabs = False
        self.skipped = 0

    def _row(self, row):
        picked = {field: next((row[name] for name in names if name in row), None) for field, names in ALIASES.items()}
        size = picked["bytes"]
        return (parse_time(str(picked["time"])), str(picked["src"]), str(picked["dst"]), int(picked["port"] or 0),
                int(size) if str(size or "").isdigit() else None)

    def feed(self, line):
        line = line.rstrip("\r\n")
        if not line:
            return None
        if line.startswith("#"):
            if line.startswith("#fields"):
                self.columns, self.tabs = line.split("\t")[1:], True
            return None
        try:
            if line.startswith("{"):
                return self._row(json.loads(line))
            values = line.split("\t") if self.tabs else next(csv.reader([line]))
            if self.columns is None:
                self.columns = [name.strip().lower() for name in values]
                missing = [f for f in ("time", "src", "dst") if not set(ALIASES[f]) & set(self.columns)]
                if missing:
                    raise SystemExit(f"beaconhunt: the first line has no {', '.join(missing)} column")
                return None
            return self._row(dict(zip(self.columns, values)))
        except (ValueError, TypeError, KeyError):
            self.skipped += 1
            return None


def spread(values):
    """Typical distance from the middle value, as a share of it. 0 means perfectly regular."""
    middle = median(values)
    return median(abs(v - middle) for v in values) / middle if middle else 0.0


def score(events, min_events=8):
    """Rate one source and destination from 0 to 100, or None if there is too little to judge."""
    events = sorted(events)
    gaps = [b[0] - a[0] for a, b in zip(events, events[1:]) if b[0] - a[0] >= 1]
    if len(events) < min_events or len(gaps) < min_events - 1:
        return None
    jitter = spread(gaps)
    sizes = [size for _, size in events if size is not None]
    timing = max(0.0, 1 - jitter / 0.35)
    steady_size = max(0.0, 1 - spread(sizes) / 0.5) if len(sizes) >= min_events else 0.5
    volume = min(1.0, len(events) / 20)
    return {"score": round(100 * (0.6 * timing + 0.2 * steady_size + 0.2 * volume)), "every": round(median(gaps), 1),
            "jitter": round(jitter * 100), "count": len(events), "size": round(median(sizes)) if sizes else None}


def follow(path, poll=0.5):
    """Yield every line, then None whenever the end of the file is reached. Copes with rotation."""
    handle, partial = open(path, "rb"), b""
    try:
        while True:
            chunk = handle.readline()
            if chunk:
                partial += chunk
                if partial.endswith(b"\n"):
                    yield partial.decode("utf-8", "replace")
                    partial = b""
                continue
            yield None
            time.sleep(poll)
            try:
                current = os.stat(path)
            except FileNotFoundError:
                continue
            if current.st_size < handle.tell() or current.st_ino != os.fstat(handle.fileno()).st_ino:
                handle.close()
                handle, partial = open(path, "rb"), b""
    finally:
        handle.close()


def show(pair, result, as_json):
    source, target, port = pair
    if as_json:
        print(json.dumps({"src": source, "dst": target, "port": port, **result}), flush=True)
    else:
        size = f", about {result['size']} bytes" if result["size"] is not None else ""
        print(f"{result['score']:>3}/100  {source} -> {target}:{port}  every {result['every']}s, jitter {result['jitter']}%, "
              f"{result['count']} connections{size}", flush=True)


def build_parser():
    parser = argparse.ArgumentParser(prog="beaconhunt", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("scan", "check a whole log"), ("watch", "follow a log and report each beacon once")):
        cmd = sub.add_parser(name, help=text)
        cmd.add_argument("log", help="CSV with time,src,dst,port,bytes columns, or a Zeek conn.log")
        cmd.add_argument("--min-score", type=int, default=70, help="lowest score to report (default 70)")
        cmd.add_argument("--min-events", type=int, default=8, help="fewest connections to judge (default 8)")
        cmd.add_argument("--allow", action="append", default=[], metavar="DST", help="destination to ignore; repeatable")
        cmd.add_argument("--json", action="store_true", help="print one JSON object per beacon")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    reader, pairs = Reader(), defaultdict(list)

    def add(line):
        event = reader.feed(line)
        if event and event[2] not in args.allow:
            pairs[event[1:4]].append((event[0], event[4]))
            return event[1:4]
        return None

    try:
        if args.command == "scan":
            with open(args.log, encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    add(line)
            found = [(pair, result) for pair, events in pairs.items() if (result := score(events, args.min_events)) and result["score"] >= args.min_score]
            for pair, result in sorted(found, key=lambda item: -item[1]["score"]):
                show(pair, result, args.json)
            skipped = f", {reader.skipped} unreadable lines skipped" if reader.skipped else ""
            print(f"{len(pairs)} connection pairs, {len(found)} possible beacon{'' if len(found) == 1 else 's'}{skipped}", file=sys.stderr)
            return 1 if found else 0

        print(f"Watching {args.log}. Press Ctrl+C to stop.", file=sys.stderr, flush=True)
        changed, reported = set(), set()
        for line in follow(args.log):
            if line is not None:
                changed.add(add(line))
                continue
            for pair in changed - reported - {None}:
                del pairs[pair][:-500]
                result = score(pairs[pair], args.min_events)
                if result and result["score"] >= args.min_score:
                    reported.add(pair)
                    show(pair, result, args.json)
            changed.clear()
    except KeyboardInterrupt:
        return 0
    except OSError as error:
        print(f"beaconhunt: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
